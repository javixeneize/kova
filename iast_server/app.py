"""Flask app: the API agents send findings to, the API the dashboard reads, and the dashboard itself.

Everything an agent sends is treated as untrusted: findings carry attack payloads by design.
"""

from __future__ import annotations

import atexit
import csv
import hmac
import io
import json
import os
import threading
import time
from typing import Iterable, Iterator, List, Optional

from flask import Flask, Response, abort, jsonify, request, send_from_directory
from werkzeug.security import safe_join

from . import __version__
from .auth import COOKIE_NAME, CSRF_HEADER, DEFAULT_SESSION_TTL, DEFAULT_USERNAME, AuthManager
from .cbom import to_cyclonedx_cbom
from .store import InvalidFinding, Store, policy_etag
from .webhooks import WEBHOOK_EVENTS, WEBHOOK_KINDS, WebhookDispatcher

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_MAX_BATCH = 1000
_MAX_STREAMS = 64
_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


def create_app(db_path: str = "iast.db", token: Optional[str] = None, allowed_hosts: Iterable[str] = (),
               static_dir: str = STATIC_DIR, public_url: str = "",
               allow_private_webhooks: bool = False, env_webhook: Optional[dict] = None,
               auth_password: Optional[str] = None, auth_user: Optional[str] = None,
               session_ttl: int = DEFAULT_SESSION_TTL, secure_cookie: Optional[bool] = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024
    store = Store(db_path)
    pulse = Pulse()
    webhooks = WebhookDispatcher(store, public_url=public_url, allow_private=allow_private_webhooks)
    auth = AuthManager(
        store,
        password=auth_password,
        username=auth_user or DEFAULT_USERNAME,
        session_ttl=session_ttl,
        secure_cookie=secure_cookie,
        public_url=public_url,
    )
    stream_slots = threading.BoundedSemaphore(_MAX_STREAMS)
    atexit.register(pulse.stop)
    atexit.register(webhooks.stop)
    app.extensions["iast_store"] = store
    app.extensions["iast_pulse"] = pulse
    app.extensions["iast_webhooks"] = webhooks
    app.extensions["iast_auth"] = auth
    if env_webhook:
        store.upsert_env_webhook("default", env_webhook, allow_private=allow_private_webhooks)
    hosts = _LOCAL_HOSTS | {_hostname(h) for h in allowed_hosts if h.strip()}

    @app.before_request
    def check_host():
        # Other Host headers are refused, so a web page cannot reach the dashboard through DNS rebinding.
        if _hostname(request.host) not in hosts:
            abort(400, "unexpected Host header")

    @app.before_request
    def check_dashboard_auth():
        if not auth.enabled:
            return None
        path = request.path
        method = request.method.upper()
        if not path.startswith("/api/"):
            return None
        if path in ("/api/auth/status", "/api/auth/login"):
            return None
        # Agent endpoints stay independently authenticated by --token (Bearer) and never require a login cookie.
        if method == "POST" and path in ("/api/findings", "/api/routes", "/api/hits", "/api/crypto"):
            return None
        if method in ("GET", "HEAD") and path == "/api/policy":
            return None
        session = auth.current_session(request.cookies.get(COOKIE_NAME))
        if session is None:
            resp = jsonify(error="authentication required", auth_required=True)
            resp.status_code = 401
            resp.headers["Cache-Control"] = "no-store"
            return resp
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            if not auth.verify_csrf(session, request.headers.get(CSRF_HEADER)):
                resp = jsonify(error="missing or invalid CSRF token")
                resp.status_code = 403
                resp.headers["Cache-Control"] = "no-store"
                return resp
        return None

    @app.get("/api/auth/status")
    def auth_status():
        if not auth.enabled:
            resp = jsonify(auth_enabled=False, authenticated=True, username=None, csrf_token=None)
            resp.headers["Cache-Control"] = "no-store"
            return resp
        session = auth.current_session(request.cookies.get(COOKIE_NAME))
        if session is not None:
            resp = jsonify(
                auth_enabled=True,
                authenticated=True,
                username=session["username"],
                csrf_token=session["csrf_token"],
            )
        else:
            resp = jsonify(auth_enabled=True, authenticated=False, username=None, csrf_token=None)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post("/api/auth/login")
    def auth_login():
        if not auth.enabled:
            resp = jsonify(auth_enabled=False, authenticated=True, username=None, csrf_token=None)
            resp.headers["Cache-Control"] = "no-store"
            return resp
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="send {username, password} as JSON"), 400
        username = body.get("username") if isinstance(body.get("username"), str) else ""
        password = body.get("password") if isinstance(body.get("password"), str) else ""
        client_ip = request.remote_addr or "unknown"
        session, retry_after = auth.login(username, password, client_ip)
        if retry_after is not None:
            resp = jsonify(
                error=f"too many failed login attempts; try again in {retry_after} seconds",
                retry_after=retry_after,
            )
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            resp.headers["Cache-Control"] = "no-store"
            return resp
        if session is None:
            resp = jsonify(error="invalid username or password")
            resp.status_code = 401
            resp.headers["Cache-Control"] = "no-store"
            return resp
        resp = jsonify(
            auth_enabled=True,
            authenticated=True,
            username=session["username"],
            csrf_token=session["csrf_token"],
        )
        resp.headers["Cache-Control"] = "no-store"
        resp.set_cookie(
            COOKIE_NAME,
            session["raw_token"],
            max_age=auth.session_ttl,
            httponly=True,
            samesite="Lax",
            secure=auth.should_set_secure_cookie(request),
            path="/",
        )
        return resp

    @app.post("/api/auth/logout")
    def auth_logout():
        auth.logout(request.cookies.get(COOKIE_NAME))
        resp = jsonify(auth_enabled=auth.enabled, authenticated=False)
        resp.headers["Cache-Control"] = "no-store"
        resp.delete_cookie(
            COOKIE_NAME,
            path="/",
            httponly=True,
            samesite="Lax",
            secure=auth.should_set_secure_cookie(request),
        )
        return resp

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("Content-Security-Policy", _CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    @app.post("/api/findings")
    def ingest():
        if token and not _has_token(request.headers.get("Authorization", ""), token):
            return jsonify(error="missing or wrong token"), 401
        payload = request.get_json(silent=True)  # JSON only: a cross-site form cannot post here
        items = payload if isinstance(payload, list) else [payload] if isinstance(payload, dict) else None
        if items is None:
            return jsonify(error="send a finding, or a list of findings, as JSON"), 400
        if len(items) > _MAX_BATCH:
            return jsonify(error=f"at most {_MAX_BATCH} findings per request"), 400
        collected: List[dict] = []
        result = store.ingest_many(items, collected=collected)
        if result["new"] or result["updated"]:
            pulse.beat()
        if collected:
            webhooks.notify(collected)
        return jsonify(result)

    @app.post("/api/routes")
    def ingest_routes():
        if token and not _has_token(request.headers.get("Authorization", ""), token):
            return jsonify(error="missing or wrong token"), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("routes"), list):
            return jsonify(error="send {service, framework, language, routes: [...]} as JSON"), 400
        if len(payload["routes"]) > _MAX_BATCH:
            return jsonify(error=f"at most {_MAX_BATCH} routes per request"), 400
        try:
            stored = store.ingest_routes(payload.get("service", ""), payload.get("framework", ""), payload["routes"],
                                         language=payload.get("language"), environment=payload.get("environment"),
                                         release=payload.get("release"))
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        return jsonify({"stored": stored})

    @app.post("/api/hits")
    def ingest_hits():
        """How many requests each route served since the agent's last report."""
        if token and not _has_token(request.headers.get("Authorization", ""), token):
            return jsonify(error="missing or wrong token"), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("hits"), list):
            return jsonify(error="send {service, hits: [{method, path, count}]} as JSON"), 400
        if len(payload["hits"]) > _MAX_BATCH:
            return jsonify(error=f"at most {_MAX_BATCH} counts per request"), 400
        try:
            first_runs = store.ingest_hits(payload.get("service", ""), payload["hits"])
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        return jsonify({"first_runs": first_runs})

    @app.post("/api/crypto")
    def ingest_crypto():
        """Ingest observed runtime cryptographic assets for CBOM & post-quantum readiness."""
        if token and not _has_token(request.headers.get("Authorization", ""), token):
            return jsonify(error="missing or wrong token"), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("assets"), list):
            return jsonify(error="send {service, language, assets: [...]} as JSON"), 400
        if len(payload["assets"]) > _MAX_BATCH:
            return jsonify(error=f"at most {_MAX_BATCH} crypto assets per request"), 400
        try:
            result = store.ingest_crypto(
                payload.get("service", ""),
                payload["assets"],
                language=payload.get("language"),
                environment=payload.get("environment"),
                release=payload.get("release"),
            )
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        if result["stored"]:
            pulse.beat()
        return jsonify(result)

    @app.get("/api/crypto")
    def list_crypto():
        limit = request.args.get("limit", 500, type=int) or 500
        return jsonify(store.list_crypto(
            service=request.args.get("service", ""),
            environment=request.args.get("environment", ""),
            risk=request.args.get("risk", ""),
            asset_type=request.args.get("asset_type", ""),
            primitive=request.args.get("primitive", ""),
            q=request.args.get("q", "")[:200],
            limit=limit,
        ))

    @app.get("/api/cbom")
    def export_cbom():
        """Export observed runtime cryptographic assets as a CycloneDX 1.6 CBOM JSON document."""
        service = request.args.get("service", "")
        data = store.list_crypto(
            service=service,
            environment=request.args.get("environment", ""),
            risk=request.args.get("risk", ""),
            asset_type=request.args.get("asset_type", ""),
            primitive=request.args.get("primitive", ""),
            q=request.args.get("q", "")[:200],
            limit=2000,
        )
        raw_scope = service or "all"
        scope = "".join(c if c.isalnum() or c in "._-" else "_" for c in raw_scope)[:64] or "all"
        doc = to_cyclonedx_cbom(data["assets"], scope=raw_scope, version=__version__)
        payload = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        return Response(
            payload,
            mimetype="application/vnd.cyclonedx+json",
            headers={"Content-Disposition": f'attachment; filename="kova-cbom-{scope}.cdx.json"'},
        )

    @app.get("/api/map")
    def app_map():
        service = (request.args.get("service") or "").strip()
        if not service:
            return jsonify(error="service query parameter is required"), 400
        return jsonify(store.app_map(service))

    @app.get("/api/events")
    def recent_events():
        return jsonify(store.events(after=request.args.get("after", 0, type=int) or 0,
                                    service=request.args.get("service", ""),
                                    limit=request.args.get("limit", 30, type=int) or 30,
                                    since=request.args.get("since", 0.0, type=float) or 0.0))

    @app.get("/api/stream")
    def stream():
        """Server-sent events: a `reports` event with each batch of new reports. The browser
        reconnects by itself and sends Last-Event-ID, so the page misses nothing in between."""
        if not stream_slots.acquire(blocking=False):
            return jsonify(error="too many concurrent event streams"), 503
        catch_up = False
        latest = store.last_event()
        try:
            last = int(request.headers.get("Last-Event-ID", ""))
            catch_up = True
            if last > latest:
                # Database was reset or all services purged: restart cursor cleanly.
                last = 0
        except ValueError:
            last = latest
        return Response(_events(store, pulse, last, catch_up=catch_up, slots=stream_slots),
                        mimetype="text/event-stream",
                        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/findings")
    def list_findings():
        filters = {k: request.args.get(k, "") for k in ("service", "severity", "rule", "kind", "status", "environment")}
        limit = request.args.get("limit", 500, type=int) or 500
        sort = request.args.get("sort", "severity")
        order = request.args.get("order", "")
        # view=vulnerabilities: one row per vulnerability, its attacks folded in. services=a,b: those apps.
        services = [s for s in request.args.get("services", "").split(",") if s][:100]
        return jsonify(store.list(filters, q=request.args.get("q", "")[:200], limit=limit, sort=sort, order=order,
                                  vulnerabilities=request.args.get("view") == "vulnerabilities", services=services,
                                  path=request.args.get("path", "")[:500], sink=request.args.get("sink", "")[:120],
                                  exclude_false_positive=request.args.get("exclude_fp") == "1"))

    @app.post("/api/findings/bulk")
    def bulk_update_findings():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="send a JSON object"), 400
        ids = body.get("ids")
        if not isinstance(ids, list) or not ids:
            return jsonify(error="ids must be a non-empty list"), 400
        try:
            updated = store.bulk_set_status(ids, body.get("status"), note=body.get("note") or "")
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        return jsonify({"updated": updated})

    @app.get("/api/findings/<int:finding_id>")
    def get_finding(finding_id: int):
        finding = store.get(finding_id)
        return jsonify(finding) if finding else (jsonify(error="not found"), 404)

    @app.patch("/api/findings/<int:finding_id>")
    def update_finding(finding_id: int):
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="send a JSON object"), 400
        try:
            finding = store.set_status(finding_id, body.get("status"), note=body.get("note") or "")
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(finding) if finding else (jsonify(error="not found"), 404)

    @app.post("/api/findings/<int:finding_id>/notes")
    def add_finding_note(finding_id: int):
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="send a JSON object"), 400
        try:
            note = store.add_note(finding_id, body.get("text"))
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(note) if note else (jsonify(error="not found"), 404)

    @app.delete("/api/findings/<int:finding_id>/notes/<int:note_id>")
    def delete_finding_note(finding_id: int, note_id: int):
        deleted = store.delete_note(finding_id, note_id)
        return jsonify({"deleted": True}) if deleted else (jsonify(error="not found"), 404)

    @app.delete("/api/services/<path:service>")
    def delete_service(service: str):
        try:
            removed = store.delete_service(service)
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(removed)

    @app.get("/api/export")
    def export_findings():
        fmt = (request.args.get("format") or "json").lower()
        filters = {k: request.args.get(k, "") for k in ("service", "severity", "rule", "kind", "status", "environment")}
        services = [s for s in request.args.get("services", "").split(",") if s][:100]
        items = store.list(filters, q=request.args.get("q", "")[:200], limit=2000,
                           sort=request.args.get("sort", "severity"), order=request.args.get("order", ""),
                           vulnerabilities=request.args.get("view") == "vulnerabilities", services=services,
                           path=request.args.get("path", "")[:500], sink=request.args.get("sink", "")[:120],
                           exclude_false_positive=request.args.get("exclude_fp") == "1")
        raw_scope = filters["service"] or "all"
        scope = "".join(c if c.isalnum() or c in "._-" else "_" for c in raw_scope)[:64] or "all"
        if fmt == "sarif":
            payload = json.dumps(_to_sarif(items), indent=2, ensure_ascii=False) + "\n"
            return Response(payload, mimetype="application/sarif+json",
                            headers={"Content-Disposition": f'attachment; filename="iast-{scope}.sarif"'})
        if fmt == "csv":
            payload = _to_csv(items)
            return Response(payload, mimetype="text/csv; charset=utf-8",
                            headers={"Content-Disposition": f'attachment; filename="iast-{scope}.csv"'})
        if fmt == "json":
            payload = json.dumps(items, indent=2, ensure_ascii=False) + "\n"
            return Response(payload, mimetype="application/json",
                            headers={"Content-Disposition": f'attachment; filename="iast-{scope}.json"'})
        return jsonify(error="format must be sarif, csv or json"), 400

    @app.get("/api/summary")
    def summary():
        return jsonify(store.summary(request.args.get("service", ""),
                                     environment=request.args.get("environment", "")))

    @app.get("/api/policy")
    def fetch_agent_policy():
        """Effective live protection policy for polling agents, with ETag / 304 support."""
        if token and not _has_token(request.headers.get("Authorization", ""), token):
            return jsonify(error="missing or wrong token"), 401
        service = request.args.get("service", "")
        effective = store.get_policy(service, effective=True)
        etag = policy_etag(effective)
        if _etag_matches(request.headers.get("If-None-Match", ""), etag):
            return Response("", status=304, headers={"ETag": etag, "Cache-Control": "no-cache"})
        resp = jsonify(effective)
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.get("/api/policies")
    def list_policies():
        return jsonify(store.list_policies())

    @app.get("/api/policy/<path:service>")
    def get_policy_detail(service: str):
        try:
            return jsonify(store.get_policy_detail(service))
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400

    @app.put("/api/policy/<path:service>")
    def update_policy(service: str):
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="send a policy JSON object"), 400
        try:
            detail = store.set_policy(service, body)
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        pulse.beat()
        return jsonify(detail)

    @app.delete("/api/policy/<path:service>")
    def delete_policy(service: str):
        try:
            detail = store.delete_policy(service)
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        pulse.beat()
        return jsonify(detail)

    @app.get("/api/webhooks")
    def list_webhooks():
        return jsonify({
            "webhooks": store.list_webhooks(),
            "events": list(WEBHOOK_EVENTS),
            "kinds": list(WEBHOOK_KINDS),
            "allow_private_webhooks": allow_private_webhooks,
            "public_url": webhooks.public_url,
        })

    @app.post("/api/webhooks")
    def create_webhook():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="send a webhook JSON object"), 400
        try:
            created = store.create_webhook(body, allow_private=allow_private_webhooks)
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(created), 201

    @app.get("/api/webhooks/<int:webhook_id>")
    def get_webhook(webhook_id: int):
        hook = store.get_webhook(webhook_id, include_deliveries=True)
        return jsonify(hook) if hook else (jsonify(error="not found"), 404)

    @app.put("/api/webhooks/<int:webhook_id>")
    def update_webhook(webhook_id: int):
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="send a webhook JSON object"), 400
        try:
            updated = store.update_webhook(webhook_id, body, allow_private=allow_private_webhooks)
        except InvalidFinding as exc:
            return jsonify(error=str(exc)), 400
        if updated is None:
            return jsonify(error="not found"), 404
        webhooks.clear_cooldowns(webhook_id)
        return jsonify(updated)

    @app.delete("/api/webhooks/<int:webhook_id>")
    def delete_webhook(webhook_id: int):
        deleted = store.delete_webhook(webhook_id)
        if not deleted:
            return jsonify(error="not found"), 404
        webhooks.clear_cooldowns(webhook_id)
        return jsonify({"deleted": True})

    @app.post("/api/webhooks/<int:webhook_id>/test")
    def test_webhook(webhook_id: int):
        if not request.is_json:
            return jsonify(error="send a JSON request"), 400
        result = webhooks.send_test(webhook_id)
        if result is None:
            return jsonify(error="not found"), 404
        return jsonify(result)

    @app.get("/api/webhooks/<int:webhook_id>/deliveries")
    def list_webhook_deliveries(webhook_id: int):
        if store.get_webhook(webhook_id) is None:
            return jsonify(error="not found"), 404
        limit = request.args.get("limit", 20, type=int) or 20
        return jsonify({"deliveries": store.list_webhook_deliveries(webhook_id, limit=limit)})

    @app.get("/api/activity")
    def activity():
        return jsonify(store.activity(request.args.get("service", ""),
                                      window_key=request.args.get("window", "auto")))

    @app.get("/api/backlog")
    def backlog():
        return jsonify(store.backlog(request.args.get("service", ""),
                                     window_key=request.args.get("window", "30d")))

    @app.get("/")
    @app.get("/<path:path>")
    def dashboard(path: str = "index.html"):
        if path.startswith("api/"):
            abort(404)
        if not os.path.isfile(os.path.join(static_dir, "index.html")):
            return ("The dashboard is not built yet: run `npm install` and `npm run build` in dashboard/.\n", 503,
                    {"Content-Type": "text/plain; charset=utf-8"})
        target = safe_join(static_dir, path)
        return send_from_directory(static_dir, path if target and os.path.isfile(target) else "index.html")

    return app


class Pulse:
    """Wakes the event streams as soon as an agent reports. Streams also look at the database
    every few seconds, for reports that reach another collector process."""

    def __init__(self):
        self._changed = threading.Condition()
        self._count = 0
        self._stopped = False

    @property
    def stopped(self) -> bool:
        return self._stopped

    def beat(self) -> None:
        with self._changed:
            self._count += 1
            self._changed.notify_all()

    def stop(self) -> None:
        with self._changed:
            self._stopped = True
            self._changed.notify_all()

    def count(self) -> int:
        with self._changed:
            return self._count

    def wait(self, seen: int, timeout: float) -> int:
        """Waits until there has been a beat since `seen` (or for `timeout`); returns the count."""
        with self._changed:
            if not self._stopped and self._count == seen:
                self._changed.wait(timeout)
            return self._count


def _events(store: Store, pulse: Pulse, last: int, poll: float = 5.0, keepalive: float = 15.0,
            catch_up: bool = False, slots: Optional[threading.BoundedSemaphore] = None) -> Iterator[str]:
    try:
        batch_size = 100
        seen = pulse.count()
        last_activity = time.monotonic()
        immediate = catch_up
        yield "retry: 3000\n\n"
        while not pulse.stopped:
            if not immediate:
                seen = pulse.wait(seen, poll)
                if pulse.stopped:
                    break
            immediate = False
            reports = store.events(after=last, limit=batch_size, ascending=True)
            if reports:
                last = reports[-1]["id"]
                last_activity = time.monotonic()
                yield f"id: {last}\nevent: reports\ndata: {json.dumps(reports)}\n\n"
                if len(reports) == batch_size:
                    immediate = True  # drain bursts immediately without dropping or waiting
            elif time.monotonic() - last_activity >= keepalive:
                last_activity = time.monotonic()
                yield ": still here\n\n"
    finally:
        if slots is not None:
            slots.release()


def _hostname(host: str) -> str:
    host = host.strip().lower()
    if host.startswith("["):
        return host[1:host.find("]")] if "]" in host else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _has_token(header: str, token: str) -> bool:
    scheme, _, value = header.partition(" ")
    return scheme.lower() == "bearer" and hmac.compare_digest(value.strip().encode(), token.encode())


def _etag_matches(header: str, etag: str) -> bool:
    if not header:
        return False
    target = etag.strip()
    if target.startswith("W/"):
        target = target[2:].strip()
    for part in header.split(","):
        cand = part.strip()
        if cand == "*":
            return True
        if cand.startswith("W/"):
            cand = cand[2:].strip()
        if cand == target:
            return True
    return False


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def _to_sarif(findings: List[dict]) -> dict:
    rules_map = {}
    results = []
    for f in findings:
        rule_id = f.get("rule") or "finding"
        cwe = f.get("cwe") or ""
        cwe_num = cwe[4:] if cwe.startswith("CWE-") and cwe[4:].isdigit() else ""
        sev = f.get("severity") or "medium"
        if rule_id not in rules_map:
            title = rule_id.replace("-", " ").title()
            rules_map[rule_id] = {
                "id": rule_id,
                "name": "".join(w.capitalize() for w in rule_id.split("-")),
                "shortDescription": {"text": title},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(sev, "warning")},
                "properties": {
                    "tags": ["security", *([f"external/cwe/cwe-{cwe_num}"] if cwe_num else [])],
                    "security-severity": _SARIF_SCORE.get(sev, "5.5"),
                },
                **({"helpUri": f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"} if cwe_num else {}),
            }
        text = f"{f.get('message') or rule_id}: {f.get('source_origin')} '{f.get('source_name')}' reached {f.get('sink')}"
        if f.get("blocked"):
            text += " (blocked)"
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(sev, "warning"),
            "message": {"text": text},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.get("file") or "unknown"},
                "region": {"startLine": max(1, int(f.get("line") or 1))},
            }}],
            "properties": {
                "id": f.get("id"), "service": f.get("service"), "language": f.get("language"),
                **({"environment": f["environment"]} if f.get("environment") else {}),
                **({"release": f["release"]} if f.get("release") else {}),
                "kind": f.get("kind"),
                "severity": sev, "status": f.get("status"), "cwe": cwe, "sink": f.get("sink"),
                "sink_value": f.get("sink_value"), "source_origin": f.get("source_origin"),
                "source_name": f.get("source_name"), "method": f.get("method"), "path": f.get("path"),
                "occurrences": f.get("occurrences"), "blocked": f.get("blocked"),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "kova", "version": __version__, "rules": list(rules_map.values())}},
            "results": results,
        }],
    }


def _csv_cell(value) -> str:
    """Escape leading formula characters (=, +, -, @, tab, CR, LF, or whitespace before them)
    so spreadsheets cannot execute attack payloads."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") or text.lstrip(" \t\r\n")[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _to_csv(findings: List[dict]) -> str:
    buf = io.StringIO()
    columns = ("id", "service", "language", "environment", "release", "status", "severity", "kind", "blocked", "rule",
               "cwe", "method", "path", "source_origin", "source_name", "sink", "file", "line", "function",
               "occurrences", "first_seen", "last_seen", "message")
    writer = csv.writer(buf)
    writer.writerow(columns)
    for f in findings:
        writer.writerow([_csv_cell(f.get(col)) for col in columns])
    return buf.getvalue()
