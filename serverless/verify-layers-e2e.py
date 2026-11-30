#!/usr/bin/env python3
"""End-to-end verification of Kova's packaged AWS Lambda Layer ZIPs (Python, Node.js, Java).

1. Runs serverless/build-layers.py --runtime all into a temporary directory.
2. Verifies ZIP archive structure and POSIX executable bits on kova-lambda-wrapper.
3. Extracts each Layer ZIP into a simulated /opt directory and executes unmodified Python,
   Node.js, and Java Lambda handlers in BOTH report and block modes against a mock collector,
   asserting zero-code attachment, routeKey discovery, freeze-safe flush, and HTTP 403 blocking.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_SCRIPT = os.path.join(ROOT, "serverless", "build-layers.py")


class _MockCollector(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"null")
        with self.server.lock:
            self.server.received.setdefault(self.path, []).append(body)
        reply = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


def _extract_zip_with_perms(zip_path: str, dest: str) -> None:
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            target = os.path.join(dest, info.filename)
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            mode = (info.external_attr >> 16) & 0o777
            if mode:
                os.chmod(target, mode)


def _assert_wrapper_exec(zip_path: str, member: str) -> None:
    with zipfile.ZipFile(zip_path, "r") as zf:
        info = zf.getinfo(member)
        mode = (info.external_attr >> 16) & 0o777
        assert mode & stat.S_IXUSR, f"{zip_path}:{member} is not executable (mode={oct(mode)})"


def _verify_python_layer(zip_path: str, work: str, collector_url: str, srv) -> None:
    _assert_wrapper_exec(zip_path, "kova-lambda-wrapper")
    opt_dir = os.path.join(work, "opt-py")
    app_dir = os.path.join(work, "app-py")
    _extract_zip_with_perms(zip_path, opt_dir)
    os.makedirs(app_dir, exist_ok=True)

    with open(os.path.join(app_dir, "app.py"), "w", encoding="utf-8") as fh:
        fh.write(
            "def handler(event, context):\n"
            "    name = (event.get('queryStringParameters') or {}).get('name', 'a.txt')\n"
            "    try:\n"
            "        with open('/srv/public/' + name) as f:\n"
            "            return {'statusCode': 200, 'body': f.read()}\n"
            "    except OSError:\n"
            "        return {'statusCode': 404, 'body': 'missing'}\n"
        )
    runner = os.path.join(app_dir, "invoke.py")
    with open(runner, "w", encoding="utf-8") as fh:
        fh.write(
            "import importlib, json, os\n"
            "m, f = os.environ['_HANDLER'].rsplit('.', 1)\n"
            "fn = getattr(importlib.import_module(m), f)\n"
            "ev = {'version': '2.0', 'routeKey': 'GET /py/files/{id}', 'rawPath': '/py/files/1',\n"
            "      'rawQueryString': 'name=../../etc/passwd', 'queryStringParameters': {'name': '../../etc/passwd'},\n"
            "      'headers': {'host': 'py.example.com'}, 'requestContext': {'http': {'method': 'GET', 'path': '/py/files/1'}}}\n"
            "print(json.dumps(fn(ev, {})))\n"
        )

    wrapper = os.path.join(opt_dir, "kova-lambda-wrapper")
    for mode, expected_status in (("report", 404), ("block", 403)):
        env = dict(
            os.environ,
            PYTHONPATH=app_dir,
            AWS_LAMBDA_FUNCTION_NAME="layer-py-fn",
            _HANDLER="app.handler",
            IAST_COLLECTOR=collector_url,
            IAST_MODE=mode,
            IAST_QUIET="1",
            IAST_OUTPUT="/dev/null",
        )
        done = subprocess.run([wrapper, sys.executable, runner], env=env, capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stdout + done.stderr
        resp = json.loads(done.stdout.strip().splitlines()[-1])
        assert resp["statusCode"] == expected_status, (mode, resp)

    with srv.lock:
        findings = [f for b in srv.received.get("/api/findings", []) for f in b if f.get("service") == "layer-py-fn"]
        routes = [r for r in srv.received.get("/api/routes", []) if r.get("service") == "layer-py-fn"]
    assert any(f["rule"] == "path-traversal" and not f["blocked"] for f in findings), findings
    assert any(f["rule"] == "path-traversal" and f["blocked"] and "(aws-lambda)" in f["runtime"] for f in findings), findings
    assert any(rt["path"] == "/py/files/{id}" for r in routes for rt in r["routes"]), routes


def _verify_nodejs_layer(zip_path: str, work: str, collector_url: str, srv) -> None:
    _assert_wrapper_exec(zip_path, "kova-lambda-wrapper")
    opt_dir = os.path.join(work, "opt-node")
    app_dir = os.path.join(work, "app-node")
    _extract_zip_with_perms(zip_path, opt_dir)
    os.makedirs(app_dir, exist_ok=True)

    with open(os.path.join(app_dir, "index.js"), "w", encoding="utf-8") as fh:
        fh.write(
            "'use strict';\n"
            "const fs = require('node:fs');\n"
            "exports.handler = async (event) => {\n"
            "  const name = (event.queryStringParameters && event.queryStringParameters.name) || 'a.txt';\n"
            "  try { return { statusCode: 200, body: fs.readFileSync('/srv/public/' + name, 'utf8') }; }\n"
            "  catch (_) { return { statusCode: 404, body: 'missing' }; }\n"
            "};\n"
        )
    runner = os.path.join(app_dir, "invoke.js")
    with open(runner, "w", encoding="utf-8") as fh:
        fh.write(
            "'use strict';\n"
            "const path = require('node:path');\n"
            "const mod = require(path.join(process.env.LAMBDA_TASK_ROOT, 'index'));\n"
            "(async () => {\n"
            "  const res = await mod.handler({\n"
            "    version: '2.0', routeKey: 'GET /node/files/{id}', rawPath: '/node/files/1',\n"
            "    rawQueryString: 'name=../../etc/passwd', queryStringParameters: { name: '../../etc/passwd' },\n"
            "    headers: { host: 'node.example.com' }, requestContext: { http: { method: 'GET', path: '/node/files/1' } },\n"
            "  }, {});\n"
            "  process.stdout.write(JSON.stringify(res) + '\\n');\n"
            "})();\n"
        )

    wrapper = os.path.join(opt_dir, "kova-lambda-wrapper")
    for mode, expected_status in (("report", 404), ("block", 403)):
        env = dict(
            os.environ,
            LAMBDA_TASK_ROOT=app_dir,
            AWS_LAMBDA_FUNCTION_NAME="layer-node-fn",
            _HANDLER="index.handler",
            IAST_COLLECTOR=collector_url,
            IAST_MODE=mode,
            IAST_QUIET="1",
            IAST_OUTPUT="/dev/null",
        )
        done = subprocess.run([wrapper, "node", runner], env=env, capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stdout + done.stderr
        resp = json.loads(done.stdout.strip().splitlines()[-1])
        assert resp["statusCode"] == expected_status, (mode, resp)

    with srv.lock:
        findings = [f for b in srv.received.get("/api/findings", []) for f in b if f.get("service") == "layer-node-fn"]
        routes = [r for r in srv.received.get("/api/routes", []) if r.get("service") == "layer-node-fn"]
    assert any(f["rule"] == "path-traversal" and not f["blocked"] for f in findings), findings
    assert any(f["rule"] == "path-traversal" and f["blocked"] and "(aws-lambda)" in f["runtime"] for f in findings), findings
    assert any(rt["path"] == "/node/files/{id}" for r in routes for rt in r["routes"]), routes


def _verify_java_layer(zip_path: str, work: str, collector_url: str, srv) -> None:
    opt_dir = os.path.join(work, "opt-java")
    src_dir = os.path.join(work, "src-java")
    cls_dir = os.path.join(work, "cls-java")
    _extract_zip_with_perms(zip_path, opt_dir)
    agent_jar = os.path.join(opt_dir, "kova", "kova-agent.jar")
    assert os.path.isfile(agent_jar), f"Missing {agent_jar}"

    files = {
        "com/amazonaws/services/lambda/runtime/Context.java":
            "package com.amazonaws.services.lambda.runtime; public interface Context {}\n",
        "com/amazonaws/services/lambda/runtime/RequestHandler.java":
            "package com.amazonaws.services.lambda.runtime; public interface RequestHandler<I, O> { O handleRequest(I i, Context c); }\n",
        "com/example/LayerHandler.java": """
package com.example;
import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

public class LayerHandler implements RequestHandler<Map<String, Object>, Map<String, Object>> {
    @Override
    @SuppressWarnings("unchecked")
    public Map<String, Object> handleRequest(Map<String, Object> event, Context ctx) {
        Map<String, String> qs = (Map<String, String>) event.get("queryStringParameters");
        String name = qs != null ? qs.getOrDefault("name", "a.txt") : "a.txt";
        try {
            return Map.of("statusCode", 200, "body", Files.readString(Path.of("/srv/public/" + name)));
        } catch (Exception e) {
            return Map.of("statusCode", 404, "body", "missing");
        }
    }

    public static void main(String[] args) {
        Map<String, Object> ev = Map.of(
                "version", "2.0",
                "routeKey", "GET /java/files/{id}",
                "rawPath", "/java/files/1",
                "queryStringParameters", Map.of("name", "../../etc/passwd"),
                "headers", Map.of("host", "java.example.com"),
                "requestContext", Map.of("http", Map.of("method", "GET", "path", "/java/files/1")));
        Map<String, Object> out = new LayerHandler().handleRequest(ev, new Context() {});
        System.out.println("STATUS=" + out.get("statusCode"));
    }
}
""",
    }
    os.makedirs(cls_dir, exist_ok=True)
    java_paths = []
    for rel, code in files.items():
        full = os.path.join(src_dir, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(code.lstrip())
        java_paths.append(full)
    subprocess.run(["javac", "-d", cls_dir, *java_paths], check=True)

    for mode, expected_status in (("report", 404), ("block", 403)):
        env = dict(
            os.environ,
            JAVA_TOOL_OPTIONS=f"-javaagent:{agent_jar}",
            AWS_LAMBDA_FUNCTION_NAME="layer-java-fn",
            IAST_COLLECTOR=collector_url,
            IAST_MODE=mode,
            IAST_QUIET="1",
            IAST_OUTPUT="/dev/null",
        )
        done = subprocess.run(["java", "-cp", cls_dir, "com.example.LayerHandler"], env=env, capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stdout + done.stderr
        assert f"STATUS={expected_status}" in done.stdout, (mode, done.stdout, done.stderr)

    with srv.lock:
        findings = [f for b in srv.received.get("/api/findings", []) for f in b if f.get("service") == "layer-java-fn"]
        routes = [r for r in srv.received.get("/api/routes", []) if r.get("service") == "layer-java-fn"]
    assert any(f["rule"] == "path-traversal" and not f["blocked"] for f in findings), findings
    assert any(f["rule"] == "path-traversal" and f["blocked"] and "(aws-lambda)" in f["runtime"] for f in findings), findings
    assert any(rt["path"] == "/java/files/{id}" for r in routes for rt in r["routes"]), routes


def main() -> int:
    work = tempfile.mkdtemp(prefix="kova-layers-e2e-")
    layers_dir = os.path.join(work, "layers")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockCollector)
    srv.received = {}
    srv.lock = threading.Lock()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        subprocess.run([sys.executable, BUILD_SCRIPT, "--runtime", "all", "--out-dir", layers_dir], check=True)
        _verify_python_layer(os.path.join(layers_dir, "kova-python-layer.zip"), work, url, srv)
        _verify_nodejs_layer(os.path.join(layers_dir, "kova-nodejs-layer.zip"), work, url, srv)
        _verify_java_layer(os.path.join(layers_dir, "kova-java-layer.zip"), work, url, srv)
        print("PASS: All 3 AWS Lambda Layers (Python, Node.js, Java) built, extracted, and verified E2E in report & block modes!")
        return 0
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
