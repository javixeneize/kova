"""Zero-dependency Runtime Cryptography Bill of Materials (CBOM) sensor for Python.

Observes cryptographic algorithms, key sizes, modes, KDFs, JWT signing algorithms,
and negotiated TLS protocols/cipher suites at runtime, deduplicates by call-site
with near-zero overhead, streams batches to `POST /api/crypto` on kova-server,
and can write standalone CycloneDX 1.6 CBOM JSON files (`--cbom` / `IAST_CBOM_OUTPUT`).

Pure Python stdlib only. Third-party crypto libraries (`cryptography`, `bcrypt`,
`argon2`) are hooked lazily via `importhook.when_imported` without importing them.
"""

from __future__ import annotations

import atexit
import functools
import hashlib
import json
import os
import re
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from . import __version__, frames, importhook, log, sender
from .context import busy

_INTERVAL = 10.0  # seconds between background collector flushes
_MAX_ASSETS = 1000  # hard cap on distinct call-sites tracked per process

_lock = threading.Lock()
_pending: Dict[tuple, dict] = {}
_all: Dict[tuple, dict] = {}
_thread: Optional[threading.Thread] = None
_atexit_registered = False
_installed = False

_service = ""
_environment = ""
_release = ""
_output = ""
_collector = ""
_flush_on_request = False

_local = threading.local()

_CBOM_FILE = os.path.realpath(__file__)
_HASHES_FILE = os.path.realpath(os.path.join(os.path.dirname(__file__), "sinks", "hashes.py"))

_HASHLIB_CONSTRUCTORS = (
    ("md5", "MD5", 128),
    ("sha1", "SHA-1", 160),
    ("sha224", "SHA-224", 224),
    ("sha256", "SHA-256", 256),
    ("sha384", "SHA-384", 384),
    ("sha512", "SHA-512", 512),
    ("sha3_224", "SHA3-224", 224),
    ("sha3_256", "SHA3-256", 256),
    ("sha3_384", "SHA3-384", 384),
    ("sha3_512", "SHA3-512", 512),
    ("blake2b", "BLAKE2b", 512),
    ("blake2s", "BLAKE2s", 256),
    ("shake_128", "SHAKE128", 128),
    ("shake_256", "SHAKE256", 256),
)

_OIDS: Dict[str, str] = {
    "MD5": "1.2.840.113549.2.5",
    "SHA-1": "1.3.14.3.2.26",
    "SHA-224": "2.16.840.1.101.3.4.2.4",
    "SHA-256": "2.16.840.1.101.3.4.2.1",
    "SHA-384": "2.16.840.1.101.3.4.2.2",
    "SHA-512": "2.16.840.1.101.3.4.2.3",
    "SHA3-256": "2.16.840.1.101.3.4.2.8",
    "SHA3-384": "2.16.840.1.101.3.4.2.9",
    "SHA3-512": "2.16.840.1.101.3.4.2.10",
    "HMAC-MD5": "1.3.6.1.5.5.8.1.1",
    "HMAC-SHA1": "1.2.840.113549.2.7",
    "HMAC-SHA256": "1.2.840.113549.2.9",
    "HMAC-SHA384": "1.2.840.113549.2.10",
    "HMAC-SHA512": "1.2.840.113549.2.11",
    "AES-128-CBC": "2.16.840.1.101.3.4.1.2",
    "AES-128-GCM": "2.16.840.1.101.3.4.1.6",
    "AES-128-ECB": "2.16.840.1.101.3.4.1.1",
    "AES-192-CBC": "2.16.840.1.101.3.4.1.22",
    "AES-192-GCM": "2.16.840.1.101.3.4.1.26",
    "AES-256-CBC": "2.16.840.1.101.3.4.1.42",
    "AES-256-GCM": "2.16.840.1.101.3.4.1.46",
    "AES-256-ECB": "2.16.840.1.101.3.4.1.41",
    "3DES": "1.2.840.113549.3.7",
    "DES": "1.3.14.3.2.7",
    "RC4": "1.2.840.113549.3.4",
    "CHACHA20-POLY1305": "1.2.840.113549.1.9.16.3.18",
    "RSA": "1.2.840.113549.1.1.1",
    "ECDSA": "1.2.840.10045.2.1",
    "ED25519": "1.3.101.112",
    "ED448": "1.3.101.113",
    "X25519": "1.3.101.110",
    "X448": "1.3.101.111",
    "PBKDF2": "1.2.840.113549.1.5.12",
    "SCRYPT": "1.3.6.1.4.1.11591.4.11",
    "ARGON2ID": "1.3.6.1.4.1.11591.4.12",
}

_BITS_RE = re.compile(r"(?:^|[-_/])(56|64|112|128|160|192|224|256|384|512|1024|2048|3072|4096|8192)(?:$|[-_/])")
_PQC_TOKENS = ("ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium", "slh-dsa", "sphincs")
_WEAK_TLS_SUITE_TOKENS = ("rc4", "3des", "des_cbc", "_des_", "null", "export", "md5", "anon")


@contextmanager
def _suppress():
    depth = getattr(_local, "depth", 0)
    _local.depth = depth + 1
    try:
        yield
    finally:
        _local.depth = depth


def _is_suppressed() -> bool:
    return getattr(_local, "depth", 0) > 0


def _caller_location(allow_agent: bool = False) -> Optional[Tuple[str, int, str]]:
    """Find the nearest application frame (or non-agent frame). Returns None for internal agent/frozen calls."""
    try:
        frame = sys._getframe(2)
    except ValueError:
        return ("", 0, "")

    checked_direct = False
    first_non_agent: Optional[Tuple[str, int, str]] = None
    first_app: Optional[Tuple[str, int, str]] = None
    steps = 0

    while frame is not None and steps < 28:
        code = frame.f_code
        filename = code.co_filename or ""
        if filename:
            real = os.path.realpath(filename) if not filename.startswith("<") else filename
            if real == _CBOM_FILE or real == _HASHES_FILE:
                frame = frame.f_back
                steps += 1
                continue
        if filename.startswith("<frozen "):
            if not checked_direct:
                return None  # Python importlib bootstrap hashing bytecode
            frame = frame.f_back
            steps += 1
            continue

        k = frames.kind(filename)
        if not checked_direct:
            checked_direct = True
            if k == frames.AGENT and not allow_agent:
                return None  # Kova internal crypto (sarif, api_security, sender, etc.)

        if k != frames.AGENT:
            loc = (frames.display_path(filename), frame.f_lineno, frames.function_name(code))
            if first_non_agent is None:
                first_non_agent = loc
            if k == frames.APP:
                first_app = loc
                break
        frame = frame.f_back
        steps += 1

    return first_app or first_non_agent or ("", 0, "")


def _clean_hash_name(raw) -> str:
    if isinstance(raw, str):
        text = raw.strip()
    else:
        text = str(getattr(raw, "name", None) or getattr(raw, "__name__", None) or "").strip()
    low = text.lower()
    if low.startswith("openssl_"):
        text = text[8:]
        low = text.lower()
    aliases = {
        "md5": "MD5",
        "md4": "MD4",
        "sha1": "SHA-1",
        "sha-1": "SHA-1",
        "sha224": "SHA-224",
        "sha-224": "SHA-224",
        "sha256": "SHA-256",
        "sha-256": "SHA-256",
        "sha384": "SHA-384",
        "sha-384": "SHA-384",
        "sha512": "SHA-512",
        "sha-512": "SHA-512",
        "sha3_224": "SHA3-224",
        "sha3-224": "SHA3-224",
        "sha3_256": "SHA3-256",
        "sha3-256": "SHA3-256",
        "sha3_384": "SHA3-384",
        "sha3-384": "SHA3-384",
        "sha3_512": "SHA3-512",
        "sha3-512": "SHA3-512",
        "blake2b": "BLAKE2b",
        "blake2s": "BLAKE2s",
    }
    return aliases.get(low, text.upper() if text else "UNKNOWN")


def _tls_version(raw: Optional[str]) -> Optional[str]:
    text = (raw or "").strip().lower()
    if not text:
        return None
    if "1.3" in text:
        return "1.3"
    if "1.2" in text:
        return "1.2"
    if "1.1" in text:
        return "1.1"
    if "1.0" in text or text in ("tlsv1", "tls1", "tls 1"):
        return "1.0"
    if "ssl" in text:
        return text.upper()
    return raw.strip()[:32]


def configure(service: str = "", environment: str = "", release: str = "",
              output: str = "", collector: str = "", flush_on_request: bool = False) -> None:
    global _service, _environment, _release, _output, _collector, _flush_on_request, _atexit_registered
    with _lock:
        _service = (service or "").strip()
        _environment = (environment or "").strip()
        _release = (release or "").strip()
        _output = (output or "").strip()
        _collector = (collector or "").strip()
        _flush_on_request = bool(flush_on_request)
        if (_collector or _output) and not _atexit_registered:
            atexit.register(_on_exit)
            _atexit_registered = True


def record(
    algorithm: str,
    *,
    asset_type: str = "algorithm",
    name: Optional[str] = None,
    primitive: str = "other",
    mode: Optional[str] = None,
    key_bits: Optional[int] = None,
    protocol_version: Optional[str] = None,
    cipher_suite: Optional[str] = None,
    target: Optional[str] = None,
    library: Optional[str] = None,
    api: Optional[str] = None,
    location: Optional[Tuple[str, int, str]] = None,
    allow_while_busy: bool = False,
) -> None:
    """Record one runtime cryptographic observation, deduplicated per call-site."""
    if sys.is_finalizing() or _is_suppressed():
        return
    if not allow_while_busy and busy():
        return
    alg = (algorithm or "").strip()
    if not alg:
        return

    if location is None:
        loc = _caller_location(allow_agent=allow_while_busy)
        if loc is None:
            return
        file_path, line_no, func_name = loc
    else:
        file_path, line_no, func_name = location
        file_path = frames.display_path(file_path) if file_path else ""
        line_no = int(line_no or 0)
        func_name = str(func_name or "")

    mode_clean = mode.strip().lower() if isinstance(mode, str) and mode.strip() else None
    bits_clean = int(key_bits) if isinstance(key_bits, int) and key_bits > 0 else None
    display_name = (name or alg).strip()

    key = (
        asset_type,
        alg,
        primitive,
        mode_clean or "",
        bits_clean or 0,
        protocol_version or "",
        cipher_suite or "",
        target or "",
        library or "",
        api or "",
        file_path,
        line_no,
        func_name,
    )

    with _lock:
        _start_locked()
        existing = _pending.get(key)
        if existing is not None:
            existing["uses"] += 1
        elif len(_pending) < _MAX_ASSETS:
            _pending[key] = _make_entry(
                asset_type, display_name, alg, primitive, mode_clean, bits_clean,
                protocol_version, cipher_suite, target, library, api, file_path, line_no, func_name,
            )

        life = _all.get(key)
        if life is not None:
            life["uses"] += 1
        elif len(_all) < _MAX_ASSETS:
            _all[key] = _make_entry(
                asset_type, display_name, alg, primitive, mode_clean, bits_clean,
                protocol_version, cipher_suite, target, library, api, file_path, line_no, func_name,
            )


def _make_entry(
    asset_type: str,
    name: str,
    algorithm: str,
    primitive: str,
    mode: Optional[str],
    key_bits: Optional[int],
    protocol_version: Optional[str],
    cipher_suite: Optional[str],
    target: Optional[str],
    library: Optional[str],
    api: Optional[str],
    file_path: str,
    line_no: int,
    func_name: str,
) -> dict:
    entry: dict = {
        "asset_type": asset_type,
        "name": name,
        "algorithm": algorithm,
        "primitive": primitive,
        "uses": 1,
    }
    if mode:
        entry["mode"] = mode
    if key_bits:
        entry["key_bits"] = key_bits
    if protocol_version:
        entry["protocol_version"] = protocol_version
    if cipher_suite:
        entry["cipher_suite"] = cipher_suite
    if target:
        entry["target"] = target
    if library:
        entry["library"] = library
    if api:
        entry["api"] = api
    if file_path:
        entry["file"] = file_path
    if line_no:
        entry["line"] = line_no
    if func_name:
        entry["function"] = func_name
    return entry


def record_jwt(alg: str, location: Optional[Tuple[str, int, str]] = None) -> None:
    """Record a JWT signing algorithm observed in an accepted HTTP request."""
    clean = (alg or "").strip()
    if not clean:
        return
    low = clean.lower()
    if low in ("hs256", "hs384", "hs512"):
        prim = "mac"
        bits = int(low[2:])
        label = clean.upper()
    elif low in ("es256", "es384", "es512"):
        prim = "signature"
        bits = int(low[2:])
        label = clean.upper()
    elif low in ("rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "eddsa"):
        prim = "signature"
        bits = 256 if low == "eddsa" else None
        label = "EdDSA" if low == "eddsa" else clean.upper()
    elif low == "none":
        prim = "signature"
        bits = None
        label = "none"
    else:
        prim = "signature"
        bits = None
        label = clean
    record(
        label,
        asset_type="algorithm",
        name=f"JWT {label}",
        primitive=prim,
        key_bits=bits,
        library="jwt",
        api="JWT header.alg",
        location=location,
        allow_while_busy=True,
    )


def take() -> List[dict]:
    """Drain pending crypto observations since the last flush."""
    global _pending
    with _lock:
        drained, _pending = _pending, {}
    return [dict(v) for v in drained.values()]


def snapshot() -> List[dict]:
    """Return a copy of all crypto assets observed during this process lifetime."""
    with _lock:
        return [dict(v) for v in _all.values()]


def _put_back(assets: List[dict]) -> None:
    with _lock:
        for item in assets:
            key = (
                item.get("asset_type", "algorithm"),
                item.get("algorithm", ""),
                item.get("primitive", "other"),
                item.get("mode") or "",
                item.get("key_bits") or 0,
                item.get("protocol_version") or "",
                item.get("cipher_suite") or "",
                item.get("target") or "",
                item.get("library") or "",
                item.get("api") or "",
                item.get("file") or "",
                item.get("line") or 0,
                item.get("function") or "",
            )
            existing = _pending.get(key)
            if existing is not None:
                existing["uses"] += int(item.get("uses") or 1)
            elif len(_pending) < _MAX_ASSETS:
                _pending[key] = dict(item)


def report(timeout: Optional[float] = None) -> None:
    """Flush accumulated crypto assets to `POST /api/crypto` on the collector."""
    if not _collector:
        return
    assets = take()
    if not assets:
        return
    from .sinks import _script_name

    service = _service or _script_name()
    try:
        sender.post_crypto(service, assets, timeout=timeout)
    except Exception:
        _put_back(assets)
        log.exception("could not send %d crypto asset(s) to collector", len(assets))


def _start_locked() -> None:
    global _thread, _atexit_registered
    if sys.is_finalizing():
        return
    if _collector and not _flush_on_request and (_thread is None or not _thread.is_alive()):
        _thread = threading.Thread(target=_loop, name="iast-cbom", daemon=True)
        _thread.start()
    if (_collector or _output) and not _atexit_registered:
        atexit.register(_on_exit)
        _atexit_registered = True


def _loop() -> None:
    while True:
        time.sleep(_INTERVAL)
        report()


def _on_exit() -> None:
    try:
        if _output and _output != "/dev/null":
            write_cbom(_output)
    except Exception:
        log.exception("could not write CBOM to %s", _output)
    try:
        if _collector:
            report(timeout=2.0)
    except Exception:
        log.exception("could not flush CBOM on exit")


def reset() -> None:
    """Clear accumulated CBOM state (primarily for tests)."""
    global _pending, _all, _service, _environment, _release, _output, _collector, _flush_on_request
    with _lock:
        _pending = {}
        _all = {}
        _service = ""
        _environment = ""
        _release = ""
        _output = ""
        _collector = ""
        _flush_on_request = False


# ── Local CycloneDX 1.6 CBOM classifier & writer (zero server dependency) ──


def _classify_local(asset: dict) -> Tuple[str, str, int, int, str]:
    """Return (risk, pqc_status, nist_level, classical_bits, reason) matching collector rules."""
    asset_type = asset.get("asset_type") or "algorithm"
    alg = asset.get("algorithm") or ""
    low = alg.lower().replace("_", "-")
    prim = asset.get("primitive") or "other"
    mode = (asset.get("mode") or "").lower()
    bits = asset.get("key_bits")
    proto_ver = asset.get("protocol_version") or ""
    suite = (asset.get("cipher_suite") or "").lower()

    if asset_type == "protocol" or prim == "tls":
        if any(tok in low or tok in suite for tok in _PQC_TOKENS):
            return ("quantum-safe", "ready", 3, 256, f"Hybrid post-quantum TLS ({proto_ver or alg}).")
        if proto_ver in ("1.0", "1.1") or "ssl" in proto_ver.lower():
            return ("weak", "broken", 0, 0, f"Deprecated TLS/SSL protocol ({proto_ver}) prohibited by RFC 8996.")
        if any(tok in suite for tok in _WEAK_TLS_SUITE_TOKENS):
            return ("weak", "broken", 0, 0, f"TLS negotiated a weak cipher suite ({asset.get('cipher_suite')}).")
        return ("quantum-vulnerable", "migrate", 0, 128,
                f"Classical TLS {proto_ver or ''} key exchange is vulnerable to harvest-now-decrypt-later.")

    if low == "none":
        return ("weak", "broken", 0, 0, "Unsigned algorithm ('none') provides no cryptographic protection.")
    if any(tok in low for tok in _PQC_TOKENS):
        return ("quantum-safe", "ready", 3, 256, f"NIST-standardized post-quantum algorithm ({alg}).")
    if any(w in low for w in ("md5", "md4", "md2")) or low in ("sha-1", "sha1", "hmac-sha1", "hmac-sha-1") \
            or low.startswith("pbkdf2-hmac-sha1") or low.startswith("pbkdf2-hmac-md5"):
        return ("weak", "broken", 0, 0, f"Broken hash/MAC construction ({alg}).")
    if any(w in low for w in ("rc4", "arc4", "rc2", "blowfish", "3des", "desede")) or low == "des" \
            or low.startswith("des-") or low.startswith("des/"):
        return ("weak", "broken", 0, 56, f"Deprecated or weak symmetric cipher ({alg}).")
    if mode == "ecb":
        return ("weak", "broken", 0, 0, "ECB block mode leaks plaintext structure across identical blocks.")
    if any(k in low for k in ("rsa", "ecdsa", "ed25519", "ed448", "x25519", "x448", "ecdh",
                              "rs256", "rs384", "rs512", "ps256", "ps384", "ps512",
                              "es256", "es384", "es512", "eddsa")):
        if "rsa" in low and bits and bits < 2048:
            return ("weak", "broken", 0, 80, f"RSA-{bits} is below the NIST 2048-bit minimum.")
        return ("quantum-vulnerable", "migrate", 0, 128,
                f"Classical public-key primitive ({alg}) is vulnerable to Shor's algorithm.")
    if prim in ("hash", "mac", "kdf", "ae", "block-cipher", "stream-cipher"):
        if bits is None:
            if "512" in low or "blake2b" in low:
                bits = 512
            elif "384" in low:
                bits = 384
            elif "224" in low:
                bits = 224
            elif "256" in low or "blake2s" in low:
                bits = 256
            else:
                m = _BITS_RE.search(alg)
                bits = int(m.group(1)) if m else 256
        nist = 5 if bits >= 256 else 1
        return ("quantum-safe", "ready", nist, bits,
                f"Modern symmetric/hash/KDF primitive ({alg}) retains security against Grover's algorithm.")
    return ("quantum-safe", "ready", 1, bits or 128, f"Observed cryptographic primitive ({alg}).")


def _oid_for(alg: str) -> Optional[str]:
    up = (alg or "").upper()
    if up in _OIDS:
        return _OIDS[up]
    if up.startswith("RSA"):
        return _OIDS["RSA"]
    if up.startswith("ECDSA"):
        return _OIDS["ECDSA"]
    if up.startswith("PBKDF2"):
        return _OIDS["PBKDF2"]
    return None


def _crypto_functions(prim: str) -> List[str]:
    return {
        "hash": ["digest"],
        "mac": ["tag", "verify"],
        "kdf": ["keyderive"],
        "ae": ["encrypt", "decrypt", "tag"],
        "block-cipher": ["encrypt", "decrypt"],
        "stream-cipher": ["encrypt", "decrypt"],
        "signature": ["sign", "verify"],
        "pke": ["encrypt", "decrypt", "keygen"],
        "key-agree": ["keyderive"],
    }.get(prim, ["other"])


def to_cyclonedx(assets: Optional[Sequence[dict]] = None, service: Optional[str] = None) -> dict:
    """Build a CycloneDX 1.6 CBOM dictionary from observed assets."""
    items = snapshot() if assets is None else list(assets)
    from .sinks import _script_name

    svc = (service if service is not None else _service) or _script_name()
    components: List[dict] = []

    with _suppress():
        for asset in items:
            asset_type = asset.get("asset_type") or "algorithm"
            alg = asset.get("algorithm") or asset.get("name") or "UNKNOWN"
            prim = asset.get("primitive") or "other"
            mode = asset.get("mode")
            key_bits = asset.get("key_bits")
            proto_ver = asset.get("protocol_version")
            suite = asset.get("cipher_suite")
            risk, pqc_status, nist_level, classical_bits, reason = _classify_local(asset)

            seed = "|".join(str(x or "") for x in (
                svc, asset_type, alg, prim, mode, key_bits, proto_ver, suite,
                asset.get("file"), asset.get("line"), asset.get("function"),
            ))
            bom_ref = "crypto-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

            if asset_type == "protocol" or prim == "tls":
                display_name = f"TLSv{proto_ver}" if proto_ver else (asset.get("name") or alg)
                proto_props: dict = {"type": "tls"}
                if proto_ver:
                    proto_props["version"] = proto_ver
                if suite:
                    proto_props["cipherSuites"] = [{"name": suite}]
                crypto_props: dict = {
                    "assetType": "protocol",
                    "protocolProperties": proto_props,
                }
            else:
                display_name = asset.get("name") or alg
                cdx_prim = prim if prim in (
                    "hash", "block-cipher", "stream-cipher", "ae", "mac", "kdf", "pke", "signature", "key-agree", "other"
                ) else "other"
                alg_props: dict = {
                    "primitive": cdx_prim,
                    "cryptoFunctions": _crypto_functions(cdx_prim),
                    "nistQuantumSecurityLevel": nist_level,
                }
                if key_bits:
                    alg_props["parameterSetIdentifier"] = str(int(key_bits))
                if mode:
                    alg_props["mode"] = mode
                if classical_bits:
                    alg_props["classicalSecurityLevel"] = classical_bits
                crypto_props = {
                    "assetType": "algorithm",
                    "algorithmProperties": alg_props,
                }
                oid = _oid_for(alg)
                if oid:
                    crypto_props["oid"] = oid

            props = [
                {"name": "kova:risk", "value": risk},
                {"name": "kova:pqc_status", "value": pqc_status},
                {"name": "kova:service", "value": svc},
                {"name": "kova:language", "value": "python"},
            ]
            if _environment:
                props.append({"name": "kova:environment", "value": _environment})
            if _release:
                props.append({"name": "kova:release", "value": _release})
            for k, label in (("library", "kova:library"), ("api", "kova:api"), ("target", "kova:target")):
                if asset.get(k):
                    props.append({"name": label, "value": str(asset[k])})
            props.append({"name": "kova:reason", "value": reason})
            if asset.get("uses"):
                props.append({"name": "kova:uses", "value": str(int(asset["uses"]))})

            comp: dict = {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": display_name,
                "cryptoProperties": crypto_props,
                "properties": props,
            }
            if asset.get("file"):
                occ: dict = {"location": asset["file"]}
                if asset.get("line"):
                    occ["line"] = int(asset["line"])
                if asset.get("function"):
                    occ["symbol"] = asset["function"]
                comp["evidence"] = {"occurrences": [occ]}
            components.append(comp)

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "kova",
                    "version": __version__,
                    "description": "Zero-code Runtime IAST + RASP + CBOM agent",
                }],
            },
            "component": {
                "type": "application",
                "name": svc,
            },
        },
        "components": components,
    }


def write_cbom(path: str, assets: Optional[Sequence[dict]] = None, service: Optional[str] = None) -> dict:
    """Write a CycloneDX 1.6 CBOM JSON document atomically to `path`."""
    doc = to_cyclonedx(assets=assets, service=service)
    dest = os.path.abspath(path)
    parent = os.path.dirname(dest)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{dest}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, dest)
    return doc


# ── Runtime hooks (stdlib + optional lazy third-party libraries) ──


def install() -> None:
    """Install Python stdlib and lazy third-party cryptographic hooks."""
    global _installed
    with _lock:
        if _installed:
            return
        _installed = True

    importhook.when_imported("hashlib", _patch_hashlib)
    importhook.when_imported("hmac", _patch_hmac)
    importhook.when_imported("ssl", _patch_ssl)

    # Optional third-party libraries: hooked lazily ONLY if the app imports them.
    importhook.when_imported("cryptography.hazmat.primitives.ciphers.aead", _patch_crypto_aead)
    importhook.when_imported("cryptography.hazmat.primitives.ciphers", _patch_crypto_cipher)
    importhook.when_imported("cryptography.fernet", _patch_crypto_fernet)
    importhook.when_imported("cryptography.hazmat.primitives.asymmetric.rsa", _patch_crypto_rsa)
    importhook.when_imported("cryptography.hazmat.primitives.asymmetric.ec", _patch_crypto_ec)
    importhook.when_imported("cryptography.hazmat.primitives.asymmetric.ed25519", _patch_crypto_ed25519)
    importhook.when_imported("bcrypt", _patch_bcrypt)
    importhook.when_imported("argon2", _patch_argon2)


def _patch_hashlib(mod) -> None:
    for fn_name, label, bits in _HASHLIB_CONSTRUCTORS:
        orig = getattr(mod, fn_name, None)
        if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
            continue
        setattr(mod, fn_name, _wrap_hash_fn(orig, label, bits, f"hashlib.{fn_name}"))

    orig_new = getattr(mod, "new", None)
    if orig_new is not None and not getattr(orig_new, "_kova_cbom_wrapped", False):
        @functools.wraps(orig_new)
        def wrapped_new(name, *args, **kwargs):
            if kwargs.get("usedforsecurity", True) is not False:
                canon = _clean_hash_name(name)
                record(canon, primitive="hash", library="hashlib", api=f"hashlib.new({name})")
            with _suppress():
                return orig_new(name, *args, **kwargs)

        wrapped_new._kova_cbom_wrapped = True
        mod.new = wrapped_new

    orig_pbkdf2 = getattr(mod, "pbkdf2_hmac", None)
    if orig_pbkdf2 is not None and not getattr(orig_pbkdf2, "_kova_cbom_wrapped", False):
        @functools.wraps(orig_pbkdf2)
        def wrapped_pbkdf2(hash_name, password, salt, iterations, dklen=None):
            h = _clean_hash_name(hash_name).replace("-", "")
            bits = int(dklen) * 8 if isinstance(dklen, int) and dklen > 0 else None
            record(
                f"PBKDF2-HMAC-{h}",
                primitive="kdf",
                key_bits=bits,
                library="hashlib",
                api="hashlib.pbkdf2_hmac",
            )
            with _suppress():
                return orig_pbkdf2(hash_name, password, salt, iterations, dklen=dklen)

        wrapped_pbkdf2._kova_cbom_wrapped = True
        mod.pbkdf2_hmac = wrapped_pbkdf2

    orig_scrypt = getattr(mod, "scrypt", None)
    if orig_scrypt is not None and not getattr(orig_scrypt, "_kova_cbom_wrapped", False):
        @functools.wraps(orig_scrypt)
        def wrapped_scrypt(password, *args, **kwargs):
            dklen = kwargs.get("dklen", 64)
            bits = int(dklen) * 8 if isinstance(dklen, int) and dklen > 0 else 512
            record("scrypt", primitive="kdf", key_bits=bits, library="hashlib", api="hashlib.scrypt")
            with _suppress():
                return orig_scrypt(password, *args, **kwargs)

        wrapped_scrypt._kova_cbom_wrapped = True
        mod.scrypt = wrapped_scrypt


def _wrap_hash_fn(orig, label: str, bits: int, api: str):
    @functools.wraps(orig)
    def wrapped(*args, **kwargs):
        if kwargs.get("usedforsecurity", True) is not False:
            record(label, primitive="hash", key_bits=bits, library="hashlib", api=api)
        with _suppress():
            return orig(*args, **kwargs)

    wrapped._kova_cbom_wrapped = True
    return wrapped


def _patch_hmac(mod) -> None:
    orig_new = getattr(mod, "new", None)
    if orig_new is not None and not getattr(orig_new, "_kova_cbom_wrapped", False):
        @functools.wraps(orig_new)
        def wrapped_new(key, msg=None, digestmod=""):
            digest_label = _clean_hash_name(digestmod).replace("-", "") if digestmod else "MD5"
            record(f"HMAC-{digest_label}", primitive="mac", library="hmac", api="hmac.new")
            with _suppress():
                return orig_new(key, msg, digestmod)

        wrapped_new._kova_cbom_wrapped = True
        mod.new = wrapped_new

    orig_digest = getattr(mod, "digest", None)
    if orig_digest is not None and not getattr(orig_digest, "_kova_cbom_wrapped", False):
        @functools.wraps(orig_digest)
        def wrapped_digest(key, msg, digest):
            digest_label = _clean_hash_name(digest).replace("-", "")
            record(f"HMAC-{digest_label}", primitive="mac", library="hmac", api="hmac.digest")
            with _suppress():
                return orig_digest(key, msg, digest)

        wrapped_digest._kova_cbom_wrapped = True
        mod.digest = wrapped_digest


def _patch_ssl(mod) -> None:
    sock_cls = getattr(mod, "SSLSocket", None)
    if sock_cls is None:
        return
    orig = getattr(sock_cls, "do_handshake", None)
    if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
        return

    @functools.wraps(orig)
    def wrapped_handshake(self, *args, **kwargs):
        result = orig(self, *args, **kwargs)
        try:
            ver_raw = self.version()
            cipher_info = self.cipher()
            suite = cipher_info[0] if isinstance(cipher_info, tuple) and len(cipher_info) >= 1 else None
            bits = cipher_info[2] if isinstance(cipher_info, tuple) and len(cipher_info) >= 3 else None
            host = getattr(self, "server_hostname", None) or ""
            target = ""
            try:
                peer = self.getpeername()
                if isinstance(peer, tuple) and len(peer) >= 2:
                    target = f"{host or peer[0]}:{peer[1]}"
            except Exception:
                target = host
            ver = _tls_version(ver_raw)
            display = f"TLSv{ver}" if ver and ver[0].isdigit() else (ver_raw or "TLS")
            record(
                display,
                asset_type="protocol",
                name=display,
                primitive="tls",
                protocol_version=ver,
                cipher_suite=suite,
                key_bits=bits if isinstance(bits, int) else None,
                target=target or None,
                library="ssl",
                api="ssl.SSLSocket.do_handshake",
            )
        except Exception:
            pass
        return result

    wrapped_handshake._kova_cbom_wrapped = True
    sock_cls.do_handshake = wrapped_handshake


def _patch_crypto_aead(mod) -> None:
    specs = (
        ("AESGCM", "AES", "gcm"),
        ("AESCCM", "AES", "ccm"),
        ("AESOCB3", "AES", "ocb"),
        ("ChaCha20Poly1305", "ChaCha20-Poly1305", None),
    )
    for cls_name, base_alg, mode in specs:
        cls = getattr(mod, cls_name, None)
        if cls is None:
            continue
        orig = getattr(cls, "__init__", None)
        if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
            continue

        def _make_init(orig_fn, cname, balg, cmode):
            @functools.wraps(orig_fn)
            def wrapped_init(self, key, *args, **kwargs):
                bits = len(key) * 8 if isinstance(key, (bytes, bytearray, memoryview)) else None
                alg_name = f"{balg}-{bits}-{cmode.upper()}" if (balg == "AES" and bits and cmode) else balg
                record(
                    alg_name,
                    primitive="ae",
                    mode=cmode,
                    key_bits=bits,
                    library="cryptography",
                    api=f"cryptography.aead.{cname}",
                )
                return orig_fn(self, key, *args, **kwargs)

            wrapped_init._kova_cbom_wrapped = True
            return wrapped_init

        cls.__init__ = _make_init(orig, cls_name, base_alg, mode)


def _patch_crypto_cipher(mod) -> None:
    cls = getattr(mod, "Cipher", None)
    if cls is None:
        return
    orig = getattr(cls, "__init__", None)
    if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
        return

    @functools.wraps(orig)
    def wrapped_init(self, algorithm, mode, *args, **kwargs):
        try:
            alg_base = str(getattr(algorithm, "name", "") or type(algorithm).__name__).strip()
            bits = getattr(algorithm, "key_size", None)
            mode_name = str(getattr(mode, "name", "") or "").strip().lower() or None
            if alg_base.upper() == "AES" and bits and mode_name:
                alg_label = f"AES-{bits}-{mode_name.upper()}"
            elif alg_base and mode_name:
                alg_label = f"{alg_base}-{mode_name.upper()}"
            else:
                alg_label = alg_base or "UNKNOWN"
            prim = "ae" if mode_name in ("gcm", "ccm", "ocb") else (
                "stream-cipher" if "chacha" in alg_label.lower() or "arc4" in alg_label.lower() else "block-cipher"
            )
            record(
                alg_label,
                primitive=prim,
                mode=mode_name,
                key_bits=bits if isinstance(bits, int) else None,
                library="cryptography",
                api="cryptography.ciphers.Cipher",
            )
        except Exception:
            pass
        return orig(self, algorithm, mode, *args, **kwargs)

    wrapped_init._kova_cbom_wrapped = True
    cls.__init__ = wrapped_init


def _patch_crypto_fernet(mod) -> None:
    cls = getattr(mod, "Fernet", None)
    if cls is None:
        return
    orig = getattr(cls, "__init__", None)
    if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
        return

    @functools.wraps(orig)
    def wrapped_init(self, key, *args, **kwargs):
        record(
            "AES-128-CBC",
            name="Fernet (AES-128-CBC + HMAC-SHA256)",
            primitive="ae",
            mode="cbc",
            key_bits=128,
            library="cryptography",
            api="cryptography.fernet.Fernet",
        )
        return orig(self, key, *args, **kwargs)

    wrapped_init._kova_cbom_wrapped = True
    cls.__init__ = wrapped_init


def _patch_crypto_rsa(mod) -> None:
    orig = getattr(mod, "generate_private_key", None)
    if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
        return

    @functools.wraps(orig)
    def wrapped_gen(*args, **kwargs):
        bits = kwargs.get("key_size")
        if bits is None and len(args) >= 2:
            bits = args[1]
        bits_int = int(bits) if isinstance(bits, int) else None
        label = f"RSA-{bits_int}" if bits_int else "RSA"
        record(label, primitive="pke", key_bits=bits_int, library="cryptography", api="rsa.generate_private_key")
        return orig(*args, **kwargs)

    wrapped_gen._kova_cbom_wrapped = True
    mod.generate_private_key = wrapped_gen


def _patch_crypto_ec(mod) -> None:
    orig = getattr(mod, "generate_private_key", None)
    if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
        return

    @functools.wraps(orig)
    def wrapped_gen(curve, *args, **kwargs):
        curve_name = getattr(curve, "name", None) or type(curve).__name__
        bits = getattr(curve, "key_size", None)
        record(
            f"ECDSA-{curve_name}",
            primitive="signature",
            key_bits=bits if isinstance(bits, int) else None,
            library="cryptography",
            api="ec.generate_private_key",
        )
        return orig(curve, *args, **kwargs)

    wrapped_gen._kova_cbom_wrapped = True
    mod.generate_private_key = wrapped_gen


def _patch_crypto_ed25519(mod) -> None:
    cls = getattr(mod, "Ed25519PrivateKey", None)
    if cls is None:
        return
    orig = getattr(cls, "generate", None)
    if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
        return

    @classmethod
    def wrapped_gen(klass, *args, **kwargs):
        record("Ed25519", primitive="signature", key_bits=256, library="cryptography", api="Ed25519PrivateKey.generate")
        return orig(*args, **kwargs)

    wrapped_gen.__func__._kova_cbom_wrapped = True
    cls.generate = wrapped_gen


def _patch_bcrypt(mod) -> None:
    orig = getattr(mod, "hashpw", None)
    if orig is not None and not getattr(orig, "_kova_cbom_wrapped", False):
        @functools.wraps(orig)
        def wrapped_hashpw(*args, **kwargs):
            record("bcrypt", primitive="kdf", library="bcrypt", api="bcrypt.hashpw")
            return orig(*args, **kwargs)

        wrapped_hashpw._kova_cbom_wrapped = True
        mod.hashpw = wrapped_hashpw


def _patch_argon2(mod) -> None:
    cls = getattr(mod, "PasswordHasher", None)
    if cls is None:
        return
    orig = getattr(cls, "hash", None)
    if orig is None or getattr(orig, "_kova_cbom_wrapped", False):
        return

    @functools.wraps(orig)
    def wrapped_hash(self, *args, **kwargs):
        alg = "Argon2id"
        t = getattr(self, "type", None)
        t_name = str(getattr(t, "name", "") or "").lower()
        if t_name == "i":
            alg = "Argon2i"
        elif t_name == "d":
            alg = "Argon2d"
        record(alg, primitive="kdf", library="argon2", api="argon2.PasswordHasher.hash")
        return orig(self, *args, **kwargs)

    wrapped_hash._kova_cbom_wrapped = True
    cls.hash = wrapped_hash


def _after_fork_in_child() -> None:
    global _lock, _pending, _all, _thread
    _lock = threading.Lock()
    _pending = {}
    _all = {}
    _thread = None


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
