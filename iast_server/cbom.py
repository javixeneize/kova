"""Runtime Cryptography Bill of Materials (CBOM) classifier & CycloneDX 1.6 exporter.

Pure Python stdlib (zero third-party dependencies). Classifies observed runtime
algorithms and negotiated TLS protocols into three clear posture tiers:

- `weak` (pqc_status="broken", nist_level=0): cryptographically broken or
  deprecated today (MD5, SHA-1, DES/3DES, RC4, ECB mode, RSA < 2048, DSA,
  TLS 1.0/1.1, JWT alg:none).
- `quantum-vulnerable` (pqc_status="migrate", nist_level=0): classically sound
  today but broken by quantum Shor's algorithm (RSA >= 2048, ECDSA, Ed25519,
  ECDH/X25519, DH, classical TLS 1.2/1.3 without hybrid PQC KEM).
- `quantum-safe` (pqc_status="ready", nist_level >= 1): symmetric ciphers with
  >= 128-bit keys (GCM/CBC/CTR/ChaCha20), modern hashes (SHA-256/384/512,
  SHA-3, BLAKE2), modern KDFs (PBKDF2-SHA256+, scrypt, Argon2, bcrypt),
  NIST PQC algorithms (ML-KEM, ML-DSA, SLH-DSA), and hybrid PQC TLS.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence

from . import __version__

CRYPTO_ASSET_TYPES = ("algorithm", "protocol", "certificate")
CRYPTO_PRIMITIVES = (
    "hash",
    "block-cipher",
    "stream-cipher",
    "ae",
    "mac",
    "kdf",
    "pke",
    "signature",
    "key-agree",
    "tls",
    "other",
)
CRYPTO_RISKS = ("weak", "quantum-vulnerable", "quantum-safe")

# Standard NIST / ISO OIDs for well-known cryptographic algorithms.
_ALGORITHM_OIDS: Dict[str, str] = {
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
    "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
}

_MODE_RE = re.compile(r"(?:^|[-_/])(gcm|cbc|ctr|ecb|ccm|cfb|ofb|ocb|xts)(?:$|[-_/])", re.IGNORECASE)
_BITS_RE = re.compile(r"(?:^|[-_/])(56|64|112|128|160|192|224|256|384|512|1024|2048|3072|4096|8192)(?:$|[-_/])")

_PQC_TOKENS = ("ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium", "slh-dsa", "sphincs", "falcon", "frodo")
_WEAK_TLS_SUITE_TOKENS = ("rc4", "3des", "des_cbc", "_des_", "null", "export", "md5", "anon")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_algorithm(raw: str) -> str:
    """Normalize common runtime spellings into crisp display names (e.g. sha256 -> SHA-256)."""
    text = (raw or "").strip()
    if not text:
        return "UNKNOWN"
    low = text.lower().replace("_", "-")
    aliases = {
        "md5": "MD5",
        "md4": "MD4",
        "md2": "MD2",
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
        "sha3-256": "SHA3-256",
        "sha3-384": "SHA3-384",
        "sha3-512": "SHA3-512",
        "blake2b": "BLAKE2b",
        "blake2s": "BLAKE2s",
        "hmacsha256": "HMAC-SHA256",
        "hmac-sha256": "HMAC-SHA256",
        "hmac-sha-256": "HMAC-SHA256",
        "hmacsha384": "HMAC-SHA384",
        "hmac-sha384": "HMAC-SHA384",
        "hmacsha512": "HMAC-SHA512",
        "hmac-sha512": "HMAC-SHA512",
        "hmacsha1": "HMAC-SHA1",
        "hmac-sha1": "HMAC-SHA1",
        "hmac-sha-1": "HMAC-SHA1",
        "hmacmd5": "HMAC-MD5",
        "hmac-md5": "HMAC-MD5",
        "desede": "3DES",
        "tripledes": "3DES",
        "3des": "3DES",
        "des": "DES",
        "rc4": "RC4",
        "arc4": "RC4",
        "arcfour": "RC4",
        "rc2": "RC2",
        "blowfish": "Blowfish",
        "chacha20-poly1305": "ChaCha20-Poly1305",
        "chacha20poly1305": "ChaCha20-Poly1305",
        "ed25519": "Ed25519",
        "ed448": "Ed448",
        "x25519": "X25519",
        "x448": "X448",
        "argon2id": "Argon2id",
        "argon2i": "Argon2i",
        "argon2d": "Argon2d",
        "bcrypt": "bcrypt",
        "scrypt": "scrypt",
    }
    if low in aliases:
        return aliases[low]
    if low.startswith("aes") and ("-" in low or "/" in text):
        return text.upper().replace("_", "-")
    if low in ("hs256", "hs384", "hs512", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512",
               "es256", "es384", "es512", "eddsa", "none"):
        return text.upper() if low != "none" else "none"
    return text


def infer_mode(algorithm: str, explicit_mode: Optional[str]) -> Optional[str]:
    if explicit_mode:
        m = explicit_mode.strip().lower()
        if m:
            return m
    match = _MODE_RE.search(algorithm or "")
    return match.group(1).lower() if match else None


def infer_key_bits(algorithm: str, primitive: str, explicit_bits: Optional[int]) -> Optional[int]:
    if explicit_bits is not None and explicit_bits > 0:
        return int(explicit_bits)
    low = (algorithm or "").lower().replace("_", "-")
    if "md5" in low or "md4" in low or "md2" in low:
        return 128
    if low in ("sha-1", "sha1", "hmac-sha1", "hmac-sha-1"):
        return 160
    if "chacha20" in low or "ed25519" in low or "x25519" in low:
        return 256
    if "ed448" in low or "x448" in low:
        return 448
    if low == "des" or low.startswith("des/") or low.startswith("des-"):
        return 56
    if "3des" in low or "desede" in low or "tripledes" in low:
        return 168
    if low in ("hs256", "es256"):
        return 256
    if low in ("hs384", "es384"):
        return 384
    if low in ("hs512", "es512"):
        return 512
    match = _BITS_RE.search(algorithm or "")
    if match:
        return int(match.group(1))
    return None


def infer_primitive(asset_type: str, algorithm: str, mode: Optional[str], explicit: Optional[str]) -> str:
    if explicit and explicit.strip().lower() in CRYPTO_PRIMITIVES:
        return explicit.strip().lower()
    if asset_type == "protocol":
        return "tls"
    low = (algorithm or "").lower().replace("_", "-")
    if low.startswith("tls") or low.startswith("ssl"):
        return "tls"
    if low.startswith("hmac") or low in ("hs256", "hs384", "hs512"):
        return "mac"
    if any(k in low for k in ("pbkdf2", "scrypt", "argon2", "bcrypt", "hkdf")):
        return "kdf"
    if any(k in low for k in ("md5", "md4", "md2", "sha-1", "sha1", "sha-224", "sha-256", "sha256",
                              "sha-384", "sha384", "sha-512", "sha512", "sha3", "blake2")):
        if not any(sig in low for sig in ("withrsa", "withecdsa", "withdsa", "rsa-", "ecdsa-")):
            return "hash"
    if mode in ("gcm", "ccm", "ocb") or "poly1305" in low or "fernet" in low:
        return "ae"
    if any(k in low for k in ("rc4", "arc4", "chacha20")):
        return "stream-cipher"
    if any(k in low for k in ("aes", "des", "3des", "desede", "blowfish", "rc2", "camellia")):
        return "block-cipher"
    if any(k in low for k in ("ed25519", "ed448", "eddsa", "ecdsa", "dsa", "ml-dsa", "slh-dsa",
                              "rs256", "rs384", "rs512", "ps256", "ps384", "ps512",
                              "es256", "es384", "es512", "withrsa", "withecdsa")):
        return "signature"
    if any(k in low for k in ("ecdh", "x25519", "x448", "dh", "ml-kem", "kyber")):
        return "key-agree"
    if "rsa" in low:
        return "pke"
    return "other"


def _normalize_tls_version(raw: Optional[str], algorithm: str) -> Optional[str]:
    text = (raw or "").strip()
    if not text:
        low = (algorithm or "").lower()
        if "1.3" in low or "tlsv1.3" in low:
            return "1.3"
        if "1.2" in low or "tlsv1.2" in low:
            return "1.2"
        if "1.1" in low or "tlsv1.1" in low:
            return "1.1"
        if "1.0" in low or "tlsv1.0" in low or low == "tlsv1":
            return "1.0"
        return None
    low = text.lower().replace("tlsv", "").replace("tls ", "").replace("tls", "").strip()
    if low in ("1.3", "1.2", "1.1", "1.0"):
        return low
    if low == "1":
        return "1.0"
    return text[:32]


def classify_crypto(
    asset_type: str,
    algorithm: str,
    primitive: str,
    mode: Optional[str] = None,
    key_bits: Optional[int] = None,
    protocol_version: Optional[str] = None,
    cipher_suite: Optional[str] = None,
) -> dict:
    """Classify cryptographic risk & post-quantum readiness (NIST IR 8547 / CNSA 2.0)."""
    alg = canonical_algorithm(algorithm)
    low = alg.lower().replace("_", "-")
    suite_low = (cipher_suite or alg).lower()
    m = (mode or "").lower()
    bits = key_bits or 0

    # 1. TLS / Protocol classification
    if asset_type == "protocol" or primitive == "tls":
        ver = _normalize_tls_version(protocol_version, alg)
        if ver and (ver in ("1.0", "1.1") or "ssl" in ver.lower() or "ssl" in low):
            return {
                "risk": "weak",
                "pqc_status": "broken",
                "nist_level": 0,
                "classical_bits": 0,
                "reason": f"Deprecated protocol TLS/SSL {ver} is vulnerable to downgrade and padding attacks; upgrade to TLS 1.3.",
            }
        if any(tok in suite_low for tok in _WEAK_TLS_SUITE_TOKENS):
            return {
                "risk": "weak",
                "pqc_status": "broken",
                "nist_level": 0,
                "classical_bits": 0,
                "reason": f"Weak TLS cipher suite ({cipher_suite or alg}) uses deprecated primitives; enforce AEAD suites (AES-GCM / ChaCha20-Poly1305).",
            }
        if any(tok in suite_low for tok in _PQC_TOKENS):
            return {
                "risk": "quantum-safe",
                "pqc_status": "ready",
                "nist_level": 3,
                "classical_bits": 256,
                "reason": f"TLS {ver or '1.3'} negotiated with hybrid post-quantum key exchange.",
            }
        return {
            "risk": "quantum-vulnerable",
            "pqc_status": "migrate",
            "nist_level": 0,
            "classical_bits": 128 if (bits and bits < 256) else 256,
            "reason": (
                f"TLS {ver or '1.2+'} relies on classical asymmetric key exchange (ECDHE/RSA), vulnerable to harvest-now-decrypt-later quantum attacks; "
                "plan hybrid PQC key exchange (e.g. X25519MLKEM768)."
            ),
        }

    # 2. Explicit Post-Quantum algorithms (NIST FIPS 203/204/205)
    if any(tok in low for tok in _PQC_TOKENS):
        lvl = 5 if ("1024" in low or "87" in low or "256" in low) else (3 if ("768" in low or "65" in low or "192" in low) else 1)
        return {
            "risk": "quantum-safe",
            "pqc_status": "ready",
            "nist_level": lvl,
            "classical_bits": 256 if lvl >= 5 else (192 if lvl == 3 else 128),
            "reason": f"{alg} is a NIST post-quantum cryptographic algorithm (NIST Level {lvl}).",
        }

    # 3. Broken / Weak algorithms today
    if low == "none" or low == "jwt-none":
        return {
            "risk": "weak",
            "pqc_status": "broken",
            "nist_level": 0,
            "classical_bits": 0,
            "reason": "Unsigned JWT (alg='none') provides zero integrity protection.",
        }
    if any(tok in low for tok in ("md2", "md4", "md5")):
        return {
            "risk": "weak",
            "pqc_status": "broken",
            "nist_level": 0,
            "classical_bits": 0,
            "reason": f"{alg} is cryptographically broken against collision attacks; replace with SHA-256, SHA-384, or SHA-3.",
        }
    if low in ("sha-1", "sha1", "sha1withrsa", "sha1withecdsa", "hmac-sha1", "hmac-sha-1") or (
        ("sha-1" in low or "sha1" in low) and "sha-128" not in low
    ):
        return {
            "risk": "weak",
            "pqc_status": "broken",
            "nist_level": 0,
            "classical_bits": 0,
            "reason": f"{alg} uses SHA-1, which is deprecated (chosen-prefix collisions); migrate to SHA-256 or SHA-384.",
        }
    if any(tok in low for tok in ("rc4", "arc4", "rc2", "blowfish", "3des", "desede", "tripledes")) or (
        low == "des" or low.startswith("des/") or low.startswith("des-")
    ):
        return {
            "risk": "weak",
            "pqc_status": "broken",
            "nist_level": 0,
            "classical_bits": 0,
            "reason": f"{alg} is a deprecated cipher vulnerable to practical cryptanalysis (Sweet32/biases); replace with AES-256-GCM or ChaCha20-Poly1305.",
        }
    if m == "ecb":
        return {
            "risk": "weak",
            "pqc_status": "broken",
            "nist_level": 0,
            "classical_bits": 0,
            "reason": f"{alg} uses ECB mode, which leaks plaintext patterns and provides no integrity; switch to AES-256-GCM.",
        }
    if low == "dsa" or low.endswith("withdsa"):
        return {
            "risk": "weak",
            "pqc_status": "broken",
            "nist_level": 0,
            "classical_bits": 0,
            "reason": "DSA is deprecated by NIST FIPS 186-5; migrate to ECDSA/Ed25519 now and plan for ML-DSA.",
        }
    if "rsa" in low and bits > 0 and bits < 2048:
        return {
            "risk": "weak",
            "pqc_status": "broken",
            "nist_level": 0,
            "classical_bits": 80,
            "reason": f"RSA-{bits} is below the 2048-bit minimum; immediately upgrade key size (>= 2048/3072-bit) and plan ML-KEM/ML-DSA migration.",
        }
    if ("ecdsa" in low or "ecdh" in low) and bits > 0 and bits < 224:
        return {
            "risk": "weak",
            "pqc_status": "broken",
            "nist_level": 0,
            "classical_bits": 80,
            "reason": f"{alg} ({bits}-bit curve) is too short; upgrade to P-256/P-384 and plan PQC migration.",
        }

    # 4. Classical asymmetric public-key crypto -> Quantum-vulnerable (Shor's algorithm)
    if primitive in ("pke", "signature", "key-agree") or any(
        tok in low for tok in ("rsa", "ecdsa", "ecdh", "ed25519", "ed448", "eddsa", "x25519", "x448",
                               "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "es256", "es384", "es512", "dh")
    ):
        c_bits = 128
        if "rsa" in low:
            c_bits = 112 if bits < 3072 else (128 if bits < 4096 else 152)
        elif bits >= 384 or "384" in low or "512" in low or "448" in low:
            c_bits = 192
        return {
            "risk": "quantum-vulnerable",
            "pqc_status": "migrate",
            "nist_level": 0,
            "classical_bits": c_bits,
            "reason": (
                f"{alg} is classically secure today but broken by quantum Shor's algorithm; "
                "inventory for NIST FIPS 203/204 (ML-KEM / ML-DSA) migration."
            ),
        }

    # 5. Modern symmetric ciphers, AEAD, hashes, MACs, KDFs -> Quantum-safe
    if bits >= 256 or any(tok in low for tok in ("256", "384", "512", "chacha20", "blake2", "argon2", "scrypt", "bcrypt")):
        lvl = 5 if (bits >= 256 or any(t in low for t in ("256", "512", "chacha20", "blake2b"))) else 3
        if "384" in low:
            lvl = 3
        elif low in ("sha-256", "sha3-256", "blake2s", "hmac-sha256", "hs256"):
            lvl = 2
        c_bits = 256 if lvl >= 5 else (192 if lvl == 3 else 128)
        return {
            "risk": "quantum-safe",
            "pqc_status": "ready",
            "nist_level": lvl,
            "classical_bits": c_bits,
            "reason": f"{alg} is strong classically and retains post-quantum security (NIST Level {lvl}).",
        }
    if bits >= 192 or "192" in low:
        return {
            "risk": "quantum-safe",
            "pqc_status": "ready",
            "nist_level": 3,
            "classical_bits": 192,
            "reason": f"{alg} provides strong classical and post-quantum security (NIST Level 3).",
        }
    if bits >= 128 or "128" in low or "fernet" in low:
        return {
            "risk": "quantum-safe",
            "pqc_status": "ready",
            "nist_level": 1,
            "classical_bits": 128,
            "reason": f"{alg} is safe today (NIST Level 1); consider 256-bit keys for long-term CNSA 2.0 compliance.",
        }

    return {
        "risk": "quantum-safe",
        "pqc_status": "ready",
        "nist_level": 1,
        "classical_bits": 128,
        "reason": f"Observed cryptographic primitive ({alg}).",
    }


def oid_for(algorithm: str) -> Optional[str]:
    canon = canonical_algorithm(algorithm).upper()
    if canon in _ALGORITHM_OIDS:
        return _ALGORITHM_OIDS[canon]
    if canon.startswith("RSA"):
        return _ALGORITHM_OIDS["RSA"]
    if canon.startswith("ECDSA"):
        return _ALGORITHM_OIDS["ECDSA"]
    if canon.startswith("PBKDF2"):
        return _ALGORITHM_OIDS["PBKDF2"]
    return None


def _crypto_functions(primitive: str) -> List[str]:
    mapping = {
        "hash": ["digest"],
        "mac": ["tag", "verify"],
        "kdf": ["keyderive"],
        "ae": ["encrypt", "decrypt", "tag"],
        "block-cipher": ["encrypt", "decrypt"],
        "stream-cipher": ["encrypt", "decrypt"],
        "signature": ["sign", "verify"],
        "pke": ["encrypt", "decrypt", "keygen"],
        "key-agree": ["keyderive"],
    }
    return mapping.get(primitive, ["other"])


def to_cyclonedx_cbom(assets: Sequence[dict], scope: str = "all", version: str = __version__) -> dict:
    """Serialize Kova runtime crypto assets into a CycloneDX 1.6 CBOM JSON document."""
    components: List[dict] = []
    for asset in assets:
        asset_type = asset.get("asset_type") or "algorithm"
        alg = canonical_algorithm(asset.get("algorithm") or asset.get("name") or "UNKNOWN")
        primitive = asset.get("primitive") or "other"
        mode = asset.get("mode")
        key_bits = asset.get("key_bits")
        proto_ver = asset.get("protocol_version")
        suite = asset.get("cipher_suite")
        risk = asset.get("risk") or "quantum-safe"
        pqc_status = asset.get("pqc_status") or "ready"
        nist_level = int(asset.get("nist_level") or 0)
        classical_bits = int(asset.get("classical_bits") or 0)

        ref_seed = "|".join(str(x or "") for x in (
            asset.get("service"), asset_type, alg, primitive, mode, key_bits,
            proto_ver, suite, asset.get("file"), asset.get("line"), asset.get("function"),
        ))
        bom_ref = "crypto-" + hashlib.sha256(ref_seed.encode("utf-8")).hexdigest()[:16]

        if asset_type == "protocol" or primitive == "tls":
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
            cdx_prim = primitive if primitive in (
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
            oid = oid_for(alg)
            if oid:
                crypto_props["oid"] = oid

        props = [
            {"name": "kova:risk", "value": risk},
            {"name": "kova:pqc_status", "value": pqc_status},
        ]
        for key, label in (
            ("service", "kova:service"),
            ("language", "kova:language"),
            ("environment", "kova:environment"),
            ("release", "kova:release"),
            ("library", "kova:library"),
            ("api", "kova:api"),
            ("target", "kova:target"),
            ("reason", "kova:reason"),
        ):
            val = asset.get(key)
            if val:
                props.append({"name": label, "value": str(val)})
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
            "timestamp": _now_iso(),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "kova",
                    "version": version,
                    "description": "Zero-code Runtime IAST + RASP + CBOM agent & collector",
                }],
            },
            "component": {
                "type": "application",
                "name": scope or "all",
            },
        },
        "components": components,
    }
