#!/usr/bin/env python3
"""Build reproducible AWS Lambda Layer ZIP archives for Kova (Python, Node.js, Java).

Each ZIP follows the exact AWS Lambda `/opt` layer layout and preserves POSIX executable bits
on `/opt/kova-lambda-wrapper` so functions attach Kova with zero code changes:

  - kova-python-layer.zip
      python/iast_agent/...
      kova-lambda-wrapper             (AWS_LAMBDA_EXEC_WRAPPER=/opt/kova-lambda-wrapper)

  - kova-nodejs-layer.zip
      nodejs/node_modules/@kova/agent/...
      kova-lambda-wrapper             (AWS_LAMBDA_EXEC_WRAPPER=/opt/kova-lambda-wrapper)

  - kova-java-layer.zip
      kova/kova-agent.jar             (JAVA_TOOL_OPTIONS=-javaagent:/opt/kova/kova-agent.jar)
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import zipfile
from typing import Iterable, List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(ROOT, "dist", "layers")
FIXED_ZIP_TIME = (2025, 1, 1, 0, 0, 0)

PYTHON_WRAPPER = """#!/bin/sh
# AWS Lambda Layer exec wrapper for Kova Python agent (/opt/kova-lambda-wrapper).
LAYER_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BOOTSTRAP="${LAYER_ROOT}/python/iast_agent/bootstrap"
if [ -n "${PYTHONPATH:-}" ]; then
  export PYTHONPATH="${BOOTSTRAP}:${PYTHONPATH}"
else
  export PYTHONPATH="${BOOTSTRAP}"
fi
exec "$@"
"""

NODE_WRAPPER = """#!/bin/sh
# AWS Lambda Layer exec wrapper for Kova Node.js agent (/opt/kova-lambda-wrapper).
LAYER_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REGISTER="${LAYER_ROOT}/nodejs/node_modules/@kova/agent/register.cjs"
if [ -n "${NODE_OPTIONS:-}" ]; then
  export NODE_OPTIONS="${NODE_OPTIONS} --require ${REGISTER}"
else
  export NODE_OPTIONS="--require ${REGISTER}"
fi
exec "$@"
"""


def _write_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    info = zipfile.ZipInfo(arcname, date_time=FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix permissions
    info.external_attr = (0o100000 | mode) << 16
    zf.writestr(info, data)


def _walk_files(base_dir: str, prefix: str, skip_dirs: Tuple[str, ...] = ()) -> List[Tuple[str, str, int]]:
    entries: List[Tuple[str, str, int]] = []
    for root, dirs, files in os.walk(base_dir):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not d.startswith("."))
        for fname in sorted(files):
            if fname.endswith((".pyc", ".pyo")) or fname == ".DS_Store":
                continue
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, base_dir).replace(os.sep, "/")
            arc = f"{prefix}/{rel}" if prefix else rel
            is_exec = os.access(full, os.X_OK)
            entries.append((full, arc, 0o755 if is_exec else 0o644))
    return entries


def build_python_layer(out_dir: str) -> str:
    src_dir = os.path.join(ROOT, "iast_agent")
    out_zip = os.path.join(out_dir, "kova-python-layer.zip")
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for full, arc, mode in _walk_files(src_dir, "python/iast_agent", skip_dirs=("__pycache__",)):
            with open(full, "rb") as fh:
                _write_bytes(zf, arc, fh.read(), mode=mode)
        _write_bytes(zf, "kova-lambda-wrapper", PYTHON_WRAPPER.encode("utf-8"), mode=0o755)
    return out_zip


def build_nodejs_layer(out_dir: str) -> str:
    node_root = os.path.join(ROOT, "agents", "node")
    pkg_prefix = "nodejs/node_modules/@kova/agent"
    out_zip = os.path.join(out_dir, "kova-nodejs-layer.zip")
    os.makedirs(out_dir, exist_ok=True)

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for top_file in ("package.json", "register.cjs", "register.mjs"):
            full = os.path.join(node_root, top_file)
            with open(full, "rb") as fh:
                _write_bytes(zf, f"{pkg_prefix}/{top_file}", fh.read(), mode=0o644)
        for sub in ("src", "bin"):
            sub_dir = os.path.join(node_root, sub)
            for full, arc, mode in _walk_files(sub_dir, f"{pkg_prefix}/{sub}"):
                with open(full, "rb") as fh:
                    _write_bytes(zf, arc, fh.read(), mode=mode)
        _write_bytes(zf, "kova-lambda-wrapper", NODE_WRAPPER.encode("utf-8"), mode=0o755)
    return out_zip


def build_java_layer(out_dir: str, build_jar: bool = False) -> str:
    jar_path = os.path.join(ROOT, "agents", "java", "target", "kova-agent.jar")
    if build_jar or not os.path.isfile(jar_path):
        pom = os.path.join(ROOT, "agents", "java", "pom.xml")
        subprocess.run(["mvn", "-B", "-f", pom, "package", "-DskipTests"], check=True)
    if not os.path.isfile(jar_path):
        raise FileNotFoundError(f"Expected shaded JAR at {jar_path}")
    out_zip = os.path.join(out_dir, "kova-java-layer.zip")
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        with open(jar_path, "rb") as fh:
            _write_bytes(zf, "kova/kova-agent.jar", fh.read(), mode=0o644)
    return out_zip


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Kova AWS Lambda Layer ZIP archives.")
    parser.add_argument(
        "--runtime",
        choices=("python", "nodejs", "java", "all"),
        default="all",
        help="Which runtime layer(s) to package (default: all)",
    )
    parser.add_argument(
        "--out-dir",
        default=DEFAULT_OUT,
        help=f"Output directory for Layer ZIPs (default: {DEFAULT_OUT})",
    )
    parser.add_argument(
        "--build-java",
        action="store_true",
        help="Run 'mvn package -DskipTests' to rebuild kova-agent.jar before zipping",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    targets = ("python", "nodejs", "java") if args.runtime == "all" else (args.runtime,)
    for rt in targets:
        if rt == "python":
            path = build_python_layer(args.out_dir)
        elif rt == "nodejs":
            path = build_nodejs_layer(args.out_dir)
        else:
            path = build_java_layer(args.out_dir, build_jar=args.build_java)
        size_kb = os.path.getsize(path) / 1024.0
        print(f"Built {rt:6s} layer -> {path} ({size_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
