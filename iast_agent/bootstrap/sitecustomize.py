"""Python runs this file at startup when its folder is on PYTHONPATH: it starts the IAST agent
before the app's code, so the app does not need to change.

The package is loaded from the folder above this one, without adding anything else to sys.path.
"""

import os
import sys

_HERE = os.path.dirname(os.path.realpath(__file__))
_RUNNING_SHADOWED = False


def _load_agent():
    if "iast_agent" in sys.modules:
        return sys.modules["iast_agent"]
    import importlib.util

    package_dir = os.path.dirname(_HERE)
    spec = importlib.util.spec_from_file_location(
        "iast_agent", os.path.join(package_dir, "__init__.py"), submodule_search_locations=[package_dir]
    )
    if spec is None or spec.loader is None:
        raise ImportError("could not build spec for iast_agent")
    module = importlib.util.module_from_spec(spec)
    sys.modules["iast_agent"] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop("iast_agent", None)
        raise
    return module


def _run_shadowed_sitecustomize():
    """This file hides any other sitecustomize further down sys.path: run that one too."""
    global _RUNNING_SHADOWED
    if _RUNNING_SHADOWED:
        return
    _RUNNING_SHADOWED = True
    import importlib.util

    for entry in sys.path:
        if not entry:
            continue
        try:
            if os.path.realpath(entry) == _HERE:
                continue
        except OSError:
            continue
        candidate = os.path.join(entry, "sitecustomize.py")
        if os.path.isfile(candidate):
            try:
                if os.path.realpath(candidate) == os.path.realpath(__file__):
                    continue
            except OSError:
                continue
            spec = importlib.util.spec_from_file_location("_iast_shadowed_sitecustomize", candidate)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return


try:
    _load_agent().start()
except Exception as exc:  # never stop the app from starting
    if os.environ.get("IAST_DEBUG"):
        sys.stderr.write(f"[kova] the agent did not start: {exc!r}\n")

try:
    _run_shadowed_sitecustomize()
except Exception as exc:
    if os.environ.get("IAST_DEBUG"):
        sys.stderr.write(f"[kova] shadowed sitecustomize failed: {exc!r}\n")
