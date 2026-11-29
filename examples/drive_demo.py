"""Sends a few requests to the iast-demo Flask app through Flask's test client.

Run it from the iast-demo folder, with the agent injected from outside:

    iast-run python /path/to/examples/drive_demo.py

The demo's code does not change: the agent comes in through PYTHONPATH.
"""

import os
import sys

sys.path.insert(0, os.getcwd())

from original_app.main_original import app  # noqa: E402

REQUESTS = [
    ("/user", {}),
    ("/user", {"name": "alice"}),
    ("/user", {"name": "' OR '1'='1"}),
    ("/usersafe", {"name": "alice", "order": "name"}),
    ("/ping", {"host": "127.0.0.1"}),
    ("/ping", {"host": "127.0.0.1;echo INJECTED"}),
    ("/ping_popen", {"host": "127.0.0.1"}),
    ("/ping_popen", {"host": "--help"}),
    ("/ping_run", {"host": "127.0.0.1"}),
]

client = app.test_client()
for path, params in REQUESTS:
    response = client.get(path, query_string=params)
    print(f"{response.status_code}  {path}  {params}", flush=True)
