"""A small WSGI app with the same kinds of bugs as iast-demo, for the end-to-end test.

Plain WSGI has no framework integration, so it uses IastMiddleware by hand.
Usage: python wsgi_app.py "/path?query" ...   (prints status<TAB>request for each one)
"""

import os
import sqlite3
import sys
from urllib.parse import parse_qs
from wsgiref.util import setup_testing_defaults

from iast_agent.wsgi import IastMiddleware

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE users (name TEXT)")
db.executemany("INSERT INTO users VALUES (?)", [("alice",), ("bob",)])


def app(environ, start_response):
    query = {k: v[0] for k, v in parse_qs(environ.get("QUERY_STRING", "")).items()}
    path = environ.get("PATH_INFO", "/")
    if path == "/user":
        rows = db.execute(f"SELECT name FROM users WHERE name = '{query.get('name', '')}'").fetchall()
        body = repr(rows)
    elif path == "/usersafe":
        rows = db.execute("SELECT name FROM users WHERE name = ?", (query.get("name", ""),)).fetchall()
        body = repr(rows)
    elif path == "/echo":
        os.system(f"echo {query.get('msg', '')} > {os.devnull}")
        body = "done"
    else:
        start_response("404 Not Found", [("Content-Type", "text/plain")])
        return [b"not found"]
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [body.encode()]


application = IastMiddleware(app)


def call(request):
    path, _, query = request.partition("?")
    environ = {}
    setup_testing_defaults(environ)
    environ["PATH_INFO"], environ["QUERY_STRING"] = path, query
    statuses = []
    body = b"".join(application(environ, lambda status, headers, exc_info=None: statuses.append(status)))
    return statuses[-1].split()[0], body


if __name__ == "__main__":
    for request in sys.argv[1:]:
        status, _ = call(request)
        print(f"{status}\t{request}", flush=True)
