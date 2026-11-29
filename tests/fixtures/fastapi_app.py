"""A FastAPI app with the same kinds of bugs as iast-demo, for the end-to-end tests.

Usage: python fastapi_app.py "GET /path?query" 'POST /login {"name": "..."}' ...
(prints status<TAB>request for each one). It calls the ASGI app directly, so it needs no HTTP
client; to try it with a real server: uvicorn tests.fixtures.fastapi_app:app
"""

import asyncio
import os
import sqlite3
import sys
from urllib.parse import unquote, urlsplit

from fastapi import FastAPI, Request

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE users (name TEXT)")
db.executemany("INSERT INTO users VALUES (?)", [("alice",), ("bob",)])

app = FastAPI()


@app.get("/user")
async def user(name: str = ""):
    return {"rows": db.execute(f"SELECT name FROM users WHERE name = '{name}'").fetchall()}


@app.get("/user/{name}")
def user_by_path(name: str):  # a plain def: FastAPI runs it in a worker thread
    return {"rows": db.execute("SELECT name FROM users WHERE name = '" + name + "'").fetchall()}


@app.post("/login")
async def login(request: Request):
    data = await request.json()
    rows = db.execute(f"SELECT name FROM users WHERE name = '{data.get('name', '')}'").fetchall()
    return {"ok": bool(rows)}


@app.get("/echo")
def echo(msg: str = ""):
    os.system(f"echo {msg} > {os.devnull}")
    return {"done": True}


async def call(spec):
    method, _, rest = spec.partition(" ")
    target, _, body = rest.partition(" ")
    url = urlsplit(target)
    headers = [(b"host", b"testserver")]
    if body:
        headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
        "path": unquote(url.path), "raw_path": url.path.encode(), "query_string": url.query.encode(),
        "root_path": "", "headers": headers, "client": ("127.0.0.1", 50000), "server": ("testserver", 80),
    }
    messages = [{"type": "http.request", "body": body.encode(), "more_body": False}]

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    status = {}

    async def send(message):
        if message["type"] == "http.response.start":
            status["code"] = message["status"]

    try:
        await app(scope, receive, send)
    except Exception:
        status.setdefault("code", 500)
    return status.get("code", 0)


if __name__ == "__main__":
    for spec in sys.argv[1:]:
        print(f"{asyncio.run(call(spec))}\t{spec}", flush=True)
