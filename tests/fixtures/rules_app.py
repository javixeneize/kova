"""A Flask app with one bug per rule, for the end-to-end test of the newer rules.

Usage: python rules_app.py "GET /path?query" ...   (prints status<TAB>request for each one)
Every payload the test sends is harmless: files in a temporary folder, a closed local port,
os.getcwd() as the code that runs.
"""

import atexit
import base64
import hashlib
import os
import pickle
import re
import shutil
import sys
import tempfile
import urllib.request

from flask import Flask, make_response, redirect, render_template_string, request, send_file

BASE = tempfile.mkdtemp(prefix="iast-rules-")
atexit.register(shutil.rmtree, BASE, ignore_errors=True)
PUBLIC = os.path.join(BASE, "public")
os.makedirs(PUBLIC)
with open(os.path.join(PUBLIC, "hello.txt"), "w") as handle:
    handle.write("hello")
with open(os.path.join(BASE, "secret.txt"), "w") as handle:
    handle.write("secret")

app = Flask(__name__)


@app.get("/file")
def read_file():
    try:
        with open(os.path.join(PUBLIC, request.args.get("name", ""))) as handle:
            return handle.read()
    except OSError:
        return "not found", 404


@app.get("/download")
def download():
    return send_file(os.path.join(PUBLIC, request.args.get("name", "")))


@app.get("/fetch")
def fetch():
    try:
        urllib.request.urlopen(request.args.get("url", ""), timeout=1)
    except OSError:
        pass
    return "fetched"


@app.get("/calc")
def calc():
    return str(eval(request.args.get("expr", "0")))


@app.get("/greet")
def greet():
    return render_template_string("Hello " + request.args.get("name", ""))


@app.get("/load")
def load():
    return repr(pickle.loads(base64.b64decode(request.args.get("data", ""))))


@app.get("/hash")
def hash_password():
    return hashlib.md5(request.args.get("password", "").encode()).hexdigest()


@app.get("/search")
def search():
    return "yes" if re.search(request.args.get("pattern", ""), "some text to search") else "no"


@app.get("/go")
def go():
    return redirect(request.args.get("next", "/"))


@app.get("/hello")
def hello():
    return f"<h1>Hello {request.args.get('name', '')}</h1>"


@app.get("/login")
def login():
    response = make_response("ok")
    response.set_cookie("session_id", "abc123")
    return response


if __name__ == "__main__":
    client = app.test_client()
    for spec in sys.argv[1:]:
        target = spec.split(" ", 1)[1]
        print(f"{client.get(target).status_code}\t{spec}", flush=True)
