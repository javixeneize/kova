"""A Flask app for the coverage test: it serves some of its routes and leaves one alone.

Usage: python coverage_app.py /path ...   (GET requests through Flask's test client)
Prints path<TAB>status for each request.
"""

import sys

from flask import Flask

app = Flask(__name__)


@app.get("/ping")
def ping():
    return "pong"


@app.get("/orders/<int:oid>")
def order(oid):
    return str(oid)


@app.get("/never")
def never():
    return "nobody asks for this"


if __name__ == "__main__":
    client = app.test_client()
    for path in sys.argv[1:]:
        print(f"{path}\t{client.get(path).status_code}")
