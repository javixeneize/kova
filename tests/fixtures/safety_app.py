"""A Flask app for the agent-safety tests: things the agent must neither break nor misreport.

Usage: python safety_app.py '{"method": "GET", "path": "/x?a=1"}' ...
Each request is JSON with optional "data" and "content_type". Prints index<TAB>status<TAB>body
(the body as JSON, so it stays on one line).
"""

import hashlib
import hmac
import json
import sys

from flask import Flask, request

app = Flask(__name__)


@app.get("/webhook")
def webhook():
    # How many apps check a webhook signature: HMAC-SHA1 over the payload. Not a weak hash.
    return hmac.new(b"shared-secret", request.args["payload"].encode(), hashlib.sha1).hexdigest()


@app.get("/password")
def password():
    return hashlib.sha1(request.args["pw"].encode()).hexdigest()  # a weak hash of a password


@app.post("/xml-stream")
def xml_stream():
    from lxml import etree

    # Parsed straight from the request stream, which cannot seek: the agent must not read it first.
    root = etree.parse(request.stream, etree.XMLParser(resolve_entities=True)).getroot()
    return root.text or ""


if __name__ == "__main__":
    client = app.test_client()
    for index, raw in enumerate(sys.argv[1:]):
        spec = json.loads(raw)
        options = {key: spec[key] for key in ("data", "content_type") if key in spec}
        response = client.open(spec["path"], method=spec["method"], **options)
        print(f"{index}\t{response.status_code}\t{json.dumps(response.get_data(as_text=True))}", flush=True)
