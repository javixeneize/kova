"""A Flask app with MongoDB, LDAP and XML code, safe and not, for the end-to-end test of those
rules. Nothing leaves the machine: MongoDB points at a closed local port (the agent checks before
pymongo connects), LDAP is ldap3's in-memory directory, and XXE reads a file the test made.

Usage: python data_app.py '{"method": "GET", "path": "/x?a=1"}' ...
Each request is JSON with optional "json", "data" and "content_type", or "form". Prints
status<TAB>index for each one.
"""

import asyncio
import io
import json
import sys
import xml.sax
import xml.sax.handler

import ldap3
import pymongo
from flask import Flask, request
from ldap3.utils.conv import escape_filter_chars
from lxml import etree
from pymongo.errors import PyMongoError

MONGO = "mongodb://127.0.0.1:1/"  # closed: the agent decides before pymongo tries to connect
PEOPLE = "ou=people,dc=example,dc=com"

app = Flask(__name__)


# MongoDB ------------------------------------------------------------------------------------

def find_one(query):
    client = pymongo.MongoClient(MONGO, serverSelectionTimeoutMS=100, connectTimeoutMS=100)
    try:
        return str(client.app.users.find_one(query))
    except PyMongoError:
        return "no database"
    finally:
        client.close()


@app.post("/mongo/login")
def mongo_login():
    body = request.get_json()
    return find_one({"user": body["user"], "password": body["password"]})


@app.get("/mongo/where")
def mongo_where():
    return find_one({"$where": "this.name == '" + request.args["name"] + "'"})


@app.get("/mongo/field")
def mongo_field():
    return find_one({request.args["field"]: request.args["value"]})


@app.get("/mongo/filter")
def mongo_filter():
    return find_one(json.loads(request.args["q"]))


@app.post("/mongo/async")
def mongo_async():
    user = request.get_json()["user"]

    async def lookup():
        client = pymongo.AsyncMongoClient(MONGO, serverSelectionTimeoutMS=100, connectTimeoutMS=100)
        try:
            return str(await client.app.users.find_one({"user": user}))
        except PyMongoError:
            return "no database"
        finally:
            await client.close()

    return asyncio.run(lookup())


# LDAP ---------------------------------------------------------------------------------------

def directory():
    conn = ldap3.Connection(ldap3.Server("mock"), user="cn=admin,dc=example,dc=com", password="admin",
                            client_strategy=ldap3.MOCK_SYNC)
    conn.strategy.add_entry("cn=admin,dc=example,dc=com", {"userPassword": "admin", "sn": "admin"})
    for uid, password in (("alice", "wonderland"), ("bob", "builder")):
        conn.strategy.add_entry(f"uid={uid},{PEOPLE}", {"uid": uid, "userPassword": password,
                                                       "objectClass": "person", "sn": uid})
    conn.bind()
    return conn


def found(conn):
    return ",".join(sorted(str(entry.uid) for entry in conn.entries)) or "nobody"


@app.get("/ldap/login")
def ldap_login():
    conn = directory()
    conn.search(PEOPLE, "(&(uid=" + request.args["user"] + ")(userPassword=" + request.args["pw"] + "))",
                attributes=["uid"])
    return found(conn)


@app.get("/ldap/escaped")
def ldap_escaped():
    conn = directory()
    conn.search(PEOPLE, "(uid=" + escape_filter_chars(request.args["user"]) + ")", attributes=["uid"])
    return found(conn)


@app.get("/ldap/dn")
def ldap_dn():
    conn = directory()
    try:
        conn.search("uid=" + request.args["user"] + "," + PEOPLE, "(objectClass=*)", attributes=["uid"])
    except ldap3.core.exceptions.LDAPException:
        return "bad dn"
    return found(conn)


# XML ----------------------------------------------------------------------------------------

def text(root):
    return root.text or ""


@app.post("/xml/unsafe")
def xml_unsafe():
    return text(etree.fromstring(request.get_data(), etree.XMLParser(resolve_entities=True)))


@app.post("/xml/safe")
def xml_safe():
    try:
        return text(etree.fromstring(request.get_data()))  # lxml 5 and later: no external entities
    except etree.XMLSyntaxError:
        return "rejected", 400


@app.post("/xml/form")
def xml_form():
    return text(etree.fromstring(request.form["doc"].encode(), etree.XMLParser(resolve_entities=True)))


@app.post("/xml/sax")
def xml_sax():
    class Text(xml.sax.handler.ContentHandler):
        value = ""

        def characters(self, content):
            self.value += content

    handler = Text()
    parser = xml.sax.make_parser()
    parser.setContentHandler(handler)
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    parser.parse(io.BytesIO(request.get_data()))
    return handler.value


if __name__ == "__main__":
    client = app.test_client()
    for index, raw in enumerate(sys.argv[1:]):
        spec = json.loads(raw)
        options = {key: spec[key] for key in ("json", "data", "content_type") if key in spec}
        if "form" in spec:
            options["data"] = spec["form"]
        response = client.open(spec["path"], method=spec["method"], **options)
        print(f"{response.status_code}\t{index}", flush=True)
