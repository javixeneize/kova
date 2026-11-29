"""Database drivers: psycopg 3, psycopg2 and PyMySQL against throwaway PostgreSQL and MariaDB
servers, run through the launcher in report and block mode."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlencode

from iast_agent import sarif
from iast_agent.sinks import dbapi
from tests.dbservers import MariaDB, Postgres


def has(*modules):
    try:
        for module in modules:
            __import__(module)
        return True
    except Exception:
        return False


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "db_app.py")
ATTACK = "x' OR '1'='1"


def get(path, **params):
    return f"GET {path}?{urlencode(params)}"


def connector_cursor():
    """The cursor mysql-connector uses by default: the C extension's when it is there."""
    try:
        from mysql.connector import HAVE_CEXT

        return "CMySQLCursor" if HAVE_CEXT else "MySQLCursor"
    except Exception:
        return "MySQLCursor"


def exploit(sink):
    return ("sql-injection", "exploit", sink)


# (driver, request, (rule, kind, sink) it must produce or None when the query is safe)
CASES = [
    ("psycopg", get("/pg3/concat", name="alice"), ("sql-injection", "vulnerable", "psycopg.Cursor.execute")),
    ("psycopg", get("/pg3/concat", name=ATTACK), exploit("psycopg.Cursor.execute")),
    # PostgreSQL keeps backslashes in plain strings, so this one stays inside its literal.
    ("psycopg", get("/pg3/concat", name="abc\\"), ("sql-injection", "vulnerable", "psycopg.Cursor.execute")),
    ("psycopg", get("/pg3/param", name=ATTACK), None),
    ("psycopg", get("/pg3/literal", name=ATTACK), None),
    ("psycopg", get("/pg3/sql-concat", name=ATTACK), exploit("psycopg.Cursor.execute")),
    ("psycopg", get("/pg3/mogrify", name=ATTACK), None),
    ("psycopg", get("/pg3/async", name=ATTACK), exploit("psycopg.AsyncCursor.execute")),
    ("psycopg", get("/pg3/other", q="'"), None),  # a lone quote in the request is not what built this query
    ("psycopg2", get("/pg2/concat", name=ATTACK), exploit("psycopg2.cursor.execute")),
    ("psycopg2", get("/pg2/param", name=ATTACK), None),
    ("psycopg2", get("/pg2/dict", name=ATTACK), exploit("psycopg2.cursor.execute")),
    ("psycopg2", get("/pg2/values", name=ATTACK), None),
    ("psycopg2", get("/pg2/mogrify", name=ATTACK), None),
    ("asyncpg", get("/asyncpg/concat", name=ATTACK), exploit("asyncpg.Connection.fetchval")),
    ("asyncpg", get("/asyncpg/param", name=ATTACK), None),
    ("asyncpg", get("/asyncpg/prepare", name=ATTACK), exploit("asyncpg.Connection.prepare")),
    ("asyncpg", get("/asyncpg/many", name=ATTACK), None),
    ("pymysql", get("/my/concat", name="alice"), ("sql-injection", "vulnerable", "pymysql.Cursor.execute")),
    ("pymysql", get("/my/concat", name=ATTACK), exploit("pymysql.Cursor.execute")),
    # In MySQL the backslash escapes the quote the app wrote after the value.
    ("pymysql", get("/my/concat", name="abc\\"), exploit("pymysql.Cursor.execute")),
    ("pymysql", get("/my/param", name=ATTACK), None),
    ("pymysql", get("/my/many", name=ATTACK), None),
    ("pymysql", get("/my/mogrify", name=ATTACK), None),
    ("MySQLdb", get("/mysqldb/concat", name=ATTACK), exploit("MySQLdb.BaseCursor.execute")),
    ("MySQLdb", get("/mysqldb/concat", name="abc\\"), exploit("MySQLdb.BaseCursor.execute")),
    ("MySQLdb", get("/mysqldb/param", name=ATTACK), None),
    ("MySQLdb", get("/mysqldb/many", name=ATTACK), None),
    ("MySQLdb", get("/mysqldb/mogrify", name=ATTACK), None),
    ("mysql.connector", get("/connector/concat", name=ATTACK),
     exploit(f"mysql.connector.{connector_cursor()}.execute")),
    ("mysql.connector", get("/connector/pure", name=ATTACK), exploit("mysql.connector.MySQLCursor.execute")),
    ("mysql.connector", get("/connector/prepared", name=ATTACK), None),
    ("mysql.connector", get("/connector/many", name=ATTACK), None),
    ("mysql.connector", get("/connector/async", name=ATTACK), exploit("mysql.connector.aio.MySQLCursor.execute")),
    ("aiomysql", get("/aiomysql/concat", name=ATTACK), exploit("aiomysql.Cursor.execute")),
    ("aiomysql", get("/aiomysql/many", name=ATTACK), None),
]
RUNNABLE = [case for case in CASES if has(case[0])]


def path_of(request):
    return request.split(" ", 1)[1].split("?", 1)[0]


@unittest.skipUnless(has("psycopg", "psycopg2"), "needs psycopg and psycopg2")
class SqlObjects(unittest.TestCase):
    def test_literals_and_identifiers_become_placeholders(self):
        from psycopg import sql as sql3
        from psycopg2 import sql as sql2

        for module in (sql3, sql2):
            query = module.SQL("SELECT {} FROM t WHERE a = {}").format(module.Identifier("c"), module.Literal(ATTACK))
            self.assertEqual(dbapi.statement_text(query), "SELECT %s FROM t WHERE a = %s")
            self.assertEqual(dbapi.statement_text(module.SQL("SELECT 'v'")), "SELECT 'v'")

    def test_bytes_and_other_objects(self):
        self.assertEqual(dbapi.statement_text(b"SELECT 1"), "SELECT 1")
        self.assertEqual(dbapi.statement_text(object()), "")


@unittest.skipUnless(has("flask", "pymysql") and Postgres().available() and MariaDB().available(),
                     "needs Flask, PyMySQL, and the PostgreSQL and MariaDB programs")
class Drivers(unittest.TestCase):
    """Each driver's cases run when that driver is installed."""

    @classmethod
    def setUpClass(cls):
        import pymysql

        cls.pg, cls.my = Postgres(), MariaDB()
        cls.addClassCleanup(cls.pg.stop)
        cls.addClassCleanup(cls.my.stop)
        cls.pg_settings = cls.pg.start()
        settings = cls.my.start()
        with pymysql.connect(**settings) as conn, conn.cursor() as cur:
            cur.execute("CREATE DATABASE iast_test")
        cls.my_settings = dict(settings, database="iast_test")

    def run_app(self, mode):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        output = os.path.join(tmp, "findings.jsonl")
        command = [sys.executable, "-m", "iast_agent", "--mode", mode, "--output", output, "--",
                   sys.executable, FIXTURE, *(request for _, request, _ in RUNNABLE)]
        env = dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1",
                   IAST_TEST_PG=json.dumps(self.pg_settings), IAST_TEST_MY=json.dumps(self.my_settings))
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=240)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        statuses = dict(line.split("\t", 1)[::-1] for line in done.stdout.splitlines() if "\t" in line)
        self.assertEqual(len(statuses), len(RUNNABLE), done.stdout + done.stderr)
        return statuses, sarif.load(output)

    def test_report_mode(self):
        statuses, findings = self.run_app("report")
        for driver, request, expected in RUNNABLE:
            found = {(f["rule"], f["kind"], f["sink"]) for f in findings
                     if f["request"]["path"] == path_of(request)}
            if expected is None:
                self.assertEqual(found, set(), request)
            else:
                self.assertIn(expected, found, request)
        self.assertNotIn("403", statuses.values(), statuses)

    def test_block_mode(self):
        statuses, _ = self.run_app("block")
        for driver, request, expected in RUNNABLE:
            if expected and expected[1] == "exploit":
                self.assertEqual(statuses[request], "403", request)
            else:
                self.assertEqual(statuses[request], "200", request)


if __name__ == "__main__":
    unittest.main()
