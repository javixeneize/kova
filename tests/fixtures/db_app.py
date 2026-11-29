"""A Flask app that queries PostgreSQL and MariaDB with every driver the agent knows, safely and
not, for the end-to-end test of the database sinks. Drivers are imported where they are used, so
the test can leave out the routes of drivers that are not installed.

Usage: IAST_TEST_PG='{...}' IAST_TEST_MY='{...}' python db_app.py "GET /path?query" ...
(the connection settings as JSON; prints status<TAB>request for each request, like rules_app.py)
"""

import asyncio
import json
import os
import sys
from contextlib import closing

from flask import Flask, request

PG = json.loads(os.environ["IAST_TEST_PG"])
MY = json.loads(os.environ["IAST_TEST_MY"])
COUNT_PG = "SELECT count(*) FROM pg_class WHERE relname = "
COUNT_MY = "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = "
NAMES_MY = "CREATE TEMPORARY TABLE names (name VARCHAR(200))"
INSERT_MY = "INSERT INTO names (name) VALUES (%s)"

app = Flask(__name__)


def name():
    return request.args.get("name", "")


# psycopg 3 ----------------------------------------------------------------------------------

@app.get("/pg3/concat")
def pg3_concat():
    import psycopg

    with psycopg.connect(**PG) as conn:
        return str(conn.execute(COUNT_PG + "'" + name() + "'").fetchone()[0])


@app.get("/pg3/param")
def pg3_param():
    import psycopg

    with psycopg.connect(**PG) as conn:
        return str(conn.execute(COUNT_PG + "%s", (name(),)).fetchone()[0])


@app.get("/pg3/literal")
def pg3_literal():
    import psycopg
    from psycopg import sql

    query = sql.SQL(COUNT_PG + "{}").format(sql.Literal(name()))
    with psycopg.connect(**PG) as conn:
        return str(conn.execute(query).fetchone()[0])


@app.get("/pg3/sql-concat")
def pg3_sql_concat():
    import psycopg
    from psycopg import sql

    query = sql.SQL(COUNT_PG + "'" + name() + "'")
    with psycopg.connect(**PG) as conn:
        return str(conn.execute(query).fetchone()[0])


@app.get("/pg3/mogrify")
def pg3_mogrify():
    import psycopg

    with psycopg.connect(**PG) as conn:
        cur = psycopg.ClientCursor(conn)
        cur.execute(cur.mogrify(COUNT_PG + "%s", (name(),)))
        return str(cur.fetchone()[0])


@app.get("/pg3/async")
def pg3_async():
    import psycopg

    value = name()

    async def count():
        async with await psycopg.AsyncConnection.connect(**PG) as conn:
            cur = await conn.execute(COUNT_PG + "'" + value + "'")
            return (await cur.fetchone())[0]

    return str(asyncio.run(count()))


@app.get("/pg3/other")
def pg3_other():
    import psycopg

    table = "".join(["pg_", "class"])  # built at run time, not from the request
    with psycopg.connect(**PG) as conn:
        return str(conn.execute(COUNT_PG + "'" + table + "'").fetchone()[0])


# psycopg2 -----------------------------------------------------------------------------------

@app.get("/pg2/concat")
def pg2_concat():
    import psycopg2

    with closing(psycopg2.connect(**PG)) as conn, conn.cursor() as cur:
        cur.execute(COUNT_PG + "'" + name() + "'")
        return str(cur.fetchone()[0])


@app.get("/pg2/param")
def pg2_param():
    import psycopg2

    with closing(psycopg2.connect(**PG)) as conn, conn.cursor() as cur:
        cur.execute(COUNT_PG + "%s", (name(),))
        return str(cur.fetchone()[0])


@app.get("/pg2/dict")
def pg2_dict():
    import psycopg2
    import psycopg2.extras

    with closing(psycopg2.connect(**PG)) as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(COUNT_PG + "'" + name() + "'")
            return str(cur.fetchone()["count"])


@app.get("/pg2/values")
def pg2_values():
    import psycopg2
    import psycopg2.extras

    with closing(psycopg2.connect(**PG)) as conn, conn.cursor() as cur:
        cur.execute("CREATE TEMP TABLE names (name text)")
        psycopg2.extras.execute_values(cur, "INSERT INTO names (name) VALUES %s", [(name(),), (name(),)])
        cur.execute("SELECT count(*) FROM names")
        return str(cur.fetchone()[0])


@app.get("/pg2/mogrify")
def pg2_mogrify():
    import psycopg2

    with closing(psycopg2.connect(**PG)) as conn, conn.cursor() as cur:
        cur.execute(cur.mogrify(COUNT_PG + "%s", (name(),)))
        return str(cur.fetchone()[0])


# asyncpg ------------------------------------------------------------------------------------

def on_asyncpg(work):
    import asyncpg

    async def main():
        conn = await asyncpg.connect(host=PG["host"], port=PG["port"], user=PG["user"], database=PG["dbname"])
        try:
            return await work(conn)
        finally:
            await conn.close()

    return str(asyncio.run(main()))


@app.get("/asyncpg/concat")
def asyncpg_concat():
    value = name()
    return on_asyncpg(lambda conn: conn.fetchval(COUNT_PG + "'" + value + "'"))


@app.get("/asyncpg/param")
def asyncpg_param():
    value = name()
    return on_asyncpg(lambda conn: conn.fetchval(COUNT_PG + "$1", value))


@app.get("/asyncpg/prepare")
def asyncpg_prepare():
    value = name()

    async def work(conn):
        statement = await conn.prepare(COUNT_PG + "'" + value + "'")
        return await statement.fetchval()

    return on_asyncpg(work)


@app.get("/asyncpg/many")
def asyncpg_many():
    value = name()

    async def work(conn):
        await conn.execute("CREATE TEMP TABLE names (name text)")
        await conn.executemany("INSERT INTO names (name) VALUES ($1)", [(value,), (value,)])
        return await conn.fetchval("SELECT count(*) FROM names")

    return on_asyncpg(work)


# PyMySQL ------------------------------------------------------------------------------------

@app.get("/my/concat")
def my_concat():
    import pymysql

    with closing(pymysql.connect(**MY)) as conn, conn.cursor() as cur:
        cur.execute(COUNT_MY + "'" + name() + "'")
        return str(cur.fetchone()[0])


@app.get("/my/param")
def my_param():
    import pymysql

    with closing(pymysql.connect(**MY)) as conn, conn.cursor() as cur:
        cur.execute(COUNT_MY + "%s", (name(),))
        return str(cur.fetchone()[0])


@app.get("/my/many")
def my_many():
    import pymysql

    with closing(pymysql.connect(**MY)) as conn, conn.cursor() as cur:
        cur.execute(NAMES_MY)
        cur.executemany(INSERT_MY, [(name(),), (name(),)])
        cur.execute("SELECT COUNT(*) FROM names")
        return str(cur.fetchone()[0])


@app.get("/my/mogrify")
def my_mogrify():
    import pymysql

    with closing(pymysql.connect(**MY)) as conn, conn.cursor() as cur:
        cur.execute(cur.mogrify(COUNT_MY + "%s", (name(),)))
        return str(cur.fetchone()[0])


# mysqlclient --------------------------------------------------------------------------------

def on_mysqldb(work):
    import MySQLdb

    with closing(MySQLdb.connect(**MY)) as conn:
        cur = conn.cursor()
        return str(work(cur))


def count(cur, query, params=None):
    cur.execute(query, params)
    return cur.fetchone()[0]


@app.get("/mysqldb/concat")
def mysqldb_concat():
    value = name()
    return on_mysqldb(lambda cur: count(cur, COUNT_MY + "'" + value + "'"))


@app.get("/mysqldb/param")
def mysqldb_param():
    value = name()
    return on_mysqldb(lambda cur: count(cur, COUNT_MY + "%s", (value,)))


@app.get("/mysqldb/many")
def mysqldb_many():
    value = name()

    def work(cur):
        cur.execute(NAMES_MY)
        cur.executemany(INSERT_MY, [(value,), (value,)])
        return count(cur, "SELECT COUNT(*) FROM names")

    return on_mysqldb(work)


@app.get("/mysqldb/mogrify")
def mysqldb_mogrify():
    value = name()
    return on_mysqldb(lambda cur: count(cur, cur.mogrify(COUNT_MY + "%s", (value,))))


# mysql-connector ----------------------------------------------------------------------------

def on_connector(work, **options):
    import mysql.connector

    with closing(mysql.connector.connect(**MY, **options)) as conn:
        return str(work(conn))


def connector_count(conn, query, params=None, **cursor_options):
    cur = conn.cursor(**cursor_options)
    cur.execute(query, params)
    return cur.fetchone()[0]


@app.get("/connector/concat")
def connector_concat():  # the C extension cursor, which the connector uses by default
    value = name()
    return on_connector(lambda conn: connector_count(conn, COUNT_MY + "'" + value + "'"))


@app.get("/connector/pure")
def connector_pure():
    value = name()

    def work(conn):  # its own line: findings at the same line are the same finding
        cur = conn.cursor()
        cur.execute(COUNT_MY + "'" + value + "'")
        return cur.fetchone()[0]

    return on_connector(work, use_pure=True)


@app.get("/connector/prepared")
def connector_prepared():  # a server-side prepared statement: the value never enters the SQL
    value = name()
    return on_connector(lambda conn: connector_count(conn, COUNT_MY + "%s", (value,), prepared=True))


@app.get("/connector/many")
def connector_many():
    value = name()

    def work(conn):
        cur = conn.cursor()
        cur.execute(NAMES_MY)
        cur.executemany(INSERT_MY, [(value,), (value,)])
        return connector_count(conn, "SELECT COUNT(*) FROM names")

    return on_connector(work)


@app.get("/connector/async")
def connector_async():
    value = name()

    async def count():
        from mysql.connector import aio

        conn = await aio.connect(**MY)
        try:
            cur = await conn.cursor()
            await cur.execute(COUNT_MY + "'" + value + "'")
            return (await cur.fetchone())[0]
        finally:
            await conn.close()

    return str(asyncio.run(count()))


# aiomysql -----------------------------------------------------------------------------------

def on_aiomysql(work):
    import aiomysql

    async def main():
        conn = await aiomysql.connect(unix_socket=MY["unix_socket"], user=MY["user"], db=MY["database"])
        try:
            async with conn.cursor() as cur:
                return await work(cur)
        finally:
            conn.close()

    return str(asyncio.run(main()))


@app.get("/aiomysql/concat")
def aiomysql_concat():
    value = name()

    async def work(cur):
        await cur.execute(COUNT_MY + "'" + value + "'")
        return (await cur.fetchone())[0]

    return on_aiomysql(work)


@app.get("/aiomysql/many")
def aiomysql_many():
    value = name()

    async def work(cur):
        await cur.execute(NAMES_MY)
        await cur.executemany(INSERT_MY, [(value,), (value,)])
        await cur.execute("SELECT COUNT(*) FROM names")
        return (await cur.fetchone())[0]

    return on_aiomysql(work)


if __name__ == "__main__":
    client = app.test_client()
    for spec in sys.argv[1:]:
        target = spec.split(" ", 1)[1]
        print(f"{client.get(target).status_code}\t{spec}", flush=True)
