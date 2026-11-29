"""Throwaway PostgreSQL and MariaDB (or MySQL) servers for the driver tests.

Each one lives in a temporary folder and listens only on a Unix socket in it, never on the
network; stop() shuts it down and deletes the folder. Without the server programs on PATH,
available() is False and the tests that need them are skipped.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time


def _which(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def _run(command, timeout=120):
    done = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        raise RuntimeError(f"{os.path.basename(command[0])} failed: {done.stderr or done.stdout}")


class Postgres:
    def __init__(self):
        self.initdb, self.pg_ctl = _which("initdb"), _which("pg_ctl")
        self.dir = None

    def available(self) -> bool:
        return bool(self.initdb and self.pg_ctl)

    def start(self) -> dict:
        """Starts the server and returns the settings for psycopg.connect and psycopg2.connect."""
        self.dir = tempfile.mkdtemp(prefix="iast-pg-")
        data = os.path.join(self.dir, "data")
        _run([self.initdb, "-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8", "--no-locale", "-N"])
        _run([self.pg_ctl, "-D", data, "-l", os.path.join(self.dir, "server.log"), "-w", "-t", "60",
              "-o", f"-k {self.dir} -c listen_addresses='' -p 5432 -c fsync=off", "start"])
        return {"host": self.dir, "port": 5432, "user": "postgres", "dbname": "postgres"}

    def stop(self) -> None:
        if self.dir:
            subprocess.run([self.pg_ctl, "-D", os.path.join(self.dir, "data"), "-m", "immediate", "-w", "stop"],
                           capture_output=True, timeout=60)
            shutil.rmtree(self.dir, ignore_errors=True)
            self.dir = None


class MariaDB:
    def __init__(self):
        self.install_db = _which("mariadb-install-db", "mysql_install_db")
        self.server = _which("mariadbd", "mysqld")
        self.dir = None
        self.process = None

    def available(self) -> bool:
        return bool(self.install_db and self.server)

    def start(self) -> dict:
        """Starts the server and returns the settings for pymysql.connect."""
        self.dir = tempfile.mkdtemp(prefix="iast-my-")
        data = os.path.join(self.dir, "data")
        _run([self.install_db, "--no-defaults", f"--datadir={data}", "--auth-root-authentication-method=normal",
              "--skip-test-db"])
        socket = os.path.join(self.dir, "server.sock")
        self.process = subprocess.Popen(
            [self.server, "--no-defaults", f"--datadir={data}", f"--socket={socket}", "--skip-networking",
             "--skip-grant-tables", f"--pid-file={os.path.join(self.dir, 'server.pid')}",
             f"--log-error={os.path.join(self.dir, 'server.log')}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        settings = {"unix_socket": socket, "user": "root"}
        deadline = time.monotonic() + 60
        while True:
            try:
                import pymysql

                pymysql.connect(**settings).close()
                return settings
            except Exception:
                if self.process.poll() is not None or time.monotonic() > deadline:
                    log = os.path.join(self.dir, "server.log")
                    detail = open(log).read()[-2000:] if os.path.exists(log) else ""
                    self.stop()
                    raise RuntimeError(f"MariaDB did not start: {detail}")
                time.sleep(0.2)

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
            self.dir = None
