"""MySQL and MariaDB drivers. Their cursor classes are plain Python, so the SQL methods are
wrapped in place: PyMySQL (also when it stands in for MySQLdb), mysqlclient, mysql-connector
(pure, C extension, prepared and asyncio cursors) and aiomysql. Cursors that inherit the methods,
such as the dict and server-side ones, are covered through their base class.
"""

from __future__ import annotations

import functools

from .. import importhook
from ..detection.sql import MYSQL
from .dbapi import patch_cursors

# The module that defines each driver's cursors, and the name its sinks get.
_CURSORS = {
    "pymysql.cursors": "pymysql",
    "MySQLdb.cursors": "MySQLdb",
    "mysql.connector.cursor": "mysql.connector",
    "mysql.connector.cursor_cext": "mysql.connector",
    "mysql.connector.aio.cursor": "mysql.connector.aio",
    "aiomysql.cursors": "aiomysql",
}


def install() -> None:
    for module, prefix in _CURSORS.items():
        importhook.when_imported(module, functools.partial(patch_cursors, prefix=prefix, dialect=MYSQL))
