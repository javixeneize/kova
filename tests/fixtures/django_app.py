"""A one-file Django app with the same kinds of bugs as iast-demo, for the end-to-end tests.

Usage: python django_app.py "GET /path?query" 'POST /login {"name": "..."}' ...
(prints status<TAB>request for each one, using Django's test client, which runs WSGI)
With a real ASGI server: uvicorn tests.fixtures.django_app:application
"""

import json
import os
import sys

import django
from django.conf import settings

# A shared in-memory database, so that the threads of an ASGI server see the same tables.
DB_NAME = f"file:iast_fixture_{os.getpid()}?mode=memory&cache=shared"

settings.configure(
    DEBUG=False,
    SECRET_KEY="tests-only",
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["testserver", "localhost", "127.0.0.1"],
    MIDDLEWARE=[],
    INSTALLED_APPS=[],
    DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": DB_NAME}},
)
django.setup()

from django.core.asgi import get_asgi_application  # noqa: E402
from django.db import connection  # noqa: E402
from django.http import HttpResponse, JsonResponse  # noqa: E402
from django.test import Client  # noqa: E402
from django.urls import path  # noqa: E402

with connection.cursor() as setup:
    setup.execute("CREATE TABLE users (name TEXT)")
    setup.execute("INSERT INTO users VALUES ('alice'), ('bob')")


def user(request):
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT name FROM users WHERE name = '{request.GET.get('name', '')}'")
        return JsonResponse({"rows": cursor.fetchall()})


def user_by_path(request, name):
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM users WHERE name = '" + name + "'")
        return JsonResponse({"rows": cursor.fetchall()})


def login(request):
    data = json.loads(request.body or b"{}")
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT name FROM users WHERE name = '{data.get('name', '')}'")
        return JsonResponse({"ok": bool(cursor.fetchall())})


def echo(request):
    os.system(f"echo {request.GET.get('msg', '')} > {os.devnull}")
    return HttpResponse("done")


urlpatterns = [
    path("user", user),
    path("user/<str:name>", user_by_path),
    path("login", login),
    path("echo", echo),
]

application = get_asgi_application()


def call(spec):
    method, _, rest = spec.partition(" ")
    target, _, body = rest.partition(" ")
    client = Client()
    if method == "POST":
        return client.post(target, data=body, content_type="application/json").status_code
    return client.get(target).status_code


if __name__ == "__main__":
    for spec in sys.argv[1:]:
        print(f"{call(spec)}\t{spec}", flush=True)
