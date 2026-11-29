"""The agent must not slow the app down, break it, or report what the app does right.

- Regexes that run on request values stay linear on hostile input (they were quadratic: a long
  value could hold a worker for seconds or hours).
- A stream that cannot seek is never read: the app would lose its data.
- HMAC with SHA-1, built by the hmac module, is not reported as a weak hash.
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from iast_agent import sarif
from iast_agent.detection import template, xmldoc
from iast_agent.sinks import responses


def has(*modules):
    try:
        for module in modules:
            __import__(module)
        return True
    except Exception:
        return False


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "safety_app.py")
N = 50000  # quadratic code took seconds on inputs this long; linear code takes milliseconds
BUDGET = 1.0  # seconds, for each hostile input


class HostileInput(unittest.TestCase):
    def assert_fast(self, function, value, name):
        start = time.perf_counter()
        function(value)
        took = time.perf_counter() - start
        self.assertLess(took, BUDGET, f"{name}: {took:.2f} s")

    def test_markup_regex_is_linear(self):
        hostile = {
            "tag and spaces": "<a" + " " * N,
            "hyphenated tag name": "<a" + "-a" * N,
            "href and spaces": "<a href=" + " " * N + "x",
            "svg and spaces": "<svg" + " " * N,
            "quote and letters": '"' + "a" * N,
            "open brackets": "<" * N,
            "script and spaces": "<script" + " " * N,
            "repeated ' on'": "<a " + " on" * N,
            "quote and repeated ' on'": '"' + " on" * N,
        }
        for name, value in hostile.items():
            self.assert_fast(responses._MARKUP.search, value, name)

    def test_markup_regex_still_finds_attacks(self):
        attacks = ("<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg/onload=alert(1)>",
                   '" onmouseover="alert(1)', '"><img src=x>', '<a href="javascript:alert(1)">x</a>',
                   "<a href = ' javascript:alert(1)'>", "<x-widget onclick=alert(1)>", "<a/onclick=alert(1)>")
        for attack in attacks:
            self.assertIsNotNone(responses._MARKUP.search(attack), attack)
        for benign in ("<div>", "<p>", '<a href="/home">', '<my-element data-x="1">', 'class="box"'):
            self.assertIsNone(responses._MARKUP.search(benign), benign)

    def test_template_regex_is_linear(self):
        for name, value in {"openers": "{{ " * N, "statement openers": "{%" * N, "comment openers": "{#" * N,
                            "opener and text": "{{" + "x" * N}.items():
            self.assert_fast(template.has_meta, value, name)
        self.assertTrue(template.has_meta("{{7*7}}"))
        self.assertTrue(template.has_meta("{# note #}"))
        self.assertFalse(template.has_meta("plain text"))


class _OneWayStream(io.RawIOBase):
    """Readable, with tell(), but it cannot seek: like Werkzeug's request.stream or a pipe."""

    def __init__(self, data):
        self._data, self._pos = data, 0

    def readable(self):
        return True

    def readinto(self, buffer):
        chunk = self._data[self._pos:self._pos + len(buffer)]
        buffer[:len(chunk)] = chunk
        self._pos += len(chunk)
        return len(chunk)

    def tell(self):
        return self._pos


class Streams(unittest.TestCase):
    def test_a_stream_that_cannot_seek_is_left_alone(self):
        stream = _OneWayStream(b"<?xml version='1.0'?><r>hello</r>")
        self.assertEqual(xmldoc.text_of(stream), "")
        self.assertEqual(stream.read(), b"<?xml version='1.0'?><r>hello</r>")

    def test_a_file_is_read_and_put_back(self):
        with tempfile.TemporaryFile() as handle:
            handle.write(b"<r>hello</r>")
            handle.seek(0)
            self.assertEqual(xmldoc.text_of(handle), "<r>hello</r>")
            self.assertEqual(handle.tell(), 0)


@unittest.skipUnless(has("flask"), "needs Flask")
class EndToEnd(unittest.TestCase):
    def run_app(self, requests):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        output = os.path.join(tmp, "findings.jsonl")
        command = [sys.executable, "-m", "iast_agent", "--output", output, "--",
                   sys.executable, FIXTURE, *(json.dumps(r) for r in requests)]
        done = subprocess.run(command, env=dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1"),
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        replies = {}
        for line in done.stdout.splitlines():
            if line.count("\t") >= 2:
                index, status, body = line.split("\t", 2)
                replies[int(index)] = (status, json.loads(body))
        self.assertEqual(len(replies), len(requests), done.stdout + done.stderr)
        return replies, sarif.load(output)

    def test_hmac_is_not_a_weak_hash_but_a_hashed_password_is(self):
        replies, findings = self.run_app([
            {"method": "GET", "path": "/webhook?payload=order-created-12345"},
            {"method": "GET", "path": "/password?pw=hunter22"},
        ])
        self.assertEqual({replies[0][0], replies[1][0]}, {"200"})
        weak = {f["request"]["path"] for f in findings if f["rule"] == "weak-hash"}
        self.assertEqual(weak, {"/password"})

    @unittest.skipUnless(has("lxml"), "needs lxml")
    def test_xml_parsed_from_the_request_stream_reaches_the_app_whole(self):
        replies, _ = self.run_app([{"method": "POST", "path": "/xml-stream",
                                    "data": "<?xml version='1.0'?><r>hello</r>",
                                    "content_type": "application/xml"}])
        self.assertEqual(replies[0], ("200", "hello"))


if __name__ == "__main__":
    unittest.main()
