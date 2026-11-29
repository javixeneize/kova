"""The classifiers behind the newer rules, one case per verdict plus the coincidences they must ignore."""

import base64
import os
import pickle
import unittest

from iast_agent.detection import path, pickle_data, pycode, regex, template, url


class PathTraversal(unittest.TestCase):
    def test_traversal(self):
        self.assertEqual(path.classify("/srv/files/../../etc/passwd", "../../etc/passwd"), path.TRAVERSAL)
        self.assertEqual(path.classify("/etc/passwd", "/etc/passwd"), path.TRAVERSAL)
        self.assertEqual(path.classify("/srv/files/a.txt\x00.png", "a.txt\x00.png"), path.TRAVERSAL)
        self.assertEqual(path.classify("/home/me/.ssh/id_rsa", "/home/me/.ssh/id_rsa"), path.TRAVERSAL)
        self.assertEqual(path.classify("/proc/self/environ", "/proc/self/environ"), path.TRAVERSAL)
        self.assertEqual(path.classify("C:\\Windows\\win.ini", "C:\\Windows\\win.ini"), path.TRAVERSAL)
        self.assertEqual(path.classify("\\\\attacker\\share\\x", "\\\\attacker\\share\\x"), path.TRAVERSAL)

    def test_whole_path_elsewhere(self):
        # The app's own frontend may send the paths it shows: the code is open to any file, but
        # this request is no attack.
        video = "/Users/me/Downloads/gopro videos/GX010024.mp4"
        self.assertEqual(path.classify(video, video), path.ABSOLUTE)
        self.assertEqual(path.classify("D:\\media\\a.mp4", "D:\\media\\a.mp4"), path.ABSOLUTE)
        self.assertEqual(path.rank(path.TRAVERSAL), path.rank(path.ABSOLUTE) + 1)

    def test_file_name(self):
        self.assertEqual(path.classify("/srv/files/report.pdf", "report.pdf"), path.COMPONENT)
        self.assertEqual(path.classify("/srv/files/report.pdf", "report"), path.COMPONENT)

    def test_coincidences(self):
        self.assertIsNone(path.classify("/srv/files/reports/x", "port"))
        self.assertIsNone(path.classify("/srv/files/a.txt", "/"))


class Ssrf(unittest.TestCase):
    def test_internal(self):
        metadata = "http://169.254.169.254/latest/meta-data"
        self.assertEqual(url.classify_fetch(metadata, metadata), url.INTERNAL)
        self.assertEqual(url.classify_fetch("http://127.0.0.1:8080/admin", "127.0.0.1"), url.INTERNAL)
        self.assertEqual(url.classify_fetch("http://0x7f000001/", "0x7f000001"), url.INTERNAL)
        self.assertEqual(url.classify_fetch("file:///etc/passwd", "file:///etc/passwd"), url.INTERNAL)

    def test_destination(self):
        self.assertEqual(url.classify_fetch("https://api.partner.com/v1/users", "api.partner.com"), url.DESTINATION)

    def test_not_the_host(self):
        self.assertIsNone(url.classify_fetch("https://api.example.com/users?q=bob", "bob"))
        self.assertIsNone(url.classify_fetch("https://myapi.example.com/", "api"))


class OpenRedirect(unittest.TestCase):
    def test_offsite(self):
        for target in ("https://evil.example/", "//evil.example", "javascript:alert(1)"):
            self.assertEqual(url.classify_redirect(target, target, "shop.test"), url.OFFSITE, target)

    def test_on_site(self):
        self.assertEqual(url.classify_redirect("/dashboard", "/dashboard", "shop.test"), url.TARGET)
        self.assertEqual(url.classify_redirect("https://shop.test/cart", "https://shop.test/cart", "shop.test"), url.TARGET)

    def test_value_not_at_the_start(self):
        self.assertIsNone(url.classify_redirect("/login?next=/x", "/x", "shop.test"))


class CodeInjection(unittest.TestCase):
    def test_structure(self):
        payload = "__import__('os').getcwd()"
        self.assertEqual(pycode.classify(payload, payload), pycode.STRUCTURE)
        self.assertEqual(pycode.classify("len('x') or __import__('os')", "x') or __import__('os"), pycode.STRUCTURE)
        self.assertEqual(pycode.classify("1+1", "1+1"), pycode.STRUCTURE)

    def test_literal(self):
        self.assertEqual(pycode.classify("len('bob')", "bob"), pycode.LITERAL)
        self.assertEqual(pycode.classify("12345", "12345"), pycode.LITERAL)

    def test_coincidence(self):
        self.assertIsNone(pycode.classify("total_price * 2", "price"))


class TemplateInjection(unittest.TestCase):
    def test(self):
        self.assertEqual(template.classify("Hello {{7*7}}", "{{7*7}}"), template.SYNTAX)
        self.assertEqual(template.classify("Hello bob", "bob"), template.TEXT)
        self.assertIsNone(template.classify("Hello bob", "alice"))


class Deserialization(unittest.TestCase):
    def test_gadgets(self):
        protocol_0 = b"cos\ngetcwd\n(tR."
        self.assertEqual(pickle_data.classify(protocol_0, base64.b64encode(protocol_0).decode()), pickle_data.GADGET)
        stack_global = pickle.dumps(os.system)
        self.assertEqual(pickle_data.classify(stack_global, base64.b64encode(stack_global).decode()),
                         pickle_data.GADGET)

    def test_plain_data(self):
        data = pickle.dumps({"user": "bob"})
        self.assertEqual(pickle_data.classify(data, base64.b64encode(data).decode()), pickle_data.DATA)
        urlsafe = base64.urlsafe_b64encode(data).decode().rstrip("=")
        self.assertEqual(pickle_data.classify(data, urlsafe), pickle_data.DATA)

    def test_not_from_the_request(self):
        self.assertIsNone(pickle_data.classify(pickle.dumps({"user": "bob"}), "bob"))


class RegexInjection(unittest.TestCase):
    def test(self):
        self.assertEqual(regex.classify("(a+)+$", "(a+)+$"), regex.NESTED)
        self.assertEqual(regex.classify(r"^(\w*)*@", r"(\w*)*"), regex.NESTED)
        self.assertEqual(regex.classify("^hello$", "hello"), regex.PATTERN)


if __name__ == "__main__":
    unittest.main()
