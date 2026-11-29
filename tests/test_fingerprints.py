"""A finding stays the same finding when its code moves."""

import sys
import unittest

from iast_agent import frames, reporter, sarif


def finding(line, function="view", file="/srv/app/main.py"):
    return {"rule": "sql-injection", "kind": "exploit", "severity": "critical", "sink": "sqlite3.Cursor.execute",
            "source": {"origin": "query", "name": "id", "value": "1"},
            "location": {"file": file, "line": line, "function": function}}


class Fingerprints(unittest.TestCase):
    def test_the_line_is_not_part_of_the_finding(self):
        self.assertEqual(reporter.key(finding(10)), reporter.key(finding(42)))
        self.assertNotEqual(reporter.key(finding(10)), reporter.key(finding(10, function="other")))

    def test_sarif_fingerprints_ignore_the_line_and_the_checkout_folder(self):
        def fingerprint(item, base_dir):
            [result] = sarif.to_sarif([item], base_dir)["runs"][0]["results"]
            return result["partialFingerprints"]["iastFinding/v2"]

        here = fingerprint(finding(10, file="/home/dev/repo/app/main.py"), "/home/dev/repo")
        in_ci = fingerprint(finding(42, file="/runner/work/repo/app/main.py"), "/runner/work/repo")
        self.assertEqual(here, in_ci)

    @unittest.skipUnless(sys.version_info >= (3, 11), "qualified names need Python 3.11")
    def test_methods_with_the_same_name_are_told_apart(self):
        class UserView:
            def get(self):
                pass

        class ItemView:
            def get(self):
                pass

        users, items = frames.code_location(UserView.get)[2], frames.code_location(ItemView.get)[2]
        self.assertTrue(users.endswith("UserView.get"), users)
        self.assertNotEqual(users, items)


if __name__ == "__main__":
    unittest.main()
