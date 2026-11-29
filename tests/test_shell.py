import unittest

from iast_agent.detection import shell


class ShellClassification(unittest.TestCase):
    def check(self, command, value, expected):
        self.assertEqual(shell.classify_shell(command, value), expected, f"{value!r} in {command!r}")

    def test_plain_word(self):
        self.check("ping -c 1 127.0.0.1", "127.0.0.1", shell.WORD)

    def test_separators_newline_and_substitution(self):
        self.check("ping -c 1 127.0.0.1;id", "127.0.0.1;id", shell.STRUCTURE)
        self.check("ping -c 1 127.0.0.1\nid", "127.0.0.1\nid", shell.STRUCTURE)
        self.check("ping -c 1 $(id)", "$(id)", shell.STRUCTURE)

    def test_quotes(self):
        self.check("ping -c 1 '127.0.0.1'", "127.0.0.1", shell.WORD)
        self.check("ping -c 1 'a'; id #'", "a'; id #", shell.STRUCTURE)
        self.check('echo "hi $(id)"', "hi $(id)", shell.STRUCTURE)

    def test_spaces_and_options(self):
        self.check("ls -la /tmp/x y", "x y", shell.ARGUMENT)
        self.check("tar -czf out.tgz --checkpoint-action=exec=sh", "--checkpoint-action=exec=sh", shell.OPTION)

    def test_coincidence(self):
        self.check("ping -c 1 127.0.0.1", "ing", None)

    def test_argv(self):
        self.assertIsNone(shell.classify_argv(["ping", "-c", "1", "8.8.8.8"], "8.8.8.8"))
        self.assertEqual(shell.classify_argv(["ping", "-c", "1", "--help"], "--help"), shell.OPTION)
        self.assertEqual(shell.classify_argv(["/usr/bin/whoami"], "/usr/bin/whoami"), shell.EXECUTABLE)
        self.assertIsNone(shell.classify_argv(["ping", "-c", "1", "--help"], "--help", skip=[3]))


if __name__ == "__main__":
    unittest.main()
