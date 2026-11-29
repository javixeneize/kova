import unittest

from iast_agent.detection import sql


class SqlClassification(unittest.TestCase):
    def check(self, statement, value, expected):
        self.assertEqual(sql.classify(statement, value), expected, f"{value!r} in {statement!r}")

    def test_value_inside_a_literal_is_concatenation(self):
        self.check("SELECT * FROM users WHERE name = 'alice'", "alice", sql.LITERAL)

    def test_harmless_value_with_sql_words_stays_a_literal(self):
        self.check("SELECT * FROM users WHERE name = 'Ben and Jerry'", "Ben and Jerry", sql.LITERAL)

    def test_classic_injection_changes_the_structure(self):
        self.check("SELECT * FROM users WHERE name = '' OR '1'='1'", "' OR '1'='1", sql.STRUCTURE)

    def test_injection_without_spaces(self):
        self.check("SELECT * FROM users WHERE name = ''OR'1'='1'", "'OR'1'='1", sql.STRUCTURE)

    def test_comment_injection(self):
        self.check("SELECT * FROM users WHERE name = 'admin'--' AND pw = 'x'", "admin'--", sql.STRUCTURE)

    def test_value_that_leaves_a_literal_open(self):
        self.check("SELECT * FROM users WHERE name = 'alice''", "alice'", sql.STRUCTURE)

    def test_numbers(self):
        self.check("SELECT * FROM items WHERE id = 42", "42", sql.NUMBER)
        self.check("SELECT * FROM items WHERE id = 1 OR 1=1", "1 OR 1=1", sql.STRUCTURE)

    def test_identifiers(self):
        self.check("SELECT * FROM users ORDER BY name", "name", sql.IDENTIFIER)
        self.check("SELECT * FROM users ORDER BY users.name", "users.name", sql.IDENTIFIER)

    def test_coincidences_are_ignored(self):
        self.check("SELECT * FROM users WHERE login = 'username'", "name", None)
        self.check("SELECT name FROM users WHERE id = 1", "e FROM u", None)
        self.check("SELECT * FROM items WHERE id = 2024", "202", None)

    def test_escaped_value_does_not_match(self):
        self.check("SELECT * FROM users WHERE name = 'O''Brien'", "O'Brien", None)


class Dialects(unittest.TestCase):
    def check(self, dialect, statement, value, expected):
        self.assertEqual(sql.classify(statement, value, dialect=dialect), expected,
                         f"{dialect}: {value!r} in {statement!r}")

    def test_mysql_trailing_backslash_escapes_the_quote(self):
        self.check(sql.MYSQL, "SELECT * FROM users WHERE name = 'abc\\' AND pw = 'x'", "abc\\", sql.STRUCTURE)

    def test_postgres_keeps_backslashes_in_plain_strings(self):
        self.check(sql.POSTGRES, "SELECT * FROM users WHERE name = 'abc\\' AND pw = 'x'", "abc\\", sql.LITERAL)
        self.check(sql.POSTGRES, "SELECT * FROM users WHERE name = E'abc\\' AND pw = 'x'", "abc\\", sql.STRUCTURE)

    def test_mysql_escaped_quote_stays_inside_the_literal(self):
        statement, value = "SELECT * FROM users WHERE name = '\\' OR 1=1 -- '", "\\' OR 1=1 -- "
        self.check(sql.MYSQL, statement, value, sql.LITERAL)
        self.check(sql.SQLITE, statement, value, sql.STRUCTURE)

    def test_mysql_comments_and_double_quoted_strings(self):
        self.check(sql.MYSQL, "SELECT * FROM users WHERE name = 'admin'#' AND pw = 'x'", "admin'#", sql.STRUCTURE)
        self.check(sql.MYSQL, 'SELECT * FROM users WHERE name = "alice"', "alice", sql.LITERAL)
        self.check(sql.MYSQL, 'SELECT * FROM users WHERE name = "" OR ""=""', '" OR ""="', sql.STRUCTURE)

    def test_postgres_dollar_quotes(self):
        self.check(sql.POSTGRES, "SELECT $$hello alice$$", "alice", sql.LITERAL)
        self.check(sql.POSTGRES, "SELECT $$x$$; DROP TABLE users; --$$", "x$$; DROP TABLE users; --", sql.STRUCTURE)

    def test_broken_statements(self):
        for dialect, statement, broken in [
            (sql.SQLITE, "SELECT 'a'", False), (sql.SQLITE, "SELECT 'a''", True),
            (sql.MYSQL, "SELECT 'a\\'", True), (sql.POSTGRES, "SELECT 'a\\'", False),
            (sql.POSTGRES, "SELECT $$a", True), (sql.SQLITE, "SELECT 1 /* a", True),
        ]:
            self.assertEqual(sql.is_broken(statement, sql.tokenize(statement, dialect)), broken,
                             f"{dialect}: {statement!r}")


if __name__ == "__main__":
    unittest.main()
