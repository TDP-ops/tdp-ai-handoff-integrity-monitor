import sqlite3
import unittest

from handoff_monitor.sqlite_transform_integrity import compare_sqlite_removals


def database(rows, extra=False):
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT)")
        connection.executemany("INSERT INTO items VALUES (?, ?)", rows)
        if extra:
            connection.execute("CREATE TABLE extra(id INTEGER PRIMARY KEY)")
        connection.commit()
        return connection.serialize()
    finally:
        connection.close()


A = '["items",[["int",1]]]'
B = '["items",[["int",2]]]'


class SQLiteTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, permitted=()):
        return compare_sqlite_removals(
            before=database([(1,"a"),(2,"b"),(3,"c")]),
            after=after, required=(A,), permitted=permitted)

    def test_exact_removal(self):
        self.assertEqual("PASS_SCOPED", self.compare(
            database([(2,"b"),(3,"c")]))["status"])

    def test_missing_required(self):
        self.assertEqual([A], self.compare(
            database([(1,"a"),(2,"b"),(3,"c")]))["missing_required"])

    def test_optional_and_unauthorized(self):
        after = database([(3,"c")])
        self.assertEqual([B], self.compare(after)["unauthorized_removed"])
        self.assertEqual("PASS_SCOPED", self.compare(after, permitted=(B,))["status"])

    def test_other_changes(self):
        for after in (database([(2,"changed"),(3,"c")]),
                      database([(2,"b"),(3,"c"),(4,"d")]),
                      database([(2,"b"),(3,"c")], extra=True)):
            self.assertEqual("ALERT", self.compare(after)["status"])

    def test_invalid_database(self):
        self.assertEqual("UNKNOWN", self.compare(b"invalid")["status"])
