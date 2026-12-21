import unittest

from handoff_monitor.json_transform_integrity import compare_json_removals


class JSONTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, required=("/x",), permitted=()):
        return compare_json_removals(
            before=b'{"x":1,"y":{"a/b":2},"z":[true,3]}',
            after=after, required=required, permitted=permitted)

    def test_exact_removal(self):
        self.assertEqual("PASS_SCOPED", self.compare(
            b'{"z":[true,3],"y":{"a/b":2}}')["status"])

    def test_missing_required(self):
        result = self.compare(b'{"x":1,"y":{"a/b":2},"z":[true,3]}')
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["/x"], result["missing_required"])

    def test_nested_removal(self):
        after = b'{"y":{},"z":[true,3]}'
        self.assertEqual(["/y/a~1b"], self.compare(after)["unauthorized_removed"])
        self.assertEqual("PASS_SCOPED", self.compare(
            after, permitted=("/y/a~1b",))["status"])

    def test_other_changes(self):
        for after in (b'{"y":{"a/b":2},"z":[1,3]}',
                      b'{"y":{"a/b":2},"z":[3,true]}',
                      b'{"y":{"a/b":2},"z":[true]}',
                      b'{"y":{"a/b":9},"z":[true,3]}',
                      b'{"y":{"a/b":2},"z":[true,3],"w":0}'):
            with self.subTest(after=after):
                self.assertEqual("ALERT", self.compare(after)["status"])

    def test_ambiguous_json(self):
        for after in (b'{"y":1,"y":2}', b'{"y":NaN}', b'{'):
            self.assertEqual("UNKNOWN", self.compare(after)["status"])
