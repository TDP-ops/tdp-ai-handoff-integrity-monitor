import unittest

from handoff_monitor.csv_transform_integrity import compare_csv_removals


class CSVTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, required=("X",), permitted=()):
        return compare_csv_removals(
            before=b"X,Y,Z\n1,2,3\n4,5,6\n",
            after=after, required=required, permitted=permitted)

    def test_exact_removal(self):
        self.assertEqual("PASS_SCOPED", self.compare(b"Y,Z\n2,3\n5,6\n")["status"])

    def test_missing_required(self):
        result = self.compare(b"X,Y,Z\n1,2,3\n4,5,6\n")
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["X"], result["missing_required"])

    def test_unauthorized_removal(self):
        result = self.compare(b"Z\n3\n6\n")
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["Y"], result["unauthorized_removed"])
        self.assertEqual("PASS_SCOPED", self.compare(
            b"Z\n3\n6\n", permitted=("Y",))["status"])

    def test_other_changes(self):
        for after in (b"Y,Z\n9,3\n5,6\n", b"Y,Z\n5,6\n2,3\n",
                      b"Z,Y\n3,2\n6,5\n", b"Y,Z\n2,3\n",
                      b"Y,Z,W\n2,3,0\n5,6,0\n"):
            with self.subTest(after=after):
                self.assertEqual("ALERT", self.compare(after)["status"])

    def test_ambiguous_structure(self):
        self.assertEqual("UNKNOWN", self.compare(b"Y,Y\n2,3\n")["status"])
