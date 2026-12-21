import unittest

from handoff_monitor.text_transform_integrity import compare_text_removals


class TextTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, required=("line:2",), permitted=()):
        return compare_text_removals(before=b"A\nB\nC\n", after=after,
                                     required=required, permitted=permitted)

    def test_exact_removal(self):
        self.assertEqual("PASS_SCOPED", self.compare(b"A\nC\n")["status"])

    def test_other_changes(self):
        for after in (b"A\nB\nC\n", b"A\n", b"C\nA\n",
                      b"A\nD\n", b"A\nC", b"A\nC\nD\n"):
            with self.subTest(after=after):
                self.assertEqual("ALERT", self.compare(after)["status"])

    def test_missing_source_line(self):
        self.assertEqual("ALERT", self.compare(
            b"A\nC\n", required=("line:4",))["status"])

    def test_unsupported_content(self):
        for after in (b"A\r\nC\r\n", b"\xff", b"\xef\xbb\xbfA\n"):
            self.assertEqual("UNKNOWN", self.compare(after)["status"])

    def test_optional_removal(self):
        self.assertEqual("PASS_SCOPED", self.compare(
            b"A\n", permitted=("line:3",))["status"])
        self.assertEqual("PASS_SCOPED", self.compare(
            b"A\nC\n", permitted=("line:3",))["status"])
        self.assertEqual("ALERT", self.compare(
            b"D\n", permitted=("line:3",))["status"])

    def test_ambiguous_optional_removal(self):
        self.assertEqual("UNKNOWN", compare_text_removals(
            before=b"A\nA\n", after=b"A\n", required=(),
            permitted=("line:1", "line:2"))["status"])
