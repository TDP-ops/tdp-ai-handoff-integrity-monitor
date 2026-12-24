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

    def test_observed_removal_selectors(self):
        for output, permitted, expected in (
                (b"A\nC\n", (), ["line:2"]),
                (b"A\nC\n", ("line:3",), ["line:2"]),
                (b"A\n", ("line:3",), ["line:2", "line:3"])):
            with self.subTest(output=output, permitted=permitted):
                result = self.compare(output, permitted=permitted)
                self.assertEqual("PASS_SCOPED", result["status"])
                self.assertEqual(expected, result["removed"])

    def test_no_unproven_removal_reported(self):
        result = compare_text_removals(
            before=b"A\nA\n", after=b"A\n", required=(),
            permitted=("line:1", "line:2"))
        self.assertEqual("UNKNOWN", result["status"])
        self.assertEqual([], result["removed"])
        result = self.compare(b"A\nD\n")
        self.assertEqual("ALERT", result["status"])
        self.assertEqual([], result["removed"])

    def test_partial_required_removals(self):
        result = self.compare(b"A\nC\n", required=("line:2", "line:3"))
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["line:2"], result["removed"])
        self.assertEqual(["line:3"], result["missing_required"])
        self.assertEqual([], result["unauthorized_removed"])

    def test_wrong_line_removed(self):
        result = self.compare(b"B\nC\n")
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["line:1"], result["unauthorized_removed"])
        self.assertEqual(["line:2"], result["missing_required"])

    def test_required_duplicate_identity_ambiguous(self):
        result = compare_text_removals(
            before=b"A\nA\n", after=b"A\n", required=("line:1",),
            permitted=())
        self.assertEqual("UNKNOWN", result["status"])
        self.assertEqual([], result["removed"])

    def test_no_execution(self):
        result = self.compare(b"A\nB\nC\n")
        self.assertEqual("ALERT", result["status"])
        self.assertEqual(["line:2"], result["missing_required"])
