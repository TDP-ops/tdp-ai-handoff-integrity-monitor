"""Group 4 file-format health: alert only on demonstrably invalid content."""
import json
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.format_health import check_format_health
from test_lot4_xlsx_sheets import build_xlsx


class FileFormatHealthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = Path(self.tmp.name) / "candidate"

    def check(self, kind):
        return check_format_health(kind=kind, file_path=self.file)

    def test_invalid_json_is_alert(self):
        self.file.write_bytes(b'{"x":')
        self.assertEqual(("ALERT", "INVALID_JSON_DOCUMENT"),
                         (self.check("json")["status"], self.check("json")["code"]))

    def test_valid_json_is_scoped_not_whole_file_pass(self):
        self.file.write_text(json.dumps({"x": 1}))
        r = self.check("json")
        self.assertEqual("PASS_SCOPED", r["status"])
        self.assertFalse(r["full_file_fidelity_proven"])

    def test_invalid_utf8_csv_is_alert_under_utf8_contract(self):
        self.file.write_bytes(b"record_id,\xff\n")
        r = self.check("csv")
        self.assertEqual("ALERT", r["status"])
        self.assertEqual("INVALID_CSV_UTF8_OR_SYNTAX", r["code"])

    def test_valid_csv_is_scoped(self):
        self.file.write_bytes(b"record_id,amount\n1,25\n")
        self.assertEqual("PASS_SCOPED", self.check("csv")["status"])

    def test_invalid_xlsx_is_alert(self):
        self.file.write_bytes(b"not a zip")
        self.assertEqual(("ALERT", "INVALID_XLSX_ARCHIVE"),
                         (self.check("xlsx")["status"], self.check("xlsx")["code"]))

    def test_valid_minimal_xlsx_package_scoped(self):
        self.file.write_bytes(build_xlsx())
        self.assertEqual("PASS_SCOPED", self.check("xlsx")["status"])

    def test_encrypted_ole_container_abstains(self):
        self.file.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100)
        self.assertEqual(("UNKNOWN", "ENCRYPTED_OR_UNSUPPORTED_XLSX"),
                         (self.check("xlsx")["status"], self.check("xlsx")["code"]))

    def test_unknown_pdf_profile_not_falsely_invalid(self):
        self.file.write_bytes(b"%PDF-1.7\n")
        self.assertEqual(("UNKNOWN", "FORMAT_VALIDATOR_UNSUPPORTED"),
                         (self.check("pdf")["status"], self.check("pdf")["code"]))

    def test_missing_observation_remains_unknown(self):
        self.assertEqual(("UNKNOWN", "FILE_NOT_OBSERVABLE"),
                         (self.check("csv")["status"], self.check("csv")["code"]))


if __name__ == "__main__":
    unittest.main()
