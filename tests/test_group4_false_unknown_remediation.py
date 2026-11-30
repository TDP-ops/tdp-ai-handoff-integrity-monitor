"""Group 4: provable format defects now have typed findings, no false PASS."""
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.format_health import check_format_health
from handoff_monitor.format_handoff import compare_handoff_with_format_health
from test_lot4_structural_abstentions import load
from test_lot4_xlsx_sheets import build_xlsx


class FalseUnknownRemediationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.a = Path(self.temp.name) / "sender"
        self.b = Path(self.temp.name) / "receiver"

    def check(self, kind, raw):
        self.a.write_bytes(raw)
        self.b.write_bytes(raw)
        plan, sent, received = (
            load("run-plan.json"), load("pass-sent.json"), load("pass-received.json"))
        for record in (sent, received):
            item = record["artifacts"][0]
            item["kind"] = kind
            item["checks"] = {"exact_bytes": True}
            item["content_sha256"] = hashlib.sha256(raw).hexdigest()
        return compare_handoff_with_format_health(
            plan, sent, received,
            sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.b})

    def test_duplicate_csv_header_is_alert(self):
        result = self.check("csv", b"record_id,record_id\n1,2\n")
        self.assertEqual(("ALERT", "DUPLICATE_CSV_HEADER"),
                         (result["verdict"], result["format_results"]["receiver:ART-001"]["code"]))

    def test_duplicate_json_keys_are_strict_contract_alert(self):
        result = self.check("json", b'{"items":1,"items":2}')
        self.assertEqual(("ALERT", "DUPLICATE_JSON_KEYS"),
                         (result["verdict"], result["format_results"]["receiver:ART-001"]["code"]))

    def test_missing_worksheet_part_is_alert(self):
        result = self.check("xlsx", build_xlsx(missing_part=True))
        self.assertEqual(("ALERT", "XLSX_WORKSHEET_PART_MISSING"),
                         (result["verdict"], result["format_results"]["receiver:ART-001"]["code"]))

    def test_non_sqlite_is_alert(self):
        result = self.check("db_schema", b"not a SQLite database")
        self.assertEqual(("ALERT", "NOT_SQLITE_DATABASE"),
                         (result["verdict"], result["format_results"]["receiver:ART-001"]["code"]))

    def test_invalid_text_utf8_is_alert(self):
        result = self.check("text", b"first\n\xff\nend")
        self.assertEqual(("ALERT", "INVALID_TEXT_UTF8"),
                         (result["verdict"], result["format_results"]["receiver:ART-001"]["code"]))

    def test_valid_sqlite_does_not_false_alert(self):
        connection = sqlite3.connect(str(self.a))
        connection.execute("CREATE TABLE t (id INTEGER)")
        connection.commit()
        connection.close()
        result = check_format_health(kind="db_schema", file_path=self.a)
        self.assertEqual(("PASS_SCOPED", "SQLITE_QUICK_CHECK_VALID"),
                         (result["status"], result["code"]))

    def test_no_receiver_evidence_stays_unknown(self):
        self.a.write_bytes(b"record_id,amount\n1,2\n")
        plan, sent, received = (
            load("run-plan.json"), load("pass-sent.json"), load("pass-received.json"))
        raw = self.a.read_bytes()
        for event in (sent, received):
            item = event["artifacts"][0]
            item["kind"] = "csv"
            item["checks"] = {"exact_bytes": True}
            item["content_sha256"] = hashlib.sha256(raw).hexdigest()
        result = compare_handoff_with_format_health(
            plan, sent, received,
            sender_files={"ART-001": self.a}, receiver_files={})
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("FILE_NOT_OBSERVABLE",
                         result["format_results"]["receiver:ART-001"]["code"])

    def test_unsupported_ole_xlsx_stays_unknown(self):
        self.a.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 100)
        result = check_format_health(kind="xlsx", file_path=self.a)
        self.assertEqual("UNKNOWN", result["status"])


if __name__ == "__main__":
    unittest.main()
