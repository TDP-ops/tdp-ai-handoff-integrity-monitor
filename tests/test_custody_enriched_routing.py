"""Custody must not suppress a proven local format defect or invent receipt."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.custody import compare_handoff_with_custody
from test_lot4_structural_abstentions import load


class EnrichedCustodyRoutingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        folder = Path(self.temp.name)
        self.a = folder / "sender.csv"
        self.b = folder / "receiver.csv"

    def records(self, raw):
        plan, sent, received = (
            load("run-plan.json"), load("pass-sent.json"),
            load("pass-received.json"))
        for event in (sent, received):
            artifact = event["artifacts"][0]
            artifact["kind"] = "csv"
            artifact["content_sha256"] = hashlib.sha256(raw).hexdigest()
            artifact["size_bytes"] = len(raw)
            artifact["checks"] = {"exact_bytes": True}
        return plan, sent, received

    def test_known_format_defect_precedes_signed_receipt_verification(self):
        raw = b"record_id,record_id\n1,2\n"
        self.a.write_bytes(raw)
        self.b.write_bytes(raw)
        plan, sent, received = self.records(raw)
        result = compare_handoff_with_custody(
            plan, sent, received,
            sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.b})
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("ALERT", result["local_verdict"])
        self.assertEqual("NOT_EVALUATED", result["custody_status"])
        self.assertEqual("DUPLICATE_CSV_HEADER",
                         result["local_result"]["format_results"]["receiver:ART-001"]["code"])

    def test_missing_receiver_evidence_remains_unknown(self):
        raw = b"record_id,amount\n1,2\n"
        self.a.write_bytes(raw)
        plan, sent, received = self.records(raw)
        result = compare_handoff_with_custody(
            plan, sent, received,
            sender_files={"ART-001": self.a},
            receiver_files={})
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("UNKNOWN", result["custody_status"])
        self.assertEqual("FILE_NOT_OBSERVABLE",
                         result["local_result"]["format_results"]["receiver:ART-001"]["code"])


if __name__ == "__main__":
    unittest.main()
