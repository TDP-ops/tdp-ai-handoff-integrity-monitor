"""Invalid file format raises main handoff ALERT, never fabricates custody PASS."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.format_handoff import compare_handoff_with_format_health
from test_lot4_structural_abstentions import load


class FormatHandoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sender = Path(self.tmp.name) / "sender.json"
        self.receiver = Path(self.tmp.name) / "receiver.json"
        self.plan, self.sent, self.received = (
            load("run-plan.json"), load("pass-sent.json"),
            load("pass-received.json"))
        for event in (self.sent, self.received):
            event["artifacts"][0]["kind"] = "json"

    def run_check(self, raw, *, receiver_present=True):
        self.sender.write_bytes(raw)
        self.receiver.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        for event in (self.sent, self.received):
            event["artifacts"][0]["content_sha256"] = digest
            event["artifacts"][0]["size_bytes"] = len(raw)
        return compare_handoff_with_format_health(
            self.plan, self.sent, self.received,
            sender_files={"ART-001": self.sender},
            receiver_files=({"ART-001": self.receiver}
                            if receiver_present else {}))

    def test_equal_corrupt_bytes_are_not_false_pass(self):
        result = self.run_check(b'{"foo":')
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("ALERT", result["format_status"])
        self.assertEqual("INVALID_JSON_DOCUMENT",
                         result["format_results"]["receiver:ART-001"]["code"])

    def test_equal_valid_bytes_are_only_scoped(self):
        result = self.run_check(b'{"foo":1}')
        self.assertEqual("PASS_SCOPED", result["format_status"])
        self.assertEqual("PASS", result["verdict"])
        # PASS is the legacy local comparator's verdict, not remote custody.

    def test_receiver_without_observed_file_is_not_fabricated_failure(self):
        result = self.run_check(b'{"foo":1}', receiver_present=False)
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("UNKNOWN", result["format_status"])
        self.assertEqual("FILE_NOT_OBSERVABLE",
                         result["format_results"]["receiver:ART-001"]["code"])


if __name__ == "__main__":
    unittest.main()
