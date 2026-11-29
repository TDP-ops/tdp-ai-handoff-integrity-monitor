"""End-to-end local signed outcome -> main custody verdict regression tests.

No network delivery or independently administered receiver identity is inferred.
"""
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from handoff_monitor.custody import compare_handoff_with_custody
from handoff_monitor.receiver_outcome import sign_receiver_outcome
from handoff_monitor.receiver_registry import ReceiverTrustRegistry
from test_lot4_structural_abstentions import load


class SignedOutcomeCustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.sender = root / "sent.bin"
        self.receiver = root / "received.bin"
        self.raw = b"deliberate synthetic receiver outcome verification"
        self.sender.write_bytes(self.raw)
        self.plan, self.sent, self.received = (
            load("run-plan.json"), load("pass-sent.json"),
            load("pass-received.json"))
        self.aid = self.sent["artifacts"][0]["artifact_id"]
        sha = hashlib.sha256(self.raw).hexdigest()
        for event in (self.sent, self.received):
            artifact = event["artifacts"][0]
            artifact["content_sha256"] = sha
            artifact["size_bytes"] = len(self.raw)
        self.private = Ed25519PrivateKey.generate()
        self.registry = ReceiverTrustRegistry(root / "trust.sqlite")
        public = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw)
        self.registry.enroll_key(receiver_id="B", key_id="K1",
                                 public_key=public)

    def signed_report(self):
        return sign_receiver_outcome(
            file_path=self.receiver,
            expected_sha256=hashlib.sha256(self.raw).hexdigest(),
            expected_size=len(self.raw),
            private_key=self.private, receiver_id="B", key_id="K1",
            run_id=self.sent["run_id"],
            handoff_id=self.sent["handoff_id"], artifact_id=self.aid)

    def check(self, reports):
        return compare_handoff_with_custody(
            self.plan, self.sent, self.received,
            sender_files={self.aid: self.sender},
            receiver_files={}, registry=self.registry, receipts={},
            outcome_reports=reports, expected_receiver_id="B")

    def test_local_success_is_verified_but_not_global_pass(self):
        self.receiver.write_bytes(self.raw)
        outcome = self.check({self.aid: self.signed_report()})
        self.assertEqual("VERIFIED_LOCAL_RECEIPTS", outcome["receiver_status"])
        self.assertEqual("VERIFIED_LOCAL_RECEIPT",
                         outcome["outcome_results"][self.aid]["status"])
        self.assertEqual("UNKNOWN", outcome["verdict"])

    def test_missing_file_report_promotes_to_alert_with_code(self):
        outcome = self.check({self.aid: self.signed_report()})
        self.assertEqual("ALERT", outcome["verdict"])
        self.assertEqual("NOT_RECEIVED",
                         outcome["receiver_failure_codes"][self.aid])
        self.assertEqual("ALERT", outcome["receiver_status"])

    def test_short_file_report_promotes_to_alert(self):
        self.receiver.write_bytes(self.raw[:5])
        outcome = self.check({self.aid: self.signed_report()})
        self.assertEqual("INCOMPLETE",
                         outcome["receiver_failure_codes"][self.aid])

    def test_modified_file_report_promotes_to_alert(self):
        self.receiver.write_bytes(b"x" * len(self.raw))
        outcome = self.check({self.aid: self.signed_report()})
        self.assertEqual("INTEGRITY_MISMATCH",
                         outcome["receiver_failure_codes"][self.aid])

    def test_missing_report_is_unknown_not_not_received(self):
        outcome = self.check({})
        self.assertEqual("UNKNOWN", outcome["verdict"])
        self.assertEqual("RECEIVER_REPORT_MISSING",
                         outcome["outcome_results"][self.aid]["code"])

    def test_tampered_signature_does_not_prove_nonreceipt(self):
        report = self.signed_report()
        report["body"]["code"] = "INCOMPLETE"
        outcome = self.check({self.aid: report})
        self.assertEqual("ALERT", outcome["verdict"])
        self.assertNotEqual("INCOMPLETE",
                            outcome["receiver_failure_codes"].get(self.aid))
        self.assertEqual("invalid_signature",
                         outcome["outcome_results"][self.aid]["reason"])

    def test_untrusted_key_is_unknown_not_failure(self):
        report = self.signed_report()
        # Registry without registered keys; do not accept untrusted B statement.
        self.registry = ReceiverTrustRegistry(Path(self.tmp.name) / "untrusted.sqlite")
        outcome = self.check({self.aid: report})
        self.assertEqual("UNKNOWN", outcome["verdict"])
        self.assertEqual("untrusted_receiver_key",
                         outcome["outcome_results"][self.aid]["reason"])

    def test_conflicting_receipt_and_report_alert(self):
        self.receiver.write_bytes(self.raw)
        report = self.signed_report()
        result = compare_handoff_with_custody(
            self.plan, self.sent, self.received,
            sender_files={self.aid: self.sender}, receiver_files={},
            registry=self.registry, receipts={self.aid: {"body": {}, "signature": ""}},
            outcome_reports={self.aid: report}, expected_receiver_id="B")
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("OUTCOME_EVIDENCE_CONFLICT", result["receiver_status"])

    def test_wrong_handoff_context_blocks_asserted_failure(self):
        report = self.signed_report()
        report["body"]["handoff_id"] = "H-OTHER"
        # Signature no longer valid; wrong-context cannot establish file absence.
        outcome = self.check({self.aid: report})
        self.assertEqual("ALERT", outcome["verdict"])
        self.assertNotIn(self.aid, outcome["receiver_failure_codes"])

    def test_original_custody_api_still_works_without_outcomes(self):
        result = compare_handoff_with_custody(
            self.plan, self.sent, self.received,
            sender_files={self.aid: self.sender}, receiver_files={},
            registry=self.registry, receipts={}, expected_receiver_id="B")
        self.assertNotIn("outcome_results", result)


if __name__ == "__main__":
    unittest.main()
