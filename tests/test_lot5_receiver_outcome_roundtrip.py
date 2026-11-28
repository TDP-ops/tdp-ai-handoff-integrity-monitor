"""Synthetic cross-process B-to-verifier signed outcome integration tests.

No network transport or independently administered identities are claimed.
"""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class SignedOutcomeRoundtripTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.receiver = self.root / "receiver"
        self.verifier = self.root / "verifier"
        self.receiver.mkdir()
        self.verifier.mkdir()
        self.private = self.receiver / "key.priv"
        self.public = self.receiver / "key.pub"
        self.file = self.receiver / "incoming.bin"
        self.report = self.receiver / "outcome.json"
        self.target = b"synthetic cross-boundary transfer payload"
        self.expected = self.verifier / "expected.json"
        self.expected.write_text(json.dumps({
            "run_id": "RUN-1", "handoff_id": "H-1",
            "artifact_id": "ART-1",
            "expected_sha256": hashlib.sha256(self.target).hexdigest(),
            "expected_size": len(self.target)}), encoding="utf-8")
        created = self.cli("receiver-init", "--private-key", self.private,
                           "--public-key", self.public)
        self.pin = created["public_key_sha256"]
        self.registry = self.verifier / "trust.sqlite"
        enrolled = self.cli(
            "verifier-enroll", "--registry", self.registry,
            "--public-key", self.public, "--receiver-id", "RECEIVER-B",
            "--key-id", "KEY-1", "--approved-fingerprint", self.pin)
        self.assertEqual("PINNED_KEY_ENROLLED", enrolled["status"])

    def cli(self, *arguments):
        proc = subprocess.run(
            [sys.executable, "-m", "handoff_monitor.receiver_cli",
             *map(str, arguments)],
            cwd=Path(__file__).resolve().parents[1],
            text=True, capture_output=True, timeout=15)
        self.assertIn(proc.returncode, (0, 1), proc.stderr)
        return json.loads(proc.stdout)

    def sign(self):
        return self.cli("receiver-report", "--private-key", self.private,
                        "--expected", self.expected, "--file", self.file,
                        "--receiver-id", "RECEIVER-B", "--key-id", "KEY-1",
                        "--output", self.report)

    def verify(self):
        return self.cli("verifier-check-report", "--report", self.report,
                        "--expected", self.expected, "--registry", self.registry,
                        "--receiver-id", "RECEIVER-B", "--key-id", "KEY-1")

    def test_four_receiver_states_verified_by_separate_process(self):
        variants = (
            ("correct", self.target, "RECEIVED_VERIFIED_LOCALLY", "VERIFIED_LOCAL_RECEIPT"),
            ("missing", None, "NOT_RECEIVED", "ALERT"),
            ("incomplete", self.target[:7], "INCOMPLETE", "ALERT"),
            ("modified", b"x" * len(self.target), "INTEGRITY_MISMATCH", "ALERT"),
        )
        for label, payload, code, verified in variants:
            with self.subTest(label=label):
                self.report.unlink(missing_ok=True)
                self.file.unlink(missing_ok=True)
                if payload is not None:
                    self.file.write_bytes(payload)
                signed = self.sign()
                self.assertEqual("REPORT_SIGNED", signed["status"])
                self.assertEqual(code, signed["code"])
                result = self.verify()
                self.assertEqual(verified, result["status"])
                self.assertEqual(code, result["code"])

    def test_modified_signed_report_is_rejected(self):
        self.file.write_bytes(self.target)
        self.sign()
        report = json.loads(self.report.read_text(encoding="utf-8"))
        report["body"]["code"] = "NOT_RECEIVED"
        report["body"]["status"] = "ALERT"
        self.report.write_text(json.dumps(report), encoding="utf-8")
        self.assertEqual("ALERT", self.verify()["status"])

    def test_signed_report_replay_is_rejected_after_restart(self):
        self.file.write_bytes(self.target)
        self.sign()
        self.assertEqual("VERIFIED_LOCAL_RECEIPT", self.verify()["status"])
        # A new verifier process reuses the persisted registry.
        replay = self.verify()
        self.assertEqual(("ALERT", "report_replay"),
                         (replay["status"], replay["reason"]))

    def test_untrusted_receiver_key_is_not_accepted(self):
        self.file.write_bytes(self.target)
        self.sign()
        other = self.verifier / "untrusted.sqlite"
        result = self.cli(
            "verifier-check-report", "--report", self.report,
            "--expected", self.expected, "--registry", other,
            "--receiver-id", "RECEIVER-B", "--key-id", "KEY-1")
        self.assertEqual(("UNKNOWN", "untrusted_receiver_key"),
                         (result["status"], result["reason"]))

    def test_expected_context_mismatch_rejected(self):
        self.file.write_bytes(self.target)
        self.sign()
        expected = json.loads(self.expected.read_text(encoding="utf-8"))
        expected["handoff_id"] = "H-CHANGED"
        self.expected.write_text(json.dumps(expected), encoding="utf-8")
        result = self.verify()
        self.assertEqual(("ALERT", "context_mismatch"),
                         (result["status"], result["reason"]))


if __name__ == "__main__":
    unittest.main()
