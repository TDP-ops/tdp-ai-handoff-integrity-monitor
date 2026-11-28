"""Synthetic receiver-local status contract regression tests."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.receiver_check import check_receiver_file


class ReceiverCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.target = self.folder / "received.bin"
        self.content = b"receiver-local synthetic payload"
        self.digest = hashlib.sha256(self.content).hexdigest()

    def check(self, *, digest=None, size=None):
        return check_receiver_file(
            file_path=self.target,
            expected_sha256=self.digest if digest is None else digest,
            expected_size=len(self.content) if size is None else size)

    def test_missing_artifact_reports_local_absence(self):
        outcome = self.check()
        self.assertEqual(("ALERT", "NOT_RECEIVED"),
                         (outcome["status"], outcome["code"]))
        self.assertEqual("receiver_observation", outcome["stage"])

    def test_matching_file_is_local_only(self):
        self.target.write_bytes(self.content)
        outcome = self.check()
        self.assertEqual(("PASS_LOCAL", "RECEIVED_VERIFIED_LOCALLY"),
                         (outcome["status"], outcome["code"]))
        self.assertEqual(self.digest, outcome["observed_sha256"])

    def test_truncated_file_is_incomplete(self):
        self.target.write_bytes(self.content[:-5])
        outcome = self.check()
        self.assertEqual(("ALERT", "INCOMPLETE"),
                         (outcome["status"], outcome["code"]))

    def test_changed_content_reports_mismatch(self):
        self.target.write_bytes(b"changed content with equal length!!")
        outcome = self.check(size=len(b"changed content with equal length!!"))
        self.assertEqual(("ALERT", "INTEGRITY_MISMATCH"),
                         (outcome["status"], outcome["code"]))

    def test_non_file_path_is_unreadable(self):
        self.target.mkdir()
        outcome = self.check()
        self.assertEqual(("ALERT", "UNREADABLE"),
                         (outcome["status"], outcome["code"]))

    def test_invalid_expected_digest_is_configuration_error(self):
        with self.assertRaises(ValueError):
            self.check(digest="invalid")

    def test_expected_larger_file_does_not_claim_pass(self):
        self.target.write_bytes(self.content)
        outcome = self.check(size=len(self.content) + 1)
        self.assertEqual("INCOMPLETE", outcome["code"])


if __name__ == "__main__":
    unittest.main()
