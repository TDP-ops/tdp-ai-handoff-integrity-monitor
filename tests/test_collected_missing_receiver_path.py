import unittest
from unittest.mock import patch
from handoff_monitor.core import merge_transfer_result


class MissingReceiverPathTests(unittest.TestCase):
    def evaluate(self, *, digest="a"*64, other=False, status="VERIFIED"):
        local = {"verdict": "UNKNOWN", "findings": [
            {"code": "RECEIVER_PATH_MISSING", "verdict": "UNKNOWN", "artifact_id": "X"}]}
        if other:
            local["findings"].append({"code": "UNVERIFIABLE", "verdict": "UNKNOWN"})
        arrival = {"body": {"content_sha256": "a"*64, "size_bytes": 1}}
        outcome = {"status": status, "code": "MATCHING_COLLECTED_TRANSFER_OBSERVATIONS",
                   "scope": "collected_dispatch_and_arrival",
                   "checks": {"arrival": {"arrival": arrival}}}
        transfer = {"status": status, "code": "TRANSFER", "artifacts": {"X": outcome}}
        received = {"artifacts": [{"artifact_id": "X", "content_sha256": digest,
                                  "size_bytes": 1}]}
        with patch("handoff_monitor.core.observe_file", return_value=("a"*64, 1)):
            return merge_transfer_result(local, transfer, received=received,
                                         sender_files={"X": "source.bin"})

    def test_matching_arrival_resolves_path(self):
        self.assertEqual(self.evaluate()["verdict"], "PASS")

    def test_receiver_declaration_mismatch(self):
        self.assertEqual(self.evaluate(digest="b"*64)["verdict"], "ALERT")

    def test_other_unknown_preserved(self):
        self.assertEqual(self.evaluate(other=True)["verdict"], "UNKNOWN")

    def test_missing_proof_preserved(self):
        self.assertEqual(self.evaluate(status="UNKNOWN")["verdict"], "UNKNOWN")
