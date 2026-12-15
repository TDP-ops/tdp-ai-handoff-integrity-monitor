import unittest
from unittest.mock import patch

from handoff_monitor.core import merge_transfer_result


class ReceiverUncheckedTests(unittest.TestCase):
    def evaluate(self, roles=("receiver",), access="not_checked",
                 status="VERIFIED", digest="a"*64, extra=None):
        local = {"verdict": "UNKNOWN", "findings": [
            {"code": "UNVERIFIABLE", "verdict": "UNKNOWN", "artifact_id": "X",
             "observation_role": role, "observation_access": access}
            for role in roles]}
        if extra:
            local["findings"].append(extra)
        arrival = {"body": {"content_sha256": "a"*64, "size_bytes": 1}}
        outcome = {"status": status, "code": "TRANSFER_CHECK",
                   "scope": "collected_dispatch_and_arrival",
                   "checks": {"arrival": {"arrival": arrival}}}
        transfer = {"status": status, "code": "TRANSFER", "artifacts": {"X": outcome}}
        received = {"artifacts": [{"artifact_id": "X", "content_sha256": digest,
                                  "size_bytes": 1}]}
        with patch("handoff_monitor.core.observe_file", return_value=("a"*64, 1)):
            return merge_transfer_result(local, transfer, received=received,
                                         sender_files={"X": "source.bin"})

    def test_receiver_unchecked_resolved(self):
        result = self.evaluate()
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn("RECEIVER_CHECK_CONFIRMED_BY_SIGNED_ARRIVAL",
                      [f["code"] for f in result["findings"]])

    def test_sender_unchecked_preserved(self):
        result = self.evaluate(roles=("sender", "receiver"))
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertTrue(any(f.get("observation_role") == "sender"
                            for f in result["findings"]))

    def test_other_access_preserved(self):
        self.assertEqual(self.evaluate(access="unavailable")["verdict"], "UNKNOWN")

    def test_missing_proof_preserved(self):
        self.assertEqual(self.evaluate(status="UNKNOWN")["verdict"], "UNKNOWN")

    def test_receiver_declaration_mismatch(self):
        self.assertEqual(self.evaluate(digest="b"*64)["verdict"], "ALERT")

    def test_unrelated_unknown_preserved(self):
        result = self.evaluate(extra={"code": "UNVERIFIABLE", "verdict": "UNKNOWN",
                                      "artifact_id": "X"})
        self.assertEqual(result["verdict"], "UNKNOWN")
