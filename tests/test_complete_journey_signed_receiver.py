"""Multi-hop signed receiver observations: reuse existing verified outcome logic."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from handoff_monitor import compare_journey_complete_validated
from handoff_monitor.receiver_registry import ReceiverTrustRegistry
from handoff_monitor.receiver_outcome import sign_receiver_outcome
from test_lot4_adversarial_journey import two_hop_baseline


class SignedJourneyOutcomes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.raw = b"record_id,amount\n1,2\n"
        self.paths = [(root / "a.csv", root / "b.csv"),
                      (root / "b2.csv", root / "c.csv")]
        for a, b in self.paths:
            a.write_bytes(self.raw)
            b.write_bytes(self.raw)
        self.plan, self.hops = two_hop_baseline()
        digest = hashlib.sha256(self.raw).hexdigest()
        for hop in self.hops:
            for event in (hop["sent"], hop["received"]):
                art = event["artifacts"][0]
                art["kind"] = "csv"
                art["checks"] = {"exact_bytes": True}
                art["content_sha256"] = digest
                art["size_bytes"] = len(self.raw)
        self.registry = ReceiverTrustRegistry(root / "trust.sqlite")
        self.keys = {}
        for rid in ("B", "C"):
            private = Ed25519PrivateKey.generate()
            self.keys[rid] = private
            public = private.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw)
            self.registry.enroll_key(
                receiver_id=rid, key_id="K1", public_key=public)
        self.evidence = {}
        self.receivers = {}
        for hop, (a, b), rid in zip(
                self.hops, self.paths, ("B", "C")):
            hid = hop["sent"]["handoff_id"]
            self.evidence[hid] = {
                "sender_files": {"ART-001": a},
                "receiver_files": {}}
            self.receivers[hid] = rid

    def report(self, index):
        hop = self.hops[index]
        rid = ("B", "C")[index]
        return sign_receiver_outcome(
            file_path=self.paths[index][1],
            expected_sha256=hashlib.sha256(self.raw).hexdigest(),
            expected_size=len(self.raw),
            private_key=self.keys[rid], receiver_id=rid, key_id="K1",
            run_id=hop["sent"]["run_id"],
            handoff_id=hop["sent"]["handoff_id"],
            artifact_id="ART-001")

    def check(self, reports):
        return compare_journey_complete_validated(
            self.plan, self.hops, file_evidence=self.evidence,
            receiver_registry=self.registry,
            receiver_ids_by_handoff=self.receivers,
            outcome_reports_by_handoff=reports)

    def test_received_both_hops_reports_received_not_global_pass(self):
        reports = {
            hop["sent"]["handoff_id"]: {"ART-001": self.report(index)}
            for index, hop in enumerate(self.hops)}
        result = self.check(reports)
        self.assertEqual("RECEIVED", result["receiver_journey_status"])
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("UNKNOWN", result["custody_status"])
        self.assertTrue(all(
            e["delivery_status"] == "RECEIVED"
            for e in result["receiver_edge_results"].values()))

    def test_b_reports_file_missing_on_second_hop(self):
        self.paths[1][1].unlink()
        reports = {
            hop["sent"]["handoff_id"]: {"ART-001": self.report(index)}
            for index, hop in enumerate(self.hops)}
        result = self.check(reports)
        second = self.hops[1]["sent"]["handoff_id"]
        self.assertEqual("NOT_RECEIVED",
                         result["receiver_edge_results"][second]["delivery_status"])
        self.assertEqual("NOT_RECEIVED", result["receiver_journey_status"])
        self.assertEqual("NOT_RECEIVED",
                         result["receiver_edge_results"][second]["failure_codes"]["ART-001"])
        self.assertEqual("ALERT", result["verdict"])

    def test_no_response_does_not_claim_not_received(self):
        result = self.check({})
        self.assertEqual("UNKNOWN", result["receiver_journey_status"])
        self.assertEqual("UNKNOWN", result["verdict"])

    def test_corruption_is_distinct_from_nonreceipt(self):
        self.paths[1][1].write_bytes(b"x" * len(self.raw))
        reports = {
            hop["sent"]["handoff_id"]: {"ART-001": self.report(index)}
            for index, hop in enumerate(self.hops)}
        result = self.check(reports)
        second = self.hops[1]["sent"]["handoff_id"]
        self.assertEqual("RECEIVER_FAILURE", result["receiver_journey_status"])
        self.assertEqual("INTEGRITY_MISMATCH",
                         result["receiver_edge_results"][second]["failure_codes"]["ART-001"])
        self.assertEqual("ALERT", result["verdict"])

    def test_old_call_keeps_same_contract_without_reports(self):
        result = compare_journey_complete_validated(
            self.plan, self.hops, file_evidence=self.evidence)
        self.assertNotIn("receiver_journey_status", result)
        self.assertEqual("UNKNOWN", result["verdict"])


if __name__ == "__main__":
    unittest.main()
