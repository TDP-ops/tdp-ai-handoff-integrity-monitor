"""Enriched journey: local format ALERT on any edge, custody stays UNKNOWN."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from handoff_monitor import (
    compare_journey_validated, compare_journey_complete_validated,
)
from test_lot4_adversarial_journey import two_hop_baseline


class CompleteJourneyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.a, self.b = root / "a.csv", root / "b.csv"

    def prepared(self, data):
        plan, hops = two_hop_baseline()
        for hop in hops:
            for event in (hop["sent"], hop["received"]):
                item = event["artifacts"][0]
                item["kind"] = "csv"
                item["checks"] = {"exact_bytes": True}
                item["content_sha256"] = hashlib.sha256(data).hexdigest()
                item["size_bytes"] = len(data)
        self.a.write_bytes(data)
        self.b.write_bytes(data)
        evidence = {
            hop["sent"]["handoff_id"]: {
                "sender_files": {"ART-001": self.a},
                "receiver_files": {"ART-001": self.b}
            } for hop in hops
        }
        return plan, hops, evidence

    def test_bad_csv_on_second_hop_promotes_journey_alert(self):
        plan, hops, evidence = self.prepared(
            b"record_id,record_id\n1,2\n")
        legacy = compare_journey_validated(
            plan, hops, file_evidence=evidence)
        result = compare_journey_complete_validated(
            plan, hops, file_evidence=evidence)
        self.assertEqual("UNKNOWN", legacy["verdict"])
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("ALERT", result["format_journey_status"])
        self.assertEqual(2, len(result["handoffs"]))
        self.assertEqual("DUPLICATE_CSV_HEADER", result["handoffs"][1]
                         ["format_results"]["receiver:ART-001"]["code"])

    def test_clean_local_journey_does_not_claim_remote_receipt(self):
        plan, hops, evidence = self.prepared(
            b"record_id,amount\n1,2\n")
        result = compare_journey_complete_validated(
            plan, hops, file_evidence=evidence)
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("UNKNOWN", result["custody_status"])
        self.assertEqual("PASS_SCOPED", result["format_journey_status"])

    def test_missing_second_hop_evidence_remains_unknown(self):
        plan, hops, evidence = self.prepared(
            b"record_id,amount\n1,2\n")
        del evidence[hops[1]["sent"]["handoff_id"]]
        result = compare_journey_complete_validated(
            plan, hops, file_evidence=evidence)
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("UNKNOWN", result["format_journey_status"])
        self.assertEqual("UNKNOWN", result["handoffs"][1]["format_status"])

    def test_invalid_event_never_bypasses_schema_validation(self):
        plan, hops, evidence = self.prepared(
            b"record_id,amount\n1,2\n")
        hops[1]["received"]["manifest_role"] = "invalid"
        result = compare_journey_complete_validated(
            plan, hops, file_evidence=evidence)
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("NOT_EVALUATED_INVALID_MANIFEST",
                         result["format_journey_status"])

    def test_unexpected_evidence_handoff_is_rejected(self):
        plan, hops, evidence = self.prepared(
            b"record_id,amount\n1,2\n")
        evidence["H-OTHER"] = evidence[hops[0]["sent"]["handoff_id"]]
        result = compare_journey_complete_validated(
            plan, hops, file_evidence=evidence)
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("NOT_EVALUATED_UNEXPECTED_EVIDENCE",
                         result["format_journey_status"])


if __name__ == "__main__":
    unittest.main()
