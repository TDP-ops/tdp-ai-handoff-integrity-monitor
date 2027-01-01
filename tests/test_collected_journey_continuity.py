"""Regression tests for collected multi-hop verdict reconciliation."""
import unittest
from unittest.mock import patch

from handoff_monitor.journey_complete import compare_journey_complete_validated


class CollectedJourneyContinuityTests(unittest.TestCase):
    def evaluate(self, *, digest="a" * 64, version="V1",
                 proof="VERIFIED", prior_findings=None, edge_verdict="PASS"):
        hops = [
            {"sent": {"handoff_id": "H1", "from_step": "A", "to_step": "B"},
             "received": {"handoff_id": "H1"}},
            {"sent": {"handoff_id": "H2", "from_step": "B", "to_step": "C"},
             "received": {"handoff_id": "H2"}},
        ]
        common = {"run_id": "R", "artifact_id": "X",
                  "artifact_version_id": "V1", "content_sha256": "a" * 64,
                  "size_bytes": 10}
        arrival = dict(common, to_step="B", receiver_id="B")
        dispatch = dict(common, from_step="B", sender_id="B",
                        content_sha256=digest, artifact_version_id=version)
        transfers = [
            {"status": "VERIFIED", "artifacts": {"X": {
                "status": "VERIFIED", "checks": {
                    "arrival": {"arrival": {"body": arrival}}}}}},
            {"status": proof, "artifacts": {"X": {
                "status": proof, "checks": {
                    "dispatch": {"dispatch": {"body": dispatch}}}}}},
        ]
        edge = {"verdict": "PASS", "findings": [], "format_status": "PASS_SCOPED"}
        base = {"verdict": "UNKNOWN", "handoffs": [edge, edge],
                "findings": prior_findings if prior_findings is not None else [
                    {"code": "UNVERIFIABLE", "verdict": "UNKNOWN",
                     "explanation": "Independent agent custody not established"}]}
        with patch("handoff_monitor.journey_complete.compare_journey_validated",
                   return_value=base), patch(
                   "handoff_monitor.journey_complete.compare_handoff_with_format_health",
                   return_value=edge), patch(
                   "handoff_monitor.custody.compare_transfer_evidence",
                   side_effect=transfers), patch(
                   "handoff_monitor.core.merge_transfer_result",
                   return_value=dict(edge, verdict=edge_verdict)):
            return compare_journey_complete_validated(
                {"run_id": "R"}, hops, collected_transfer=True,
                sender_ids_by_handoff={"H1": "A", "H2": "B"},
                receiver_ids_by_handoff={"H1": "B", "H2": "C"})

    def test_verified_continuity_resolves_legacy_placeholder(self):
        result = self.evaluate()
        self.assertEqual("PASS", result["verdict"])
        self.assertEqual("VERIFIED", result["transfer_continuity_status"])

    def test_changed_bytes_alert(self):
        result = self.evaluate(digest="b" * 64)
        self.assertEqual("ALERT", result["verdict"])
        self.assertIn("INTERHOP_BYTES_MISMATCH",
                      [f["code"] for f in result["findings"]])

    def test_unverified_transformation_unknown(self):
        result = self.evaluate(version="V2")
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertIn("INTERHOP_TRANSFORMATION_UNVERIFIED",
                      [f["code"] for f in result["findings"]])

    def test_missing_proof_unknown(self):
        self.assertEqual("UNKNOWN", self.evaluate(proof="UNKNOWN")["verdict"])

    def test_unrelated_uncertainty_preserved(self):
        self.assertEqual("UNKNOWN", self.evaluate(prior_findings=[
            {"code": "UNVERIFIABLE", "verdict": "UNKNOWN",
             "explanation": "Version transition declared but not authenticated"}
        ])["verdict"])

    def test_edge_alert_dominates_continuity(self):
        self.assertEqual("ALERT", self.evaluate(edge_verdict="ALERT")["verdict"])
