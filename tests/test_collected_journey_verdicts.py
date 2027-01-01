"""Regression coverage for collected evidence routing and journey aggregation."""
import unittest
from unittest.mock import patch

from handoff_monitor import compare_journey_complete_validated


class CollectedJourneyVerdictTests(unittest.TestCase):
    def evaluate(self, edges, statuses, *, local="PASS", base="UNKNOWN",
                 collected=True, explicit=None):
        hops = [{"sent": {"handoff_id": hid, "from_step": sender,
                          "to_step": receiver}, "received": {"handoff_id": hid}}
                for hid, sender, receiver in edges]
        senders = {hid: sender for hid, sender, _ in edges}
        receivers = {hid: receiver for hid, _, receiver in edges}
        baseline = {"verdict": base, "findings": [], "handoffs": []}

        def transfer(plan, sent, **kwargs):
            status = statuses[sent["handoff_id"]]
            return {"status": status, "code": "TEST_TRANSFER", "artifacts": {}}

        with patch("handoff_monitor.journey_complete.compare_journey_validated",
                   return_value=baseline), patch(
                   "handoff_monitor.journey_complete.compare_handoff_with_format_health",
                   return_value={"verdict": local, "findings": []}), patch(
                   "handoff_monitor.custody.compare_transfer_evidence",
                   side_effect=transfer) as compare:
            result = compare_journey_complete_validated(
                {"run_id": "R", "journey_mode": "dag"}, hops, collected_transfer=collected,
                transfer_evidence_by_handoff=explicit,
                sender_ids_by_handoff=senders, receiver_ids_by_handoff=receivers)
            return result, compare.call_args_list

    def test_parallel_edges_are_independent(self):
        edges = [("AB", "A", "B"), ("AC", "A", "C"), ("AD", "A", "D")]
        result, calls = self.evaluate(edges, {"AB": "VERIFIED", "AC": "UNKNOWN",
                                              "AD": "ALERT"})
        self.assertEqual(result["verdict"], "ALERT")
        self.assertEqual(result["transfer_journey_status"], "ALERT")
        self.assertEqual(set(result["transfer_edge_results"]), {"AB", "AC", "AD"})
        self.assertEqual([c.kwargs["expected_receiver_id"] for c in calls],
                         ["B", "C", "D"])
        self.assertTrue(all(c.kwargs["collected"] for c in calls))

    def test_successive_edges_preserve_sender_and_receiver(self):
        result, calls = self.evaluate([("AB", "A", "B"), ("BC", "B", "C")],
                                      {"AB": "VERIFIED", "BC": "VERIFIED"})
        self.assertEqual(result["transfer_journey_status"], "VERIFIED")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertEqual([(c.kwargs["expected_sender_id"],
                           c.kwargs["expected_receiver_id"]) for c in calls],
                         [("A", "B"), ("B", "C")])

    def test_missing_evidence_is_unknown(self):
        result, _ = self.evaluate([("AB", "A", "B"), ("BC", "B", "C")],
                                  {"AB": "VERIFIED", "BC": "UNKNOWN"})
        self.assertEqual(result["transfer_journey_status"], "UNKNOWN")
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_local_unknown_is_preserved(self):
        result, _ = self.evaluate([("AB", "A", "B")], {"AB": "VERIFIED"},
                                  local="UNKNOWN", base="PASS")
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_topology_alert_prevents_transfer_evaluation(self):
        result, calls = self.evaluate([("AB", "A", "B")], {}, base="ALERT")
        self.assertEqual(result["verdict"], "ALERT")
        self.assertEqual(calls, [])

    def test_legacy_default_does_not_collect(self):
        result, calls = self.evaluate([("AB", "A", "B")], {}, collected=False)
        self.assertNotIn("transfer_edge_results", result)
        self.assertEqual(calls, [])

    def test_explicit_and_collected_modes_cannot_mix(self):
        result, calls = self.evaluate([("AB", "A", "B")], {}, explicit={})
        self.assertEqual(result["verdict"], "ALERT")
        self.assertEqual(result["findings"][-1]["code"],
                         "AMBIGUOUS_TRANSFER_EVIDENCE_MODE")
        self.assertEqual(calls, [])
