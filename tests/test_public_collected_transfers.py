"""Public collected-transfer orchestration regression checks."""
import unittest
from unittest.mock import patch, Mock
from handoff_monitor import verify_collected_transfers


class PublicCollectedTransferTests(unittest.TestCase):
    def evaluate(self, *, count=1, evidence=None, collection=None, baseline="UNKNOWN", final="UNKNOWN", policy_events=(), **policy_kwargs):
        plan = {"run_id": "R", "steps": ["A", "B"] if count == 1 else ["A", "B", "C"]}
        hops = []
        for i in range(count):
            sent = dict(run_id="R", handoff_id="H"+str(i), contract_id="C",
                        contract_version="1", from_step="A", to_step="B",
                        event_id="E"+str(i), manifest_role="sent",
                        artifacts=[dict(artifact_id="X", artifact_version_id="V",
                                        content_sha256="a"*64, size_bytes=1)])
            if i in policy_events:
                sent["lifecycle_events"] = [{"event_type": "modified", "event_id": "M"}]
            hops.append(dict(sent=sent, received={}))
        identities = {hop["sent"]["handoff_id"]: "A" for hop in hops}
        receivers = {key: "B" for key in identities}
        validator = Mock()
        validator.is_valid.return_value = True
        collector = Mock()
        collector.poll.return_value = collection or {}
        path = ("handoff_monitor.compare_handoff_complete_validated" if count == 1
                else "handoff_monitor.compare_journey_complete_validated")
        with patch("handoff_monitor.validation._validators",
                   return_value={"run_plan": validator, "event": validator}), patch(
                   "handoff_monitor.create_authenticated_transfer_collector",
                   return_value=collector) as factory, patch(
                   path, side_effect=[{"verdict": baseline, "findings": []},
                                      {"verdict": final, "findings": []}]) as compare:
            result = verify_collected_transfers(
                plan, hops, sources={}, registry=Mock(),
                sender_ids_by_handoff=identities, receiver_ids_by_handoff=receivers,
                file_evidence=evidence, **policy_kwargs)
            return result, factory, compare, collector

    def test_single_cycle(self):
        result, factory, compare, collector = self.evaluate()
        collector.poll.assert_called_once()
        self.assertEqual([c.kwargs["collected_transfer"] for c in compare.call_args_list],
                         [False, True])
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_multiple_transfers(self):
        _, factory, compare, collector = self.evaluate(count=2)
        collector.poll.assert_called_once()
        self.assertEqual(len(compare.call_args_list[-1].args[1]), 2)

    def test_invalid_file_mapping(self):
        result, factory, compare, _ = self.evaluate(count=2, evidence={"H0": []})
        self.assertEqual(result["verdict"], "ALERT")
        factory.assert_not_called()
        compare.assert_not_called()

    def test_malformed_candidate(self):
        result, _, _, _ = self.evaluate(collection={"S": {"invalid_indices": [0]}})
        self.assertEqual(result["verdict"], "ALERT")
        self.assertEqual(result["findings"][-1]["code"], "MALFORMED_COLLECTED_EVENT")

    def test_baseline_alert_stops_collection(self):
        result, factory, _, _ = self.evaluate(baseline="ALERT")
        self.assertEqual(result["verdict"], "ALERT")
        factory.assert_not_called()

    def test_policy_single_verified_does_not_upgrade_integrity(self):
        with patch("handoff_monitor.policy_handoff.compare_handoff_with_policy_validated",
                   return_value={"verdict": "UNKNOWN",
                                 "policy_status": "VERIFIED_POLICY_AUTHORIZATIONS",
                                 "policy_results": {}}) as verify:
            result, _, _, _ = self.evaluate(policy_events=(0,), policy_approvals={})
        verify.assert_called_once()
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertEqual(result["policy_status"], "VERIFIED_POLICY_AUTHORIZATIONS")

    def test_policy_journey_rejects_invalid_authorization(self):
        with patch("handoff_monitor.policy_handoff.compare_handoff_with_policy_validated",
                   return_value={"verdict": "ALERT", "policy_status": "ALERT",
                                 "policy_results": {}}) as verify:
            result, _, _, _ = self.evaluate(count=2, final="PASS",
                policy_events=(1,), policy_approvals_by_handoff={"H1": {}})
        verify.assert_called_once()
        self.assertEqual(result["verdict"], "ALERT")
        self.assertEqual(result["findings"][-1]["handoff_id"], "H1")
        self.assertEqual(result["policy_edge_results"]["H0"]["policy_status"],
                         "NOT_APPLICABLE")

    def test_policy_missing_evidence_blocks_pass(self):
        with patch("handoff_monitor.policy_handoff.compare_handoff_with_policy_validated",
                   return_value={"verdict": "UNKNOWN", "policy_status": "UNKNOWN",
                                 "policy_results": {}}) as verify:
            result, _, _, _ = self.evaluate(count=2, final="PASS",
                policy_events=(1,), policy_approvals_by_handoff={})
        verify.assert_called_once()
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertEqual(result["findings"][-1]["code"],
                         "POLICY_AUTHORIZATION_UNVERIFIED")

    def test_policy_unexpected_handoff_rejected(self):
        result, factory, _, _ = self.evaluate(count=2,
            policy_approvals_by_handoff={"OTHER": {}})
        self.assertEqual(result["verdict"], "ALERT")
        factory.assert_not_called()
