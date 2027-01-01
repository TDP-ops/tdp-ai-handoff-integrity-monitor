"""Public collected-transfer orchestration regression checks."""
import unittest
from unittest.mock import patch, Mock
from handoff_monitor import _verify_collected_transfers


class PublicCollectedTransferTests(unittest.TestCase):
    def evaluate(self, *, count=1, evidence=None, collection=None, baseline="UNKNOWN", final="UNKNOWN", policy_events=(), final_evidence=None, refreshed=None, **policy_kwargs):
        plan = {"run_id": "R", "steps": ["A", "B"] if count == 1 else ["A", "B", "C"]}
        plan["contracts"] = [dict(from_step=left, to_step=right)
                             for left, right in zip(plan["steps"], plan["steps"][1:])]
        hops = []
        for i in range(count):
            sent = dict(run_id="R", handoff_id="H"+str(i), contract_id="C",
                        contract_version="1", from_step=plan["steps"][i], to_step=plan["steps"][i+1],
                        event_id="E"+str(i), manifest_role="sent",
                        artifacts=[dict(artifact_id="X", artifact_version_id="V",
                                        content_sha256="a"*64, size_bytes=1)])
            if i in policy_events:
                sent["lifecycle_events"] = [{"event_type": "modified", "event_id": "M"}]
            hops.append(dict(sent=sent, received={}))
        identities = {hop["sent"]["handoff_id"]: hop["sent"]["from_step"] for hop in hops}
        receivers = {hop["sent"]["handoff_id"]: hop["sent"]["to_step"] for hop in hops}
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
                                      dict({"verdict": final, "findings": []}, **(final_evidence or {}))] + ([refreshed] if refreshed is not None else [])) as compare:
            result = _verify_collected_transfers(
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
        self.assertEqual(verify.call_args.kwargs["expected_agent_ids"],
                         {"sent": "A", "received": "B"})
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

    def test_policy_adapter_binds_signed_agent_by_manifest_role(self):
        from handoff_monitor.policy_handoff import compare_handoff_with_policy_validated
        from handoff_monitor.policy_evidence import sign_policy_grant
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        private = Ed25519PrivateKey.generate()
        plan = dict(run_id="R", contracts=[dict(
            contract_id="C", version="1", from_step="A", to_step="B",
            allowed_lifecycle_events=["modified"], allowed_transforms=["REMOVE"])])
        context = dict(run_id="R", handoff_id="H", contract_id="C",
                       contract_version="1", from_step="A", to_step="B")
        event = dict(event_id="M", event_type="modified", step_id="B",
                     artifact_id="X", policy_ref="P", transform_id="REMOVE")
        sent = dict(context, manifest_role="sent", lifecycle_events=[])
        received = dict(context, manifest_role="received", lifecycle_events=[event])
        grant = sign_policy_grant(
            private_key=private, issuer_id="I", key_id="K", policy_ref="P",
            run_id="R", handoff_id="H", contract_id="C", contract_version="1",
            step_id="B", artifact_id="X", event_type="modified", event_id="M",
            instruction=dict(agent_id="B", operation="remove",
                             parameters={"transform_id": "REMOVE"}, limits={},
                             required=["X"], permitted=[], protected=[]))
        for agent, status in (("B", "VERIFIED_POLICY_AUTHORIZATIONS"),
                              ("A", "ALERT"), (None, "UNKNOWN")):
            with self.subTest(agent=agent), patch(
                    "handoff_monitor.policy_handoff.compare_handoff_validated",
                    return_value={"verdict": "UNKNOWN", "findings": []}):
                result = compare_handoff_with_policy_validated(
                    plan, sent, received, policy_approvals={("received", "M"): grant},
                    trusted_issuer_keys={("I", "K"): private.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)},
                    issuer_policy_scope={"I": {"P"}}, revoked_policy_refs=set(),
                    revoked_issuer_keys=set(),
                    expected_agent_ids={"sent": "A", "received": agent})
                self.assertEqual(status, result["policy_status"])
                self.assertEqual("ALERT" if status == "ALERT" else "UNKNOWN",
                                 result["verdict"])

    def test_pending_protection_public_verdict(self):
        from test_instruction_registry import InstructionRegistryTests
        from handoff_monitor.policy_evidence import sign_policy_grant
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        fixture = InstructionRegistryTests()
        fixture.setUp()
        key = Ed25519PrivateKey.generate()
        expected = dict(fixture.expected, step_id="C", handoff_id="H1")
        instruction = dict(fixture.grant["body"]["instruction"], agent_id="C")
        grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                  **expected, instruction=instruction)
        trust = dict(fixture.trust, expected=expected, trusted_issuer_keys={
            ("I", "K"): key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
        self.assertEqual("REGISTERED", fixture.registry.register(grant, **trust)["status"])

        def observation(sender, receiver, digest, version):
            body = dict(run_id="R", artifact_id="X", content_sha256=digest,
                        size_bytes=1, artifact_version_id=version)
            return dict(status="VERIFIED", scope="collected_dispatch_and_arrival",
                        checks={
                            "dispatch": {"dispatch": {"body": dict(
                                body, sender_id=sender, from_step=sender)}},
                            "arrival": {"arrival": {"body": dict(
                                body, receiver_id=receiver, to_step=receiver)}}})

        for changed in (False, True):
            incoming = observation("A", "B", "a"*64, "V1")
            outgoing = observation("B", "C", "b"*64 if changed else "a"*64,
                                   "V2" if changed else "V1")
            result, _, _, _ = self.evaluate(
                count=2, final="PASS", instruction_registry=fixture.registry,
                final_evidence={
                    "transfer_edge_results": {
                        "H0": {"artifacts": {"X": incoming}},
                        "H1": {"artifacts": {"X": outgoing}}},
                    "transfer_continuity_results": [{
                        "incoming_handoff_id": "H0", "outgoing_handoff_id": "H1"}]})
            self.assertEqual("ALERT" if changed else "PASS", result["verdict"])
            self.assertEqual(3, len(result["pending_protection_results"]))
            if changed:
                self.assertEqual("PREMATURE_ARTIFACT_MODIFICATION",
                                 result["findings"][-1]["code"])

        gid = grant["body"]["grant_id"]
        for previous, following in (("PENDING", "EXECUTING"),
                                    ("EXECUTING", "CLOSED")):
            self.assertEqual("TRANSITIONED", fixture.registry._transition(
                gid, previous=previous, following=following)["status"])
            for changed in (False, True):
                incoming = observation("A", "B", "a"*64, "V1")
                outgoing = observation("B", "C", "b"*64 if changed else "a"*64,
                                       "V2" if changed else "V1")
                result, _, _, _ = self.evaluate(
                    count=2, final="PASS", instruction_registry=fixture.registry,
                    final_evidence={
                        "transfer_edge_results": {
                            "H0": {"artifacts": {"X": incoming}},
                            "H1": {"artifacts": {"X": outgoing}}},
                        "transfer_continuity_results": [{
                            "incoming_handoff_id": "H0", "outgoing_handoff_id": "H1"}]})
                self.assertEqual("ALERT" if changed else "PASS", result["verdict"])
                self.assertEqual(1, len(result["pending_protection_results"]))
                if changed:
                    self.assertEqual("PREMATURE_ARTIFACT_MODIFICATION",
                                     result["findings"][-1]["code"])


    def test_pending_missing_observations_block_pass(self):
        from test_instruction_registry import InstructionRegistryTests
        fixture = InstructionRegistryTests()
        fixture.setUp()
        fixture.registry.register(fixture.grant, **fixture.trust)
        result, _, _, _ = self.evaluate(
            final="PASS", instruction_registry=fixture.registry)
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("PENDING_TRANSFER_EVIDENCE_MISSING",
                         result["findings"][-1]["code"])


    def test_collector_closure_and_reference_refresh(self):
        from handoff_monitor import InstructionRegistry
        registry = InstructionRegistry("R")
        observation = {"status": "VERIFIED"}
        boundary = {"incoming_handoff_id": "H0", "outgoing_handoff_id": "H1"}
        evidence = {
            "transfer_edge_results": {
                "H0": {"artifacts": {"X": observation}},
                "H1": {"artifacts": {"X": observation}}},
            "transfer_continuity_results": [boundary]}
        reference = {"artifact_id": "X", "handoff_id": "H1",
                     "content_sha256": "b"*64, "size_bytes": 1}
        for status in ("VERIFIED", "ALERT", "UNKNOWN", "ERROR"):
            with self.subTest(status=status), patch.object(
                    registry, "verify_pending_transfer",
                    return_value={"status": "NOT_APPLICABLE"}), patch.object(
                    registry, "verify_pending_boundary",
                    return_value={"status": "NOT_APPLICABLE"}), patch.object(
                    registry, "executing_for_boundary", return_value=["G"]), patch(
                    "handoff_monitor.finalize_authorized_transformation",
                    return_value=({"status": status, "state": "CLOSED",
                                   "reference": reference} if status == "VERIFIED"
                                  else {"status": status, "code": "TEST_FAILURE"})) as close:
                result, _, compare, _ = self.evaluate(
                    count=2, instruction_registry=registry, final_evidence=evidence,
                    evidence={"H1": {"sender_files": {"X": "output.csv"}}},
                    refreshed={"verdict": "PASS", "findings": [],
                               "transfer_continuity_results": [boundary]})
                close.assert_called_once()
                self.assertEqual("PASS" if status == "VERIFIED" else status,
                                 result["verdict"])
                self.assertEqual(3 if status == "VERIFIED" else 2,
                                 compare.call_count)
                self.assertEqual([dict(reference, grant_id="G")] if status == "VERIFIED"
                                 else [], result["validated_transformation_references"])
