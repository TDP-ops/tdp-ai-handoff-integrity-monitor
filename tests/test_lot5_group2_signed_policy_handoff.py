"""Signed policy-grant integration regressions for Group 2."""
import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from handoff_monitor.policy_evidence import sign_policy_grant
from handoff_monitor.policy_handoff import compare_handoff_with_policy_validated
from test_lot4_adversarial_lifecycle import lifecycle_case


class SignedPolicyHandoffTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.sent, self.received = lifecycle_case(
            "declared_rejection_untrusted")
        self.event = self.received["lifecycle_events"][0]
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.keys = {("ISSUER", "KEY1"): self.public}
        self.scope = {"ISSUER": {"POLICY-UNTRUSTED"}}

    def sign(self):
        return sign_policy_grant(
            private_key=self.private, issuer_id="ISSUER", key_id="KEY1",
            policy_ref=self.event["policy_ref"],
            run_id=self.plan["run_id"],
            handoff_id=self.received["handoff_id"],
            contract_id=self.received["contract_id"],
            contract_version=self.received["contract_version"],
            step_id=self.event["step_id"],
            artifact_id=self.event["artifact_id"],
            event_type=self.event["event_type"],
            event_id=self.event["event_id"])

    def check(self, approvals, *, keys=None, scope=None, revoked=None):
        return compare_handoff_with_policy_validated(
            self.plan, self.sent, self.received,
            policy_approvals=approvals,
            trusted_issuer_keys=self.keys if keys is None else keys,
            issuer_policy_scope=self.scope if scope is None else scope,
            revoked_policy_refs=set() if revoked is None else revoked,
            revoked_issuer_keys=set())

    def test_verified_scope_is_explicit_not_global_pass(self):
        outcome = self.check({("received", self.event["event_id"]): self.sign()})
        self.assertEqual("VERIFIED_POLICY_AUTHORIZATIONS",
                         outcome["policy_status"])
        self.assertEqual("VERIFIED_POLICY_GRANT",
                         outcome["policy_results"]["received:" + self.event["event_id"]]["status"])
        self.assertEqual("UNKNOWN", outcome["verdict"])

    def test_missing_approval_has_specific_code(self):
        outcome = self.check({})
        self.assertEqual("UNKNOWN", outcome["policy_status"])
        self.assertEqual("SIGNED_POLICY_APPROVAL_MISSING",
                         outcome["policy_results"]["received:" + self.event["event_id"]]["code"])

    def test_untrusted_authority_never_creates_authorization(self):
        outcome = self.check({("received", self.event["event_id"]): self.sign()}, keys={})
        self.assertEqual("ALERT", outcome["verdict"])
        self.assertEqual("UNTRUSTED_POLICY_ISSUER",
                         outcome["policy_results"]["received:" + self.event["event_id"]]["code"])

    def test_revocation_alerts(self):
        outcome = self.check({("received", self.event["event_id"]): self.sign()},
                             revoked={"POLICY-UNTRUSTED"})
        self.assertEqual("ALERT", outcome["verdict"])
        self.assertEqual("POLICY_REVOKED",
                         outcome["policy_results"]["received:" + self.event["event_id"]]["code"])

    def test_modified_grant_cannot_hide_invalid_signature(self):
        signed = self.sign()
        signed["body"]["artifact_id"] = "NOT-THE-ARTIFACT"
        outcome = self.check({("received", self.event["event_id"]): signed})
        self.assertEqual("ALERT", outcome["verdict"])
        self.assertEqual("INVALID_POLICY_SIGNATURE",
                         outcome["policy_results"]["received:" + self.event["event_id"]]["code"])

    def test_undeclared_approval_alerts(self):
        result = self.check({("received", "FAKE"): self.sign()})
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("UNEXPECTED_POLICY_APPROVAL", result["policy_status"])

    def test_legacy_api_remains_unchanged(self):
        from handoff_monitor import compare_handoff_validated
        self.assertEqual("UNKNOWN",
                         compare_handoff_validated(self.plan, self.sent, self.received)["verdict"])

    def test_missing_transform_identifier_is_reported(self):
        plan, sent, received = lifecycle_case("declared_modification_untrusted")
        result = compare_handoff_with_policy_validated(
            plan, sent, received, policy_approvals={},
            trusted_issuer_keys=self.keys, issuer_policy_scope=self.scope,
            revoked_policy_refs=set(), revoked_issuer_keys=set())
        self.assertEqual("UNKNOWN", result["policy_status"])


class SignedInstructionTests(unittest.TestCase):
    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        self.expected = dict(policy_ref="POLICY", run_id="RUN",
                             handoff_id="H", contract_id="C",
                             contract_version="1", step_id="B",
                             artifact_id="DATA", event_type="modified",
                             event_id="EVENT")
        self.instruction = dict(agent_id="AGENT-B", operation="remove",
                                parameters={"transform_id": "REMOVE"},
                                limits={"max_items": 1}, required=["X"],
                                permitted=["Y"], protected=["Z"])

    def sign(self, **kwargs):
        return sign_policy_grant(private_key=self.private, issuer_id="ISSUER",
                                 key_id="KEY", **self.expected, **kwargs)

    def verify(self, grant):
        from handoff_monitor.policy_evidence import verify_policy_grant
        return verify_policy_grant(
            grant, expected=self.expected,
            trusted_issuer_keys={("ISSUER", "KEY"): self.private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)},
            issuer_policy_scope={"ISSUER": {"POLICY"}},
            revoked_policy_refs=set(), revoked_issuer_keys=set())

    def test_v3_roundtrip(self):
        result = self.verify(self.sign(instruction=self.instruction))
        self.assertEqual("VERIFIED_POLICY_GRANT", result["status"])
        self.assertEqual(self.instruction, result["instruction"])

    def test_each_instruction_field_is_signed(self):
        for field, value in dict(agent_id="OTHER", operation="replace",
                                 parameters={"transform_id": "OTHER"},
                                 limits={"max_items": 2}, required=["W"],
                                 permitted=["W"], protected=["W"]).items():
            with self.subTest(field=field):
                grant = self.sign(instruction=copy.deepcopy(self.instruction))
                grant["body"]["instruction"][field] = value
                self.assertEqual("INVALID_POLICY_SIGNATURE", self.verify(grant)["code"])

    def test_invalid_instruction_scopes_rejected(self):
        for changes in ({"required": ["X", "X"]}, {"permitted": ["X"]},
                        {"protected": ["Y"]}, {"required": [], "permitted": []},
                        {"required": ["Y", "X"]}, {"limits": {"n": 1.5}},
                        {"agent_id": ""}, {"operation": "unknown"}):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    self.sign(instruction=dict(self.instruction, **changes))

    def test_legacy_versions_still_verify(self):
        for kwargs in ({}, {"change_scope": {"type": "removed_items", "items": ["X"]}}):
            with self.subTest(kwargs=kwargs):
                result = self.verify(self.sign(**kwargs))
                self.assertEqual("VERIFIED_POLICY_GRANT", result["status"])
                self.assertNotIn("instruction", result)

    def test_versions_cannot_be_combined(self):
        with self.assertRaises(ValueError):
            self.sign(instruction=self.instruction,
                      change_scope={"type": "removed_items", "items": ["X"]})


    def execution_context(self):
        handoff = dict(run_id="RUN", handoff_id="H", contract_id="C",
                       contract_version="1", from_step="A", to_step="B",
                       manifest_role="received")
        plan = dict(run_id="RUN", contracts=[dict(
            contract_id="C", version="1", from_step="A", to_step="B",
            allowed_lifecycle_events=["modified"],
            allowed_transforms=["REMOVE", "OTHER"])])
        action = {k: self.expected[k] for k in
                  ("policy_ref", "step_id", "artifact_id", "event_type", "event_id")}
        action.update(transform_id="REMOVE", instruction=copy.deepcopy(self.instruction))
        handoff["lifecycle_events"] = [action]
        trust = dict(trusted_issuer_keys={
            ("ISSUER", "KEY"): self.private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)},
            issuer_policy_scope={"ISSUER": {"POLICY"}},
            revoked_policy_refs=set(), revoked_issuer_keys=set())
        return plan, handoff, action, trust

    def test_pre_execution_identity(self):
        from handoff_monitor.policy_evidence import authorize_action_before_execution
        plan, handoff, action, trust = self.execution_context()
        grant = self.sign(instruction=self.instruction)
        for agent, decision in (("AGENT-B", "ALLOW"), ("AGENT-A", "BLOCK"), (None, "BLOCK")):
            with self.subTest(agent=agent):
                result = authorize_action_before_execution(
                    plan, handoff, action, grant, expected_agent_id=agent, **trust)
                self.assertEqual(decision, result["decision"])

    def test_pre_execution_changed_instruction(self):
        from handoff_monitor.policy_evidence import authorize_action_before_execution
        plan, handoff, action, trust = self.execution_context()
        grant = self.sign(instruction=self.instruction)
        for field, value in (("operation", "replace"), ("limits", {"max_items": True}),
                             ("required", ["W"]), ("parameters", {"transform_id": "OTHER"})):
            with self.subTest(field=field):
                action["instruction"] = dict(self.instruction, **{field: value})
                result = authorize_action_before_execution(
                    plan, handoff, action, grant, expected_agent_id="AGENT-B", **trust)
                self.assertEqual("BLOCK", result["decision"])
                self.assertEqual("SIGNED_EXECUTION_INSTRUCTION_MISMATCH", result["code"])

    def test_post_execution_identity_and_transform(self):
        from handoff_monitor.policy_evidence import verify_event_policy_authorization
        plan, handoff, action, trust = self.execution_context()
        grant = self.sign(instruction=self.instruction)
        for agent, transform, status in (
                ("AGENT-B", "REMOVE", "VERIFIED_POLICY_GRANT"),
                ("AGENT-A", "REMOVE", "ALERT"),
                (None, "REMOVE", "UNKNOWN"),
                ("AGENT-B", "OTHER", "ALERT")):
            with self.subTest(agent=agent, transform=transform):
                action["transform_id"] = transform
                result = verify_event_policy_authorization(
                    plan, handoff, action, grant, expected_agent_id=agent, **trust)
                self.assertEqual(status, result["status"])


if __name__ == "__main__":
    unittest.main()
