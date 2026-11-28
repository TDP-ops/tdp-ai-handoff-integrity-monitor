"""Synthetic policy-grant trust-boundary regression tests."""
import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from handoff_monitor.policy_evidence import (
    sign_policy_grant, verify_policy_grant, verify_event_policy_authorization,
    authorize_action_before_execution,
)
from test_lot4_adversarial_lifecycle import lifecycle_case


class PolicyEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.plan, self.sent, self.received = lifecycle_case(
            "declared_rejection_untrusted")
        self.event = self.received["lifecycle_events"][0]
        self.keys = {("ISSUER-1", "KEY-1"): self.public}
        self.scope = {"ISSUER-1": {"POLICY-UNTRUSTED"}}

    def grant(self, *, event_type=None, policy_ref=None, handoff_id=None):
        return sign_policy_grant(
            private_key=self.private, issuer_id="ISSUER-1", key_id="KEY-1",
            policy_ref=policy_ref or self.event["policy_ref"],
            run_id=self.plan["run_id"],
            handoff_id=handoff_id or self.received["handoff_id"],
            contract_id=self.received["contract_id"],
            contract_version=self.received["contract_version"],
            step_id=self.event["step_id"],
            artifact_id=self.event["artifact_id"],
            event_type=event_type or self.event["event_type"],
            event_id=self.event["event_id"])

    def verify(self, grant, *, plan=None, received=None, event=None,
               keys=None, scope=None, seen=None):
        return verify_event_policy_authorization(
            plan or self.plan, received or self.received, event or self.event,
            grant, trusted_issuer_keys=self.keys if keys is None else keys,
            issuer_policy_scope=self.scope if scope is None else scope,
            seen_grant_ids=seen, revoked_policy_refs=set(),
            revoked_issuer_keys=set())

    def test_preflight_allows_preapproved_action_without_manual_intervention(self):
        outcome = authorize_action_before_execution(
            self.plan, self.received, self.event, self.grant(),
            trusted_issuer_keys=self.keys, issuer_policy_scope=self.scope,
            revoked_policy_refs=set(), revoked_issuer_keys=set())
        self.assertEqual(("ALLOW", "VERIFIED_POLICY_GRANT"),
                         (outcome["decision"], outcome["status"]))

    def test_preflight_revocation_blocks_before_execution(self):
        outcome = authorize_action_before_execution(
            self.plan, self.received, self.event, self.grant(),
            trusted_issuer_keys=self.keys, issuer_policy_scope=self.scope,
            revoked_policy_refs={"POLICY-UNTRUSTED"}, revoked_issuer_keys=set())
        self.assertEqual(("BLOCK", "POLICY_REVOKED"),
                         (outcome["decision"], outcome["code"]))

    def test_preflight_missing_current_policy_state_blocks(self):
        outcome = authorize_action_before_execution(
            self.plan, self.received, self.event, self.grant(),
            trusted_issuer_keys=self.keys, issuer_policy_scope=self.scope)
        self.assertEqual(("BLOCK", "POLICY_REVOCATION_STATE_UNAVAILABLE"),
                         (outcome["decision"], outcome["code"]))

    def test_preflight_disallowed_contract_action_blocks(self):
        plan = copy.deepcopy(self.plan)
        plan["contracts"][0]["allowed_lifecycle_events"].remove("rejected")
        outcome = authorize_action_before_execution(
            plan, self.received, self.event, self.grant(),
            trusted_issuer_keys=self.keys, issuer_policy_scope=self.scope,
            revoked_policy_refs=set(), revoked_issuer_keys=set())
        self.assertEqual(("BLOCK", "POLICY_EVENT_NOT_ALLOWED"),
                         (outcome["decision"], outcome["code"]))

    def test_preflight_untrusted_issuer_blocks(self):
        outcome = authorize_action_before_execution(
            self.plan, self.received, self.event, self.grant(),
            trusted_issuer_keys={}, issuer_policy_scope=self.scope,
            revoked_policy_refs=set(), revoked_issuer_keys=set())
        self.assertEqual(("BLOCK", "UNTRUSTED_POLICY_ISSUER"),
                         (outcome["decision"], outcome["code"]))

    def test_matching_signed_rejection_is_verified(self):
        self.assertEqual("VERIFIED_POLICY_GRANT",
                         self.verify(self.grant())["status"])

    def test_unknown_issuer_and_unapproved_policy_rejected(self):
        self.assertEqual("UNTRUSTED_POLICY_ISSUER",
                         self.verify(self.grant(), keys={})["code"])
        self.assertEqual("POLICY_ISSUER_NOT_AUTHORIZED",
                         self.verify(self.grant(), scope={"ISSUER-1": set()})["code"])

    def test_signature_tampering_rejected(self):
        grant = self.grant()
        grant["body"]["artifact_id"] = "ART-OTHER"
        self.assertEqual("INVALID_POLICY_SIGNATURE", self.verify(grant)["code"])

    def test_wrong_event_scope_and_replay_rejected(self):
        self.assertEqual("POLICY_GRANT_SCOPE_MISMATCH",
                         self.verify(self.grant(handoff_id="H-OTHER"))["code"])
        seen = set()
        grant = self.grant()
        self.assertEqual("VERIFIED_POLICY_GRANT",
                         self.verify(grant, seen=seen)["status"])
        self.assertEqual("POLICY_GRANT_REPLAY",
                         self.verify(grant, seen=seen)["code"])

    def test_revoked_policy_and_key_are_blocked(self):
        grant = self.grant()
        expected = self.expected()
        revoked_policy = verify_policy_grant(
            grant, trusted_issuer_keys=self.keys,
            issuer_policy_scope=self.scope, expected=expected,
            revoked_policy_refs={"POLICY-UNTRUSTED"},
            revoked_issuer_keys=set())
        self.assertEqual(("ALERT", "POLICY_REVOKED"),
                         (revoked_policy["status"], revoked_policy["code"]))
        revoked_key = verify_policy_grant(
            grant, trusted_issuer_keys=self.keys,
            issuer_policy_scope=self.scope, expected=expected,
            revoked_policy_refs=set(),
            revoked_issuer_keys={("ISSUER-1", "KEY-1")})
        self.assertEqual("POLICY_REVOKED", revoked_key["code"])
        no_state = verify_policy_grant(
            grant, trusted_issuer_keys=self.keys,
            issuer_policy_scope=self.scope, expected=expected)
        self.assertEqual(("UNKNOWN", "POLICY_REVOCATION_STATE_UNAVAILABLE"),
                         (no_state["status"], no_state["code"]))

    def test_signed_modification_requires_allowed_transform(self):
        from test_lot4_adversarial_lifecycle import lifecycle_case
        plan, sent, received = lifecycle_case("declared_modification_untrusted")
        event = received["lifecycle_events"][0]
        event["transform_id"] = "TRANSFORM-APPROVED"
        plan["contracts"][0]["allowed_transforms"] = ["TRANSFORM-APPROVED"]
        grant = sign_policy_grant(
            private_key=self.private, issuer_id="ISSUER-1", key_id="KEY-1",
            policy_ref=event["policy_ref"], run_id=plan["run_id"],
            handoff_id=received["handoff_id"], contract_id=received["contract_id"],
            contract_version=received["contract_version"],
            step_id=event["step_id"], artifact_id=event["artifact_id"],
            event_type=event["event_type"], event_id=event["event_id"])
        ok = verify_event_policy_authorization(
            plan, received, event, grant,
            trusted_issuer_keys=self.keys, issuer_policy_scope=self.scope,
            revoked_policy_refs=set(), revoked_issuer_keys=set())
        self.assertEqual("VERIFIED_POLICY_GRANT", ok["status"])
        plan["contracts"][0]["allowed_transforms"] = []
        denied = verify_event_policy_authorization(
            plan, received, event, grant,
            trusted_issuer_keys=self.keys, issuer_policy_scope=self.scope)
        self.assertEqual("TRANSFORM_NOT_ALLOWED", denied["code"])

    def test_unsigned_declaration_remains_unverified(self):
        self.assertEqual("UNKNOWN",
                         verify_policy_grant(
                             self.grant(), trusted_issuer_keys=None,
                             issuer_policy_scope=self.scope,
                             expected=self.expected(),
                             revoked_policy_refs=set(),
                             revoked_issuer_keys=set())["status"])

    def expected(self):
        return dict(
            policy_ref=self.event["policy_ref"],
            run_id=self.plan["run_id"],
            handoff_id=self.received["handoff_id"],
            contract_id=self.received["contract_id"],
            contract_version=self.received["contract_version"],
            step_id=self.event["step_id"],
            artifact_id=self.event["artifact_id"],
            event_type=self.event["event_type"],
            event_id=self.event["event_id"])

    def test_wrong_owner_and_disallowed_action_rejected(self):
        wrong = copy.deepcopy(self.event)
        wrong["step_id"] = "A"
        self.assertEqual("POLICY_EVENT_OWNER_MISMATCH",
                         self.verify(self.grant(), event=wrong)["code"])
        plan = copy.deepcopy(self.plan)
        plan["contracts"][0]["allowed_lifecycle_events"].remove("rejected")
        self.assertEqual("POLICY_EVENT_NOT_ALLOWED",
                         self.verify(self.grant(), plan=plan)["code"])

    def test_explicit_denial_cannot_be_overridden(self):
        received = copy.deepcopy(self.received)
        event = received["lifecycle_events"][0]
        event["authorized_by_policy"] = False
        self.assertEqual("POLICY_EVENT_EXPLICITLY_DENIED",
                         self.verify(self.grant(), received=received, event=event)["code"])


if __name__ == "__main__":
    unittest.main()
