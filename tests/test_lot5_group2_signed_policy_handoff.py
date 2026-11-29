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


if __name__ == "__main__":
    unittest.main()
