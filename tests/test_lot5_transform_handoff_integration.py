"""Signed authorization + evidence-based transformation integrated into handoff."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from handoff_monitor.policy_evidence import sign_policy_grant
from handoff_monitor.policy_handoff import compare_handoff_with_policy_validated
from test_lot4_transform_policy import single_case


class TransformationHandoffIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.sent, self.received = single_case(
            "matching_transform_untrusted")
        self.event = self.received["lifecycle_events"][0]
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.keys = {("ISSUER", "KEY"): public}
        self.scope = {"ISSUER": {"POLICY-UNTRUSTED"}}
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.a = Path(self.tmp.name) / "a.txt"
        self.b = Path(self.tmp.name) / "b.txt"
        self.before = "Budget projet: 120000 EUR."
        self.after = "Budget projet: 120000 EUR."
        self.grant = sign_policy_grant(
            private_key=self.key, issuer_id="ISSUER", key_id="KEY",
            policy_ref=self.event["policy_ref"],
            run_id=self.plan["run_id"], handoff_id=self.received["handoff_id"],
            contract_id=self.received["contract_id"],
            contract_version=self.received["contract_version"],
            step_id=self.event["step_id"], artifact_id=self.event["artifact_id"],
            event_type="modified", event_id=self.event["event_id"])

    def compare(self, *, sign=True):
        self.a.write_text(self.before, encoding="utf-8")
        self.b.write_text(self.after, encoding="utf-8")
        return compare_handoff_with_policy_validated(
            self.plan, self.sent, self.received,
            policy_approvals=({("received", self.event["event_id"]): self.grant}
                              if sign else {}),
            trusted_issuer_keys=self.keys,
            issuer_policy_scope=self.scope,
            revoked_policy_refs=set(), revoked_issuer_keys=set(),
            transform_reviews={("received", self.event["event_id"]): {
                "source_file": self.a, "result_file": self.b,
                "expected_source_sha256": hashlib.sha256(
                    self.before.encode()).hexdigest(),
                "expected_result_sha256": hashlib.sha256(
                    self.after.encode()).hexdigest(),
                "required_text": [],
                "numeric_facts": [{"id": "budget", "subject": "Budget projet",
                                   "value": 120000, "currency": "EUR"}]}})

    def test_authorized_preservation_is_scoped_not_global_pass(self):
        result = self.compare()
        self.assertEqual("VERIFIED_POLICY_AUTHORIZATIONS", result["policy_status"])
        self.assertEqual("PASS_SCOPED", result["transform_status"])
        self.assertEqual("UNKNOWN", result["verdict"])

    def test_authorized_but_lost_fact_alerts(self):
        self.after = "Le budget est inconnu."
        result = self.compare()
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("REQUIRED_FACT_LOST_OR_CHANGED",
                         result["transform_results"][
                             "received:" + self.event["event_id"]]["code"])

    def test_no_signed_approval_prevents_scoped_acceptance(self):
        result = self.compare(sign=False)
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("TRANSFORM_AUTHORIZATION_UNVERIFIED",
                         result["transform_results"][
                             "received:" + self.event["event_id"]]["code"])


if __name__ == "__main__":
    unittest.main()
