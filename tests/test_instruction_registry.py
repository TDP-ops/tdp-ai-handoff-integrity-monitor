"""Regression tests for the run-scoped instruction registry."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from handoff_monitor.instruction_registry import InstructionRegistry
from handoff_monitor.policy_evidence import sign_policy_grant


class InstructionRegistryTests(unittest.TestCase):
    def setUp(self):
        key = Ed25519PrivateKey.generate()
        self.expected = dict(run_id="R", handoff_id="H", contract_id="C",
                             contract_version="1", step_id="B", artifact_id="X",
                             event_type="modified", event_id="E", policy_ref="P")
        self.trust = dict(expected=self.expected,
                          trusted_issuer_keys={("I", "K"): key.public_key().public_bytes(
                              serialization.Encoding.Raw, serialization.PublicFormat.Raw)},
                          issuer_policy_scope={"I": {"P"}},
                          revoked_policy_refs=set(), revoked_issuer_keys=set())
        self.grant = sign_policy_grant(
            private_key=key, issuer_id="I", key_id="K", **self.expected,
            instruction=dict(agent_id="B", operation="remove",
                             parameters={"transform_id": "REMOVE"}, limits={},
                             required=["X"], permitted=[], protected=["Y"]))
        self.registry = InstructionRegistry("R")
        self.gid = self.grant["body"]["grant_id"]

    def test_registration_and_duplicate(self):
        self.assertEqual("REGISTERED", self.registry.register(self.grant, **self.trust)["status"])
        self.assertEqual("INSTRUCTION_ALREADY_REGISTERED",
                         self.registry.register(self.grant, **self.trust)["code"])

    def test_invalid_signature_and_wrong_run(self):
        self.grant["body"]["instruction"]["agent_id"] = "A"
        self.assertEqual("INVALID_POLICY_SIGNATURE",
                         self.registry.register(self.grant, **self.trust)["code"])
        self.assertEqual("INSTRUCTION_REGISTRY_RUN_MISMATCH",
                         InstructionRegistry("OTHER").register(self.grant, **self.trust)["code"])
        self.assertIsNone(self.registry.get(self.gid))

    def test_isolated_snapshots(self):
        self.registry.register(self.grant, **self.trust)
        self.grant["body"]["instruction"]["required"].append("Z")
        snapshot = self.registry.get(self.gid)
        snapshot["grant"]["body"]["instruction"]["required"].append("W")
        self.assertEqual(["X"], self.registry.get(self.gid)["grant"]["body"]["instruction"]["required"])

    def test_forward_only_lifecycle(self):
        self.registry.register(self.grant, **self.trust)
        self.assertEqual(1, len(self.registry.active_for(artifact_id="X")))
        self.assertEqual([], self.registry.active_for(artifact_id="OTHER"))
        for previous, following in (("PENDING", "EXECUTING"), ("EXECUTING", "CLOSED")):
            self.assertEqual("TRANSITIONED", self.registry._transition(
                self.gid, previous=previous, following=following)["status"])
        self.assertEqual([], self.registry.active_for(artifact_id="X"))
        self.assertEqual("CLOSED", self.registry.get(self.gid)["state"])
        self.assertEqual("ALERT", self.registry._transition(
            self.gid, previous="PENDING", following="EXECUTING")["status"])
        self.assertEqual("ALERT", self.registry._transition(
            self.gid, previous="CLOSED", following="PENDING")["status"])

    def test_pending_protection_inventory(self):
        self.registry.register(self.grant, **self.trust)
        self.assertEqual([{"grant_id": self.gid, "step_id": "B",
                           "agent_id": "B", "selectors": ["X", "Y"]}],
                         self.registry.pending_protection(artifact_id="X"))
        self.assertEqual([], self.registry.pending_protection(artifact_id="OTHER"))

    def test_pending_integrity_observes_actual_bytes(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        self.registry.register(self.grant, **self.trust)
        with TemporaryDirectory() as folder:
            before = Path(folder) / "before.txt"
            after = Path(folder) / "after.txt"
            before.write_bytes(b"original")
            after.write_bytes(b"original")
            def check():
                return self.registry.verify_pending_integrity(
                    artifact_id="X", before_path=before, after_path=after)
            self.assertEqual("VERIFIED", check()["status"])
            after.write_bytes(b"modified")
            self.assertEqual("PREMATURE_ARTIFACT_MODIFICATION", check()["code"])
            self.assertEqual("ALERT", check()["status"])
            after.unlink()
            self.assertEqual("ERROR", check()["status"])

    def test_pending_integrity_not_applicable_after_activation(self):
        self.registry.register(self.grant, **self.trust)
        self.registry._transition(self.gid, previous="PENDING", following="EXECUTING")
        self.assertEqual("NOT_APPLICABLE", self.registry.verify_pending_integrity(
            artifact_id="X", before_path=None, after_path=None)["status"])
