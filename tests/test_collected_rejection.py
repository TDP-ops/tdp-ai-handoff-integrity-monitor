"""Exercise post-arrival rejection independently of delivery and policy."""
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from handoff_monitor.receiver_adapter import observe_rejection
from handoff_monitor.receiver_registry import ReceiverTrustRegistry
from handoff_monitor.transport_adapter import TransferLogCollector, TRANSFER_EVENT_CONTEXT_FIELDS


class CollectedRejectionTests(unittest.TestCase):
    def setUp(self):
        fixtures = Path(__file__).resolve().parents[1] / "examples" / "lot1"
        self.plan = json.loads((fixtures / "run-plan.json").read_text(encoding="utf-8"))
        self.sent = json.loads((fixtures / "pass-sent.json").read_text(encoding="utf-8"))
        self.key = Ed25519PrivateKey.generate()

    def observe(self, receive, reject):
        return observe_rejection(
            plan=self.plan, sent=self.sent, artifact_id="ART-001",
            receiver_id="B", key_id="KEY-B", private_key=self.key,
            receive=receive, reject=reject)

    def test_no_rejection_without_arrival(self):
        arrival, rejection = self.observe(lambda *_: False, lambda _: True)
        self.assertEqual(arrival["body"]["code"], "ARRIVAL_REJECTED")
        self.assertIsNone(rejection)

    def test_no_rejection_without_explicit_outcome(self):
        arrival, rejection = self.observe(lambda *_: b"file", lambda _: None)
        self.assertEqual(arrival["body"]["code"], "ARRIVAL_OBSERVED")
        self.assertIsNone(rejection)

    def test_collect_and_authenticate_both_events(self):
        arrival, rejection = self.observe(lambda *_: b"file", lambda data: data == b"file")
        self.assertEqual(rejection["body"]["arrival_id"], arrival["body"]["arrival_id"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "receiver.json"
            log.write_text(json.dumps([arrival, rejection]), encoding="utf-8")
            registry = ReceiverTrustRegistry(root / "trust.sqlite")
            registry.enroll_key(receiver_id="B", key_id="KEY-B",
                                public_key=self.key.public_key().public_bytes(
                                    Encoding.Raw, PublicFormat.Raw))
            registry.enroll_transfer_source(source_id="SOURCE-B", location=log,
                                            stage="receiver_arrival",
                                            participant_id="B", key_id="KEY-B")
            context = {k: arrival["body"][k] for k in TRANSFER_EVENT_CONTEXT_FIELDS}
            expected = dict(context, receiver_id="B")
            collector = TransferLogCollector(
                {"SOURCE-B": log}, registry=registry,
                expected_context=lambda *_: expected)
            result = collector.poll()["SOURCE-B"]
            self.assertEqual(result["normalization_errors"], [])
            self.assertEqual([item["result"]["status"]
                              for item in result["authentication_results"]],
                             ["VERIFIED_SIGNATURE", "VERIFIED_SIGNATURE"])
            pair = registry.match_pending_transfer(
                context=context, expected_sender_id="A", expected_receiver_id="B")
            self.assertEqual(pair["missing"], ["dispatch"])
            self.assertEqual(pair["evidence"]["rejection"], rejection)
            rejection["body"]["arrival_id"] = "OTHER"
            check = registry.verify_transfer_event(
                rejection, stage="receiver_rejection", expected=expected,
                record_event=False)
            self.assertEqual(check["reason"], "invalid_signature")
