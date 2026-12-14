import unittest
from unittest.mock import patch

from handoff_monitor.custody import (
    correlate_collected_transfer_checks, read_collected_transfer_checks,
)
from handoff_monitor.transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS


class CollectedCustodyTests(unittest.TestCase):
    def pair(self):
        context = dict.fromkeys(TRANSFER_EVENT_CONTEXT_FIELDS, "context")
        context.update(attempt_number=1, retry_of_handoff_id=None)
        body = dict(context, content_sha256="a" * 64, size_bytes=10)
        return {
            "dispatch": {"status": "VERIFIED", "authentication_status": "VERIFIED_SIGNATURE",
                         "dispatch_status": "TRANSPORT_ACCEPTED",
                         "dispatch": {"body": dict(body)}},
            "arrival": {"status": "VERIFIED", "authentication_status": "VERIFIED_SIGNATURE",
                        "arrival_status": "ARRIVAL_OBSERVED", "code": "ARRIVAL_OBSERVED",
                        "arrival": {"body": dict(body)}},
        }

    def test_matching_pair(self):
        self.assertEqual(correlate_collected_transfer_checks(self.pair())["status"], "VERIFIED")

    def test_context_mismatch(self):
        checks = self.pair()
        checks["arrival"]["arrival"]["body"]["to_step"] = "other"
        self.assertEqual(correlate_collected_transfer_checks(checks)["code"],
                         "TRANSFER_CONTEXT_MISMATCH")

    def test_measurement_mismatch(self):
        checks = self.pair()
        checks["arrival"]["arrival"]["body"]["size_bytes"] = 9
        self.assertEqual(correlate_collected_transfer_checks(checks)["code"],
                         "TRANSFER_BYTES_MISMATCH")

    def test_missing_stages(self):
        for stage, code in (("dispatch", "DISPATCH_UNCONFIRMED"),
                            ("arrival", "ARRIVAL_UNCONFIRMED")):
            checks = self.pair()
            checks[stage] = {"status": "UNKNOWN", "reason": "missing"}
            result = correlate_collected_transfer_checks(checks)
            self.assertEqual(result["code"], code)
            self.assertEqual(result["unconfirmed_stages"], [stage])
        checks = dict.fromkeys(("dispatch", "arrival"), {"status": "UNKNOWN"})
        self.assertEqual(correlate_collected_transfer_checks(checks)["code"],
                         "TRANSFER_EVIDENCE_INCOMPLETE")

    def test_rejection_conflicts_with_arrival(self):
        checks = self.pair()
        checks["dispatch"].update(status="ALERT", dispatch_status="TRANSPORT_REJECTED")
        self.assertEqual(correlate_collected_transfer_checks(checks)["code"],
                         "TRANSFER_EVIDENCE_CONFLICT")

    def test_authenticated_mismatch_preserves_reason(self):
        checks = self.pair()
        checks["arrival"].update(status="ALERT", reason="arrival_bytes_mismatch")
        self.assertEqual(correlate_collected_transfer_checks(checks)["code"],
                         "TRANSFER_BYTES_MISMATCH")

    def test_adapter_arguments(self):
        with patch("handoff_monitor.sender_adapter.verify_collected_dispatch") as sender, \
                patch("handoff_monitor.receiver_adapter.verify_collected_arrival") as receiver:
            result = read_collected_transfer_checks(
                {}, {}, registry=None, artifact_id="X",
                expected_sender_id="A", expected_receiver_id="B")
            sender.assert_called_once_with(plan={}, sent={}, artifact_id="X",
                                           sender_id="A", registry=None)
            receiver.assert_called_once_with(plan={}, sent={}, artifact_id="X",
                                             receiver_id="B", registry=None)
            self.assertEqual(result, {"dispatch": sender.return_value,
                                      "arrival": receiver.return_value})
