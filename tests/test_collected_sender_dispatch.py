"""Scoped passive sender dispatch classification and registry delegation."""
import unittest
from unittest.mock import Mock

from handoff_monitor.sender_adapter import (
    classify_collected_dispatch, read_collected_dispatch,
)


class CollectedSenderDispatchTests(unittest.TestCase):
    def test_authenticated_outcomes(self):
        measurement = {"content_sha256": "a" * 64, "size_bytes": 10}
        for authentication in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION"):
            for code in ("TRANSPORT_ACCEPTED", "TRANSPORT_REJECTED", "DISPATCH_OUTCOME_UNKNOWN"):
                for body, status in (
                    (dict(measurement), "UNKNOWN"),
                    (dict(measurement, egress=dict(measurement)), "VERIFIED"),
                    (dict(measurement, egress=dict(measurement, size_bytes=9)), "ALERT"),
                ):
                    with self.subTest(authentication=authentication, code=code, status=status):
                        check = {"status": authentication, "code": code,
                                 "dispatch": {"body": body}}
                        result = classify_collected_dispatch(check)
                        self.assertEqual(result["status"], status)
                        self.assertEqual(result["authentication_status"], authentication)
                        self.assertEqual(result["transport_report"], code)
                        self.assertEqual(result["scope"], "authenticated_sender_dispatch_only")

    def test_unverified_outcomes_cannot_be_upgraded(self):
        for status in ("UNKNOWN", "ALERT"):
            result = classify_collected_dispatch({
                "status": status, "code": "TRANSPORT_ACCEPTED", "reason": "test"})
            self.assertEqual(result["status"], status)
            self.assertEqual(result["reason"], "test")

    def test_invalid_outcome(self):
        for code in (None, [], "INVALID"):
            result = classify_collected_dispatch({
                "status": "VERIFIED_SIGNATURE", "code": code})
            self.assertEqual(result["status"], "ALERT")

    def test_passive_registry_delegation(self):
        registry = Mock()
        expected = {"run_id": "run"}
        registry.get_pending_dispatch.return_value = {
            "status": "UNKNOWN", "reason": "dispatch_evidence_missing"}
        result = read_collected_dispatch(registry=registry, expected=expected)
        registry.get_pending_dispatch.assert_called_once_with(expected=expected)
        self.assertEqual(result["reason"], "dispatch_evidence_missing")
        self.assertEqual(read_collected_dispatch(
            registry=None, expected=expected)["status"], "UNKNOWN")
