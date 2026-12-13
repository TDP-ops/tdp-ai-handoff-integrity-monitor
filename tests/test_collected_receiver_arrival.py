"""Regression coverage for passive receiver arrival verification."""
import unittest
from unittest.mock import Mock

from handoff_monitor.receiver_adapter import (
    classify_collected_arrival, read_collected_arrival,
)


class CollectedReceiverArrivalTests(unittest.TestCase):
    def test_authenticated_outcomes(self):
        for code, status in (
            ("ARRIVAL_OBSERVED", "VERIFIED"),
            ("ARRIVAL_REJECTED", "ALERT"),
            ("ARRIVAL_SIZE_UNSUPPORTED", "UNKNOWN"),
            ("ARRIVAL_OUTCOME_UNKNOWN", "UNKNOWN"),
        ):
            with self.subTest(code=code):
                check = {"status": "VERIFIED_SIGNATURE", "code": code}
                if code == "ARRIVAL_OBSERVED":
                    check["measurement_status"] = "MATCHES_EXPECTED"
                result = classify_collected_arrival(check)
                self.assertEqual(result["status"], status)
                self.assertEqual(result["authentication_status"], "VERIFIED_SIGNATURE")
                self.assertEqual(result["scope"], "authenticated_receiver_arrival_only")

    def test_observed_without_matching_measurements(self):
        result = classify_collected_arrival({
            "status": "VERIFIED_SIGNATURE", "code": "ARRIVAL_OBSERVED"})
        self.assertEqual(result["status"], "UNKNOWN")

    def test_unverified_and_mismatched_evidence(self):
        for status, reason in (("UNKNOWN", "arrival_evidence_missing"),
                               ("ALERT", "arrival_bytes_mismatch")):
            result = classify_collected_arrival({
                "status": status, "reason": reason, "code": "ARRIVAL_OBSERVED"})
            self.assertEqual(result["status"], status)
            self.assertEqual(result["reason"], reason)

    def test_invalid_outcome(self):
        for code in (None, [], "INVALID"):
            self.assertEqual(classify_collected_arrival({
                "status": "VERIFIED_SIGNATURE", "code": code})["status"], "ALERT")

    def test_passive_registry_delegation(self):
        registry = Mock()
        expected = {"run_id": "run"}
        registry.get_pending_arrival.return_value = {
            "status": "UNKNOWN", "reason": "arrival_evidence_missing"}
        result = read_collected_arrival(registry=registry, expected=expected)
        registry.get_pending_arrival.assert_called_once_with(expected=expected)
        self.assertEqual(result["reason"], "arrival_evidence_missing")
        self.assertEqual(read_collected_arrival(
            registry=None, expected=expected)["status"], "UNKNOWN")
