import unittest
from unittest.mock import patch

from handoff_monitor import compare_handoff_complete_validated
from handoff_monitor.core import merge_transfer_result


class CollectedTransferVerdictTests(unittest.TestCase):
    def test_verdict_priority(self):
        for local in ("PASS", "UNKNOWN", "ALERT"):
            for status in ("VERIFIED", "UNKNOWN", "ALERT"):
                with self.subTest(local=local, status=status):
                    original = {"verdict": local, "findings": [{"code": "LOCAL"}]}
                    transfer = {"status": status, "code": "TRANSFER", "artifacts": {}}
                    merged = merge_transfer_result(original, transfer)
                    expected = ("ALERT" if "ALERT" in (local, status) else
                                "UNKNOWN" if "UNKNOWN" in (local, status) else "PASS")
                    self.assertEqual(merged["verdict"], expected)
                    self.assertEqual(merged["findings"][0], original["findings"][0])
                    self.assertEqual(len(original["findings"]), 1)

    def test_artifact_diagnostics(self):
        transfer = {"status": "UNKNOWN", "code": "TRANSFER_UNCONFIRMED",
                    "artifacts": {"X": {
                        "status": "UNKNOWN", "code": "ARRIVAL_UNCONFIRMED",
                        "scope": "collected_dispatch_and_arrival",
                        "stage_reasons": {"arrival": "arrival_evidence_missing"},
                        "unconfirmed_stages": ["arrival"]}}}
        merged = merge_transfer_result({"verdict": "PASS", "findings": []}, transfer)
        item = merged["findings"][-1]
        self.assertEqual(item["artifact_id"], "X")
        self.assertEqual(item["code"], "ARRIVAL_UNCONFIRMED")
        self.assertEqual(item["stage_reasons"], {"arrival": "arrival_evidence_missing"})
        self.assertEqual(item["unconfirmed_stages"], ["arrival"])
        self.assertEqual(merged["verdict"], "UNKNOWN")

    def test_scoped_success_does_not_erase_unknown(self):
        transfer = {"status": "VERIFIED", "code": "MATCHING_TRANSFER_OBSERVATIONS",
                    "artifacts": {"X": {
                        "status": "VERIFIED", "code": "MATCHING_COLLECTED_TRANSFER_OBSERVATIONS",
                        "scope": "collected_dispatch_and_arrival"}}}
        merged = merge_transfer_result({"verdict": "UNKNOWN", "findings": []}, transfer)
        self.assertEqual(merged["verdict"], "UNKNOWN")
        self.assertEqual(merged["findings"][-1]["transfer_scope"],
                         "collected_dispatch_and_arrival")

    def test_api_routes_collected_mode(self):
        with patch("handoff_monitor.format_handoff.compare_handoff_with_format_health",
                   return_value={"verdict": "PASS", "findings": []}), \
                patch("handoff_monitor.custody.compare_transfer_evidence",
                      return_value={"status": "UNKNOWN", "code": "TRANSFER_UNCONFIRMED"}) as compare:
            result = compare_handoff_complete_validated(
                {}, {}, {}, collected_transfer=True, transfer_registry=None,
                expected_sender_id="A", expected_receiver_id="B")
            compare.assert_called_once_with(
                {}, {}, registry=None, evidence_by_artifact=None,
                expected_sender_id="A", expected_receiver_id="B", collected=True,
                instruction_registry=None)
            self.assertEqual(result["verdict"], "UNKNOWN")

    def test_legacy_default_and_local_alert(self):
        for local, collected in (("PASS", False), ("ALERT", True)):
            with self.subTest(local=local, collected=collected), \
                    patch("handoff_monitor.format_handoff.compare_handoff_with_format_health",
                          return_value={"verdict": local, "findings": []}), \
                    patch("handoff_monitor.custody.compare_transfer_evidence") as compare:
                result = compare_handoff_complete_validated(
                    {}, {}, {}, collected_transfer=collected)
                compare.assert_not_called()
                self.assertEqual(result["verdict"], local)
