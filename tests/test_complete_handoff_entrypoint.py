"""Recommended validated public entrypoint: scoped checks, legacy compatibility."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from handoff_monitor import (
    compare_handoff_validated,
    compare_handoff_complete_validated,
)
from test_lot4_structural_abstentions import load


class CompleteEntrypointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.a = Path(self.tmp.name) / "a.csv"
        self.b = Path(self.tmp.name) / "b.csv"

    def _records(self, raw):
        plan, sent, received = (
            load("run-plan.json"), load("pass-sent.json"), load("pass-received.json"))
        for event in (sent, received):
            art = event["artifacts"][0]
            art["kind"] = "csv"
            art["checks"] = {"exact_bytes": True}
            art["content_sha256"] = hashlib.sha256(raw).hexdigest()
        return plan, sent, received

    def test_provable_csv_defect_promotes_alert_only_in_complete_entrypoint(self):
        raw = b"record_id,record_id\n1,2\n"
        self.a.write_bytes(raw)
        self.b.write_bytes(raw)
        plan, sent, received = self._records(raw)
        evidence = {"sender_files": {"ART-001": self.a},
                    "receiver_files": {"ART-001": self.b}}
        legacy = compare_handoff_validated(plan, sent, received, **evidence)
        enriched = compare_handoff_complete_validated(plan, sent, received, **evidence)
        self.assertEqual("PASS", legacy["verdict"])
        self.assertEqual("ALERT", enriched["verdict"])
        self.assertEqual("DUPLICATE_CSV_HEADER",
                         enriched["format_results"]["receiver:ART-001"]["code"])

    def test_absent_receiver_never_turns_into_pass(self):
        raw = b"record_id,amount\n1,2\n"
        self.a.write_bytes(raw)
        plan, sent, received = self._records(raw)
        result = compare_handoff_complete_validated(
            plan, sent, received,
            sender_files={"ART-001": self.a}, receiver_files={})
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("FILE_NOT_OBSERVABLE",
                         result["format_results"]["receiver:ART-001"]["code"])

    def test_invalid_manifest_is_not_bypassed(self):
        raw = b"record_id,amount\n1,2\n"
        self.a.write_bytes(raw)
        plan, sent, received = self._records(raw)
        received["manifest_role"] = "invalid"
        result = compare_handoff_complete_validated(
            plan, sent, received,
            sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.a})
        self.assertEqual("ALERT", result["verdict"])
        self.assertIn("INVALID_MANIFEST",
                      {finding["code"] for finding in result["findings"]})
        self.assertEqual("NOT_EVALUATED_INVALID_MANIFEST", result["format_status"])

    def test_good_local_bytes_still_only_prove_observed_checks(self):
        raw = b"record_id,amount\n1,2\n"
        self.a.write_bytes(raw)
        self.b.write_bytes(raw)
        plan, sent, received = self._records(raw)
        result = compare_handoff_complete_validated(
            plan, sent, received,
            sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.b})
        self.assertEqual("PASS", result["verdict"])
        self.assertEqual("PASS_SCOPED", result["format_status"])


if __name__ == "__main__":
    unittest.main()
