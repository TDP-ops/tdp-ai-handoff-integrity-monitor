"""Group 3: explicit scope for DAG and retry scenarios."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.journey_scope import compare_journey_with_scope
from test_lot4_dag_journey import diamond
from test_lot4_dag_retries import run_retry_case
import copy


class Group3ScopeTests(unittest.TestCase):
    def test_four_historical_unknown_scenarios_remain_unverified_without_bytes(self):
        plan, hops = diamond()
        normal = compare_journey_with_scope(plan, hops)
        self.assertEqual(("UNKNOWN", "UNKNOWN"),
                         (normal["verdict"], normal["journey_integrity_status"]))
        reverse = compare_journey_with_scope(plan, list(reversed(hops)))
        self.assertEqual(("UNKNOWN", "UNKNOWN"),
                         (reverse["verdict"], reverse["journey_integrity_status"]))
        for name in ("retry_bounded_legitimate", "retry_out_of_order_presentation"):
            with self.subTest(name=name):
                self.assertEqual("UNKNOWN", run_retry_case(name)["verdict"])

    def test_full_local_bytes_can_validate_branch_integrity_only(self):
        plan, hops = diamond()
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.bin"
            receiver = Path(directory) / "receiver.bin"
            data = b"same payload on every explicitly declared graph edge"
            source.write_bytes(data)
            receiver.write_bytes(data)
            sha = hashlib.sha256(data).hexdigest()
            evidence = {}
            for hop in hops:
                for event in (hop["sent"], hop["received"]):
                    art = event["artifacts"][0]
                    art["content_sha256"] = sha
                    art["size_bytes"] = len(data)
                evidence[hop["sent"]["handoff_id"]] = {
                    "sender_files": {"ART-001": source},
                    "receiver_files": {"ART-001": receiver},
                }
            output = compare_journey_with_scope(
                plan, list(reversed(hops)), file_evidence=evidence)
            self.assertEqual("UNKNOWN", output["verdict"])
            self.assertEqual("PASS_SCOPED", output["journey_integrity_status"])
            self.assertEqual("UNKNOWN", output["custody_status"])


    def test_bounded_retry_with_full_local_bytes_is_scoped_only(self):
        plan, hops = diamond()
        plan["contracts"][0]["max_attempts"] = 2
        original = hops[0]
        for role in ("sent", "received"):
            original[role]["attempt_number"] = 1
        retry = copy.deepcopy(original)
        for role in ("sent", "received"):
            event = retry[role]
            event["handoff_id"] = "H-ATTEMPT-2"
            event["event_id"] = "E-ATTEMPT-2-" + role.upper()
            event["attempt_number"] = 2
            event["retry_of_handoff_id"] = original[role]["handoff_id"]
        hops.append(retry)
        with tempfile.TemporaryDirectory() as directory:
            a, b = Path(directory) / "a", Path(directory) / "b"
            data = b"original content remains unchanged on retry"
            a.write_bytes(data)
            b.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            evidence = {}
            for hop in hops:
                for role in ("sent", "received"):
                    art = hop[role]["artifacts"][0]
                    art["content_sha256"] = digest
                    art["size_bytes"] = len(data)
                evidence[hop["sent"]["handoff_id"]] = {
                    "sender_files": {"ART-001": a},
                    "receiver_files": {"ART-001": b},
                }
            result = compare_journey_with_scope(
                plan, list(reversed(hops)), file_evidence=evidence)
            self.assertEqual("UNKNOWN", result["verdict"])
            self.assertEqual("PASS_SCOPED", result["journey_integrity_status"])

    def test_missing_branch_remains_explicit_alert(self):
        plan, hops = diamond()
        output = compare_journey_with_scope(plan, hops[:-1])
        self.assertEqual("ALERT", output["verdict"])
        self.assertEqual("ALERT", output["journey_integrity_status"])


if __name__ == "__main__":
    unittest.main()
