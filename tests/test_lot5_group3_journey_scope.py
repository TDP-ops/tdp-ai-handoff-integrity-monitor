"""Group 3: explicit scope for DAG and retry scenarios."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.journey_scope import compare_journey_with_scope
from test_lot4_dag_journey import diamond
from test_lot4_dag_retries import run_retry_case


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

    def test_missing_branch_remains_explicit_alert(self):
        plan, hops = diamond()
        output = compare_journey_with_scope(plan, hops[:-1])
        self.assertEqual("ALERT", output["verdict"])
        self.assertEqual("ALERT", output["journey_integrity_status"])


if __name__ == "__main__":
    unittest.main()
