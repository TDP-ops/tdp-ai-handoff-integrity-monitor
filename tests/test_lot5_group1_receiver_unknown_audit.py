"""Group 1 inventory: reproduce all 14 baseline reception-evidence UNKNOWNs.

This is an audit of historic V0 synthetic cases, not a claim that a signed
receiver report exists in those cases. A separate test covers signed outcomes.
"""
import unittest

from test_lot4_adversarial_baseline import AdversarialBaselineTests
from test_lot4_adversarial_journey import two_hop_baseline
from test_lot4_csv_structure import run_csv_case
from test_lot4_json_structure import run_json_case
from test_lot4_wav_structure import run_wav_case
from test_lot4_png_dimensions import run_png_case
from test_lot4_xlsx_sheets import run_xlsx_case
from test_lot4_xlsx_columns import run_xlsx_column_case
from test_lot4_docx_paragraphs import run_docx_case
from test_lot4_pdf_pages import run_pdf_case
from test_lot4_pdf_page_hash import run_pdf_hash_case
from test_lot4_sqlite_schema import run_sqlite_case
from test_lot4_text_segments import run_text_case
from handoff_monitor import compare_journey_validated

RECEIVER_MISSING_CASES = (
    ("csv_receiver_missing", run_csv_case),
    ("json_receiver_missing", run_json_case),
    ("wav_receiver_unavailable", run_wav_case),
    ("png_receiver_unavailable", run_png_case),
    ("xlsx_receiver_unavailable", run_xlsx_case),
    ("xlsx_receiver_columns_unavailable", run_xlsx_column_case),
    ("docx_receiver_unavailable", run_docx_case),
    ("pdf_receiver_missing", run_pdf_case),
    ("pdf_stream_receiver_missing", run_pdf_hash_case),
    ("sqlite_receiver_missing", run_sqlite_case),
    ("text_receiver_unavailable", run_text_case),
)


def audit_group1():
    rows = []
    baseline = AdversarialBaselineTests()
    baseline.setUp()
    for name in ("missing_receiver_bytes", "receiver_not_checked"):
        rows.append((name, baseline.run_case(name)["verdict"]))
    for name, run_case in RECEIVER_MISSING_CASES:
        rows.append((name, run_case(name)["verdict"]))
    plan, hops = two_hop_baseline()
    rows.append(("valid_two_hop_no_remote_custody",
                 compare_journey_validated(plan, hops)["verdict"]))
    return rows


class Group1ReceiverUnknownAudit(unittest.TestCase):
    def test_all_fourteen_historic_unknowns_are_reproduced(self):
        rows = audit_group1()
        self.assertEqual(14, len(rows))
        self.assertEqual(14, len({name for name, _ in rows}))
        self.assertTrue(all(verdict == "UNKNOWN" for _, verdict in rows), rows)

    def test_group1_is_evidence_absence_not_confirmed_nonreceipt(self):
        names = [name for name, _ in audit_group1()]
        self.assertIn("receiver_not_checked", names)
        self.assertIn("missing_receiver_bytes", names)
        self.assertIn("valid_two_hop_no_remote_custody", names)
        # UNKNOWN must never be mechanically relabeled NOT_RECEIVED:
        # that requires signed receiver-local negative observation.


if __name__ == "__main__":
    unittest.main()
