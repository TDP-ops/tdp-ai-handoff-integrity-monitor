"""Observed CSV/XLSX removals must match independent approval and change log."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from handoff_monitor.structural_changes import review_structural_removals
from handoff_monitor.policy_handoff import compare_handoff_with_policy_validated
from handoff_monitor.policy_evidence import sign_policy_grant
from test_lot4_transform_policy import single_case
from test_lot4_xlsx_columns import build_header_workbook
from test_lot4_pdf_page_hash import make_pdf_stream
from handoff_monitor.pdf_structure import pdf_page_hash


class StructuralChangeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.a = Path(self.tmp.name) / "a.csv"
        self.b = Path(self.tmp.name) / "b.csv"
        self.a.write_text("record_id,amount\n1,25\n")
        self.b.write_text("record_id\n1\n")
        self.change_log = [{"item": "amount", "reason": "Requested removal"}]
        self.approved = {"status": "VERIFIED_POLICY_GRANT"}

    def review(self, **kwargs):
        args = dict(kind="csv", source_file=self.a, result_file=self.b,
                    authorized=self.approved, change_log=self.change_log,
                    allowed_removed={"amount"})
        args.update(kwargs)
        return review_structural_removals(**args)

    def test_approved_explained_column_removal_is_scoped(self):
        r = self.review()
        self.assertEqual(("PASS_SCOPED", "AUTHORIZED_REMOVALS_EXPLAINED"),
                         (r["status"], r["code"]))
        self.assertEqual(["amount"], r["removed"])
        self.assertFalse(r["full_file_fidelity_proven"])

    def test_undeclared_removal_alert(self):
        r = self.review(change_log=[])
        self.assertEqual(("ALERT", "REMOVAL_UNEXPLAINED"),
                         (r["status"], r["code"]))

    def test_declared_but_unapproved_removal_alert(self):
        r = self.review(allowed_removed=set())
        self.assertEqual(("ALERT", "REMOVAL_NOT_PERMITTED"),
                         (r["status"], r["code"]))

    def test_agent_self_authorization_is_not_verified(self):
        r = self.review(authorized={"status": "UNKNOWN"})
        self.assertEqual(("UNKNOWN", "REMOVAL_AUTHORIZATION_UNVERIFIED"),
                         (r["status"], r["code"]))

    def test_unmatched_change_log_alert(self):
        r = self.review(change_log=[{"item": "record_id", "reason": "wrong item"}])
        self.assertEqual("REMOVAL_UNEXPLAINED", r["code"])

    def test_added_columns_require_review(self):
        self.b.write_text("record_id,amount,extra\n1,25,x\n")
        r = self.review()
        self.assertEqual(("UNKNOWN", "ADDED_COLUMNS_REQUIRE_SEPARATE_REVIEW"),
                         (r["status"], r["code"]))

    def test_invalid_csv_abstains_not_pass(self):
        self.b.write_bytes(b"record_id,\xff\n")
        self.assertEqual("STRUCTURE_NOT_OBSERVABLE", self.review()["code"])

    def test_pdf_page_removal_with_content_identity_and_reason(self):
        page1, page2 = b"0 0 m 1 1 l S", b"10 10 m 20 20 l S"
        self.a.write_bytes(make_pdf_stream([page1, page2], pages=2))
        self.b.write_bytes(make_pdf_stream([page1], pages=1))
        page_id = "pdf-page-sha256:" + pdf_page_hash(self.a, 1)
        r = self.review(kind="pdf", change_log=[
            {"item": page_id, "reason": "Requested removal of page 2"}
        ], allowed_removed={page_id})
        self.assertEqual(("PASS_SCOPED", "AUTHORIZED_REMOVALS_EXPLAINED"),
                         (r["status"], r["code"]))

    def test_unapproved_pdf_page_removal_alerts(self):
        page1, page2 = b"0 0 m 1 1 l S", b"10 10 m 20 20 l S"
        self.a.write_bytes(make_pdf_stream([page1, page2], pages=2))
        self.b.write_bytes(make_pdf_stream([page1], pages=1))
        page_id = "pdf-page-sha256:" + pdf_page_hash(self.a, 1)
        r = self.review(kind="pdf", change_log=[
            {"item": page_id, "reason": "Request without approval"}
        ], allowed_removed=set())
        self.assertEqual(("ALERT", "REMOVAL_NOT_PERMITTED"),
                         (r["status"], r["code"]))

    def test_unsupported_filtered_pdf_abstains(self):
        pages = [b"0 0 m 1 1 l S", b"10 10 m 20 20 l S"]
        self.a.write_bytes(make_pdf_stream(pages, filtered=True))
        self.b.write_bytes(make_pdf_stream(pages[:1], pages=1, filtered=True))
        self.assertEqual("STRUCTURE_NOT_OBSERVABLE",
                         self.review(kind="pdf")["code"])

    def test_xlsx_header_removal(self):
        self.a.write_bytes(build_header_workbook("xlsx_columns_present"))
        self.b.write_bytes(build_header_workbook("xlsx_required_column_missing"))
        r = self.review(kind="xlsx", sheet_name="Data")
        self.assertEqual(("PASS_SCOPED", "AUTHORIZED_REMOVALS_EXPLAINED"),
                         (r["status"], r["code"]))


class IntegratedStructuralChangeTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.sent, self.received = single_case("matching_transform_untrusted")
        self.event = self.received["lifecycle_events"][0]
        self.private = Ed25519PrivateKey.generate()
        pub = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.keys = {("ISSUER", "KEY"): pub}
        self.grant = sign_policy_grant(
            private_key=self.private, issuer_id="ISSUER", key_id="KEY",
            policy_ref=self.event["policy_ref"], run_id=self.plan["run_id"],
            handoff_id=self.received["handoff_id"],
            contract_id=self.received["contract_id"],
            contract_version=self.received["contract_version"],
            step_id=self.event["step_id"], artifact_id=self.event["artifact_id"],
            event_type="modified", event_id=self.event["event_id"])
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.source = Path(self.tmp.name) / "source.csv"
        self.result = Path(self.tmp.name) / "result.csv"
        self.source.write_text("record_id,amount\n1,25\n")
        self.result.write_text("record_id\n1\n")
        self.identity = ("received", self.event["event_id"])

    def check(self, *, allowed_removed=None, signed=True):
        return compare_handoff_with_policy_validated(
            self.plan, self.sent, self.received,
            policy_approvals=({self.identity: self.grant} if signed else {}),
            trusted_issuer_keys=self.keys,
            issuer_policy_scope={"ISSUER": {"POLICY-UNTRUSTED"}},
            revoked_policy_refs=set(), revoked_issuer_keys=set(),
            structural_reviews={self.identity: {
                "kind": "csv", "source_file": self.source,
                "result_file": self.result,
                "change_log": [{"item": "amount", "reason": "Approved removal"}],
                "allowed_removed": ({"amount"} if allowed_removed is None
                                    else allowed_removed),
            }})

    def test_signed_policy_and_approved_removal(self):
        r = self.check()
        self.assertEqual("VERIFIED_POLICY_AUTHORIZATIONS", r["policy_status"])
        self.assertEqual("UNKNOWN", r["structural_status"])
        self.assertEqual(
            "SIGNED_REMOVAL_SCOPE_UNVERIFIED",
            r["structural_results"]["received:" + self.event["event_id"]]["code"])
        self.assertEqual("UNKNOWN", r["verdict"])  # exact scope and custody unproven

    def test_signed_policy_cannot_override_unapproved_specific_column(self):
        r = self.check(allowed_removed=set())
        self.assertEqual(("ALERT", "ALERT"),
                         (r["verdict"], r["structural_status"]))
        self.assertEqual("REMOVAL_NOT_PERMITTED",
                         r["structural_results"]["received:" + self.event["event_id"]]["code"])

    def test_missing_signed_approval_does_not_validate_removal(self):
        r = self.check(signed=False)
        self.assertEqual("UNKNOWN", r["structural_status"])
        self.assertEqual("REMOVAL_AUTHORIZATION_UNVERIFIED",
                         r["structural_results"]["received:" + self.event["event_id"]]["code"])


if __name__ == "__main__":
    unittest.main()
