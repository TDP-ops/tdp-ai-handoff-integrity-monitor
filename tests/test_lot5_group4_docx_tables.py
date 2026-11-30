"""Synthetic DOCX table-cell integrity and signed-policy integration."""
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

from handoff_monitor.docx_table_integrity import review_docx_tables
from handoff_monitor.policy_handoff import compare_handoff_with_policy_validated
from test_lot4_docx_paragraphs import build_docx
from test_lot5_group4_structural_changes import IntegratedStructuralChangeTests


def table_document(rows, *, merged=False, nested=False):
    original = build_docx(["Intro"])
    table = ["<w:tbl>"]
    for row_number, row in enumerate(rows):
        table.append("<w:tr>")
        for col_number, cell in enumerate(row):
            props = '<w:tcPr><w:gridSpan w:val="2"/></w:tcPr>' if merged and row_number == 0 and col_number == 0 else ""
            content = "<w:tbl/>" if nested and row_number == 0 and col_number == 0 else (
                "<w:p><w:r><w:t>" + escape(cell) + "</w:t></w:r></w:p>")
            table.append("<w:tc>" + props + content + "</w:tc>")
        table.append("</w:tr>")
    table.append("</w:tbl>")
    output = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(original)) as src:
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as dst:
            for member in src.namelist():
                raw = src.read(member)
                if member == "word/document.xml":
                    raw = raw.replace(b"</w:body>", "".join(table).encode() + b"</w:body>")
                dst.writestr(member, raw)
    return output.getvalue()


class DocxTableTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.a = Path(self.temp.name) / "a.docx"
        self.b = Path(self.temp.name) / "b.docx"
        self.a.write_bytes(table_document([["id", "amount"], ["1", "25"]]))
        self.b.write_bytes(table_document([["id", "amount"], ["1", "26"]]))
        self.cell = "table:0/row:1/cell:1"
        self.log = [{"item": self.cell, "reason": "Requested correction"}]
        self.grant = {"status": "VERIFIED_POLICY_GRANT"}

    def check(self, **kwargs):
        params = dict(source_file=self.a, result_file=self.b,
                      authorized=self.grant, change_log=self.log,
                      allowed_changes={self.cell: ("25", "26")})
        params.update(kwargs)
        return review_docx_tables(**params)

    def test_approved_change_is_scoped(self):
        r = self.check()
        self.assertEqual(("PASS_SCOPED", "DOCX_TABLE_CHANGES_AUTHORIZED"),
                         (r["status"], r["code"]))
        self.assertFalse(r["full_document_fidelity_proven"])

    def test_unauthorized_edit_alert(self):
        r = self.check(allowed_changes={})
        self.assertEqual(("ALERT", "DOCX_TABLE_CHANGE_NOT_AUTHORIZED"),
                         (r["status"], r["code"]))

    def test_missing_explanation_alert(self):
        r = self.check(change_log=[])
        self.assertEqual(("ALERT", "TABLE_CHANGE_LOG_MISMATCH"),
                         (r["status"], r["code"]))

    def test_missing_signed_grant_does_not_pass(self):
        r = self.check(authorized={"status": "UNKNOWN"})
        self.assertEqual(("UNKNOWN", "TABLE_CHANGE_AUTHORIZATION_UNVERIFIED"),
                         (r["status"], r["code"]))

    def test_missing_cell_alert(self):
        self.b.write_bytes(table_document([["id", "amount"], ["1"]]))
        r = self.check()
        self.assertEqual("DOCX_TABLE_CHANGE_NOT_AUTHORIZED", r["code"])

    def test_unchanged_table_is_scoped(self):
        self.b.write_bytes(self.a.read_bytes())
        r = self.check(change_log=[], allowed_changes={})
        self.assertEqual("DOCX_TABLE_CELLS_UNCHANGED", r["code"])

    def test_unsupported_merged_cell_abstains(self):
        self.b.write_bytes(table_document([["id", "amount"], ["1", "25"]],
                                           merged=True))
        r = self.check()
        self.assertEqual(("UNKNOWN", "DOCX_TABLE_STRUCTURE_UNOBSERVABLE"),
                         (r["status"], r["code"]))

    def test_unsupported_nested_table_abstains(self):
        self.b.write_bytes(table_document([["id", "amount"], ["1", "25"]],
                                           nested=True))
        self.assertEqual("DOCX_TABLE_STRUCTURE_UNOBSERVABLE", self.check()["code"])

    def test_broken_archive_abstains(self):
        self.b.write_bytes(b"broken DOCX")
        self.assertEqual("DOCX_TABLE_STRUCTURE_UNOBSERVABLE", self.check()["code"])


class DocxTablePolicyIntegrationTests(unittest.TestCase):
    def test_signed_grant_approved_table_edit(self):
        fixture = IntegratedStructuralChangeTests(methodName="test_signed_policy_and_approved_removal")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.plan, self.sent, self.received = fixture.plan, fixture.sent, fixture.received
        self.source, self.result = fixture.source, fixture.result
        self.identity, self.grant = fixture.identity, fixture.grant
        self.keys = fixture.keys
        self.source.write_bytes(table_document([["id", "amount"], ["1", "25"]]))
        self.result.write_bytes(table_document([["id", "amount"], ["1", "26"]]))
        cell = "table:0/row:1/cell:1"
        r = compare_handoff_with_policy_validated(
            self.plan, self.sent, self.received,
            policy_approvals={self.identity: self.grant},
            trusted_issuer_keys=self.keys,
            issuer_policy_scope={"ISSUER": {"POLICY-UNTRUSTED"}},
            revoked_policy_refs=set(), revoked_issuer_keys=set(),
            table_reviews={self.identity: {
                "source_file": self.source,
                "result_file": self.result,
                "change_log": [{"item": cell, "reason": "Requested"}],
                "allowed_changes": {cell: ("25", "26")}
            }})
        self.assertEqual("VERIFIED_POLICY_AUTHORIZATIONS", r["policy_status"])
        self.assertEqual("UNKNOWN", r["table_status"])
        self.assertEqual(
            "SIGNED_TABLE_CHANGE_SCOPE_UNVERIFIED",
            r["table_results"]["received:" + fixture.event["event_id"]]["code"])


if __name__ == "__main__":
    unittest.main()
