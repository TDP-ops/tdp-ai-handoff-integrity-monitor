"""Ordered DOCX regression: mixed paragraphs/tables and abstention boundaries."""
import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from handoff_monitor.docx_ordered_body import (
    DOCX_ORDERED_EXTRACTOR_ID, observe_docx_body, compare_docx_bodies,
)
from handoff_monitor.format_handoff import compare_handoff_with_format_health
from test_lot4_docx_paragraphs import build_docx, run_docx_case
from test_lot4_structural_abstentions import load


TABLE = ('<w:tbl><w:tr><w:tc><w:p><w:r><w:t>alpha</w:t></w:r></w:p>'
         '</w:tc><w:tc><w:p><w:r><w:t>beta</w:t></w:r></w:p>'
         '</w:tc></w:tr></w:tbl>')
INTRO = '<w:p><w:r><w:t>Intro</w:t></w:r></w:p>'
END = '<w:p><w:r><w:t>End</w:t></w:r></w:p>'


def docx_with_body(parts):
    raw = build_docx([])
    dest = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src:
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as dst:
            for name in src.namelist():
                data = src.read(name)
                if name == "word/document.xml":
                    data = data.replace(b"</w:body>",
                                        "".join(parts).encode("utf-8") + b"</w:body>")
                dst.writestr(name, data)
    return dest.getvalue()


class OrderedDocxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.a = Path(self.temp.name) / "sender.docx"
        self.b = Path(self.temp.name) / "receiver.docx"

    def review(self, before, after=None, **kwargs):
        self.a.write_bytes(before)
        self.b.write_bytes(before if after is None else after)
        return compare_docx_bodies(source_file=self.a, receiver_file=self.b,
                                   **kwargs)

    def test_mixed_document_identical_scoped(self):
        r = self.review(docx_with_body([INTRO, TABLE, END]))
        self.assertEqual(("PASS_SCOPED", "DOCX_ORDERED_BODY_MATCH"),
                         (r["status"], r["code"]))
        self.assertEqual((2, 1, 2), (
            r["sender"]["paragraphs"], r["sender"]["tables"],
            r["sender"]["cells"]))
        self.assertEqual(DOCX_ORDERED_EXTRACTOR_ID, r["extractor_id"])
        self.assertFalse(r["full_document_fidelity_proven"])

    def test_table_moved_is_alert_when_exact_required(self):
        r = self.review(docx_with_body([INTRO, TABLE, END]),
                        docx_with_body([INTRO, END, TABLE]))
        self.assertEqual(("ALERT", "DOCX_ORDERED_BODY_CHANGED"),
                         (r["status"], r["code"]))

    def test_table_cell_changed_is_alert(self):
        r = self.review(docx_with_body([INTRO, TABLE, END]),
                        docx_with_body([INTRO, TABLE.replace("beta", "gamma"), END]))
        self.assertEqual("ALERT", r["status"])

    def test_paragraph_deleted_is_alert(self):
        r = self.review(docx_with_body([INTRO, TABLE, END]),
                        docx_with_body([INTRO, TABLE]))
        self.assertEqual("ALERT", r["status"])

    def test_table_row_shape_changed_is_alert(self):
        expanded = TABLE.replace("</w:tbl>", "<w:tr><w:tc><w:p/></w:tc></w:tr></w:tbl>")
        r = self.review(docx_with_body([INTRO, TABLE, END]),
                        docx_with_body([INTRO, expanded, END]))
        self.assertEqual("ALERT", r["status"])

    def test_change_without_exact_requirement_needs_policy(self):
        r = self.review(docx_with_body([INTRO, TABLE, END]),
                        docx_with_body([INTRO, END, TABLE]),
                        require_exact_body=False)
        self.assertEqual(("UNKNOWN", "DOCX_ORDERED_BODY_CHANGE_REQUIRES_POLICY"),
                         (r["status"], r["code"]))

    def test_merged_or_nested_table_abstains(self):
        merged = TABLE.replace("<w:tc><w:p>", '<w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p>', 1)
        nested = TABLE.replace("<w:tc><w:p>", "<w:tc><w:tbl/></w:tc><w:tc><w:p>", 1)
        for altered in (merged, nested):
            with self.subTest(altered=altered[:45]):
                r = self.review(docx_with_body([INTRO, TABLE, END]),
                                docx_with_body([INTRO, altered, END]))
                self.assertEqual(("UNKNOWN", "DOCX_ORDERED_BODY_UNOBSERVABLE"),
                                 (r["status"], r["code"]))

    def test_missing_receiver_abstains(self):
        self.a.write_bytes(docx_with_body([INTRO, TABLE, END]))
        self.assertEqual("UNKNOWN", compare_docx_bodies(
            source_file=self.a, receiver_file=self.b)["status"])

    def test_historical_table_unknown_remains(self):
        self.assertEqual("UNKNOWN", run_docx_case("docx_unsupported_table")["verdict"])

    def test_opt_in_handoff_reports_ordered_body_without_fake_global_pass(self):
        raw = docx_with_body([INTRO, TABLE, END])
        self.a.write_bytes(raw)
        self.b.write_bytes(raw)
        plan, sent, received = (load("run-plan.json"),
                                load("pass-sent.json"), load("pass-received.json"))
        for manifest in (sent, received):
            artifact = manifest["artifacts"][0]
            artifact["kind"] = "docx"
            artifact["checks"] = {"exact_bytes": True}
            artifact["content_sha256"] = hashlib.sha256(raw).hexdigest()
        result = compare_handoff_with_format_health(
            plan, sent, received, sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.b})
        self.assertEqual("PASS_SCOPED", result["docx_ordered_status"])
        self.assertFalse(result["docx_ordered_results"]["ART-001"]["full_document_fidelity_proven"])
        # Local comparator may say PASS for observed identical bytes, but
        # this alone does not demonstrate independent remote custody.

    def test_opt_in_handoff_detects_order_change(self):
        raw = docx_with_body([INTRO, TABLE, END])
        changed = docx_with_body([INTRO, END, TABLE])
        self.a.write_bytes(raw)
        self.b.write_bytes(changed)
        plan, sent, received = (load("run-plan.json"),
                                load("pass-sent.json"), load("pass-received.json"))
        for manifest in (sent, received):
            artifact = manifest["artifacts"][0]
            artifact["kind"] = "docx"
            artifact["checks"] = {"exact_bytes": True}
            artifact["content_sha256"] = hashlib.sha256(raw).hexdigest()
        result = compare_handoff_with_format_health(
            plan, sent, received, sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.b})
        self.assertEqual(("ALERT", "ALERT"),
                         (result["verdict"], result["docx_ordered_status"]))


if __name__ == "__main__":
    unittest.main()
