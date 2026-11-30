"""Approved extractor registry: preserve old UNKNOWN and add precise reasons."""
import unittest

from handoff_monitor.extractor_registry import (
    EXTRACTORS, check_extractor,
)
from handoff_monitor.docx_structure import DOCX_EXTRACTOR_ID
from handoff_monitor.pdf_structure import PDF_PAGE_EXTRACTOR_ID
from handoff_monitor.text_structure import TEXT_EXTRACTOR_ID
from test_lot4_docx_paragraphs import run_docx_case
from test_lot4_pdf_page_hash import run_pdf_hash_case
from test_lot4_text_segments import run_text_case


CASES = (
    (run_docx_case, "docx_unsupported_extractor"),
    (run_pdf_hash_case, "pdf_stream_unknown_extractor"),
    (run_text_case, "text_extractor_mismatch"),
)


class ExtractorRegistryTests(unittest.TestCase):
    def test_registered_exact_versions(self):
        for kind, check, version in (
                ("docx", "docx_required_paragraph_sha256", DOCX_EXTRACTOR_ID),
                ("pdf", "pdf_required_page_sha256", PDF_PAGE_EXTRACTOR_ID),
                ("text", "text_required_segment_sha256", TEXT_EXTRACTOR_ID)):
            with self.subTest(kind=kind):
                self.assertEqual(
                    "APPROVED", check_extractor(
                        kind=kind, check_type=check, extractor_id=version)["status"])

    def test_all_three_historical_unknowns_have_explicit_reason(self):
        for runner, case in CASES:
            with self.subTest(case=case):
                result = runner(case)
                self.assertEqual("UNKNOWN", result["verdict"])
                codes = {x["code"] for x in result["findings"]}
                self.assertIn("EXTRACTOR_NOT_REGISTERED", codes)
                self.assertIn("UNVERIFIABLE", codes)

    def test_known_id_used_for_wrong_format_is_not_accepted(self):
        r = check_extractor(
            kind="docx", check_type="docx_required_paragraph_sha256",
            extractor_id=PDF_PAGE_EXTRACTOR_ID)
        self.assertEqual(("UNKNOWN", "EXTRACTOR_INCOMPATIBLE"),
                         (r["status"], r["code"]))

    def test_registry_cannot_be_mutated_at_runtime(self):
        with self.assertRaises(TypeError):
            EXTRACTORS["untrusted"] = ("text", "text_required_segment_sha256")

    def test_unknown_version_never_auto_migrates(self):
        r = check_extractor(
            kind="text", check_type="text_required_segment_sha256",
            extractor_id=TEXT_EXTRACTOR_ID.replace("-v1", "-v2"))
        self.assertEqual(("UNKNOWN", "EXTRACTOR_NOT_REGISTERED"),
                         (r["status"], r["code"]))

    def test_existing_working_extractors_unchanged(self):
        for runner, case in (
                (run_docx_case, "docx_paragraph_matching"),
                (run_pdf_hash_case, "pdf_stream_hash_matches"),
                (run_text_case, "text_middle_line_preserved")):
            with self.subTest(case=case):
                result = runner(case)
                self.assertEqual("PASS", result["verdict"])


if __name__ == "__main__":
    unittest.main()
