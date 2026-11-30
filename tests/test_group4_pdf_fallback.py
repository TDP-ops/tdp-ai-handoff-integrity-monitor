"""Lot 4 scoped PDF fallback, filtered streams and provable classic defects."""
import hashlib
import tempfile
import unittest
import zlib
from pathlib import Path

from handoff_monitor.pdf_fallback import observe_pdf_pages, compare_pdf_observations
from handoff_monitor.format_handoff import compare_handoff_with_format_health
from test_lot4_pdf_pages import make_pdf
from test_lot4_pdf_page_hash import make_pdf_stream
from test_lot4_structural_abstentions import load


class PdfFallbackTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.a = Path(self.temp.name) / "a.pdf"
        self.b = Path(self.temp.name) / "b.pdf"

    def test_classic_valid(self):
        self.a.write_bytes(make_pdf(2))
        r = observe_pdf_pages(self.a)
        self.assertEqual(("PASS_SCOPED", 2), (r["status"], r["page_count"]))

    def test_declared_count_mismatch_is_alert(self):
        self.a.write_bytes(make_pdf(2, false_count=True))
        r = observe_pdf_pages(self.a)
        self.assertEqual(("ALERT", "PDF_PAGE_COUNT_INCONSISTENT"),
                         (r["status"], r["code"]))

    def test_xref_target_corrupted_is_alert(self):
        self.a.write_bytes(make_pdf(2).replace(b"xref\n", b"xxxx\n", 1))
        r = observe_pdf_pages(self.a)
        self.assertEqual(("ALERT", "PDF_XREF_TARGET_INVALID"),
                         (r["status"], r["code"]))

    def test_flate_page_stream_decodes_and_compares(self):
        original = [b"0 0 m 1 1 l S", b"10 10 m 20 20 l S"]
        other = [b"0 0 m 1 1 l S", b"10 10 m 21 20 l S"]
        self.a.write_bytes(make_pdf_stream([zlib.compress(x) for x in original],
                                           filtered=True))
        self.b.write_bytes(make_pdf_stream([zlib.compress(x) for x in original],
                                           filtered=True))
        valid = compare_pdf_observations(self.a, self.b)
        self.assertEqual(("PASS_SCOPED", "PDF_DECODED_PAGES_MATCH"),
                         (valid["status"], valid["code"]))
        self.b.write_bytes(make_pdf_stream([zlib.compress(x) for x in other],
                                           filtered=True))
        changed = compare_pdf_observations(self.a, self.b)
        self.assertEqual(("ALERT", "PDF_DECODED_PAGE_CONTENT_CHANGED"),
                         (changed["status"], changed["code"]))

    def test_unsupported_or_invalid_filter_is_not_false_pass(self):
        self.a.write_bytes(make_pdf_stream([b"uncompressed bad filter", b"also invalid"],
                                           filtered=True))
        observed = observe_pdf_pages(self.a)
        self.assertEqual(("ALERT", "PDF_FLATE_STREAM_INVALID"),
                         (observed["status"], observed["code"]))

    def test_missing_receiver_remains_unknown(self):
        self.a.write_bytes(make_pdf(2))
        r = compare_pdf_observations(self.a, self.b)
        self.assertEqual(("UNKNOWN", "PDF_COMPARISON_UNVERIFIABLE"),
                         (r["status"], r["code"]))

    def test_integrated_invalid_pdf_alert(self):
        raw = make_pdf(2, false_count=True)
        self.a.write_bytes(raw)
        self.b.write_bytes(raw)
        plan, sent, received = (load("run-plan.json"), load("pass-sent.json"),
                                load("pass-received.json"))
        for event in (sent, received):
            art = event["artifacts"][0]
            art["kind"] = "pdf"
            art["checks"] = {"exact_bytes": True}
            art["content_sha256"] = hashlib.sha256(raw).hexdigest()
        r = compare_handoff_with_format_health(
            plan, sent, received, sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.b})
        self.assertEqual("ALERT", r["verdict"])
        self.assertEqual("PDF_PAGE_COUNT_INCONSISTENT",
                         r["format_results"]["receiver:ART-001"]["code"])


if __name__ == "__main__":
    unittest.main()
