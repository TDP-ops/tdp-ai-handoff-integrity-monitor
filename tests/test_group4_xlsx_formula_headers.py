"""Formula-based XLSX headers: formulas are checked, cached labels are not trusted."""
import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from handoff_monitor.format_handoff import compare_handoff_with_format_health
from handoff_monitor.xlsx_formula_headers import review_formula_headers
from test_lot4_structural_abstentions import load
from test_lot4_xlsx_columns import build_header_workbook, run_xlsx_column_case


def workbook_with_formula_header(formula='CONCAT("record","_id")',
                                 cache="record_id", cell_type="str"):
    raw = build_header_workbook("xlsx_columns_present")
    type_attr = ' t="' + cell_type + '"' if cell_type else ""
    value = "<v>" + cache + "</v>" if cache is not None else ""
    header = (
        '<c r="A1"' + type_attr + '><f>' + formula + '</f>'
        + value + '</c><c r="B1" t="inlineStr">'
        '<is><t>amount</t></is></c>'
    )
    output = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src:
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as dst:
            for member in src.namelist():
                data = src.read(member)
                if member == "xl/worksheets/sheet1.xml":
                    text = data.decode("utf-8")
                    start = text.index("<sheetData>")
                    end = text.index("</sheetData>", start) + len("</sheetData>")
                    text = (text[:start] + '<sheetData><row r="1">' +
                            header + "</row></sheetData>" + text[end:])
                    data = text.encode("utf-8")
                dst.writestr(member, data)
    return output.getvalue()


class FormulaHeaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.a = Path(self.tmp.name) / "sender.xlsx"
        self.b = Path(self.tmp.name) / "receiver.xlsx"

    def _run(self, old, new, *, receiver_present=True):
        self.a.write_bytes(old)
        self.b.write_bytes(new)
        plan, sent, received = (load("run-plan.json"),
                                load("pass-sent.json"), load("pass-received.json"))
        # A manifest refers to an expected artifact; the old structural
        # comparator still abstains on a calculated column label.
        for event in (sent, received):
            art = event["artifacts"][0]
            art["kind"] = "xlsx"
            art["checks"] = {
                "exact_bytes": True,
                "required_structure": [{
                    "check_type": "xlsx_required_columns",
                    "sheet_name": "Data",
                    "column_names": ["record_id", "amount"],
                }],
            }
            art["content_sha256"] = hashlib.sha256(old).hexdigest()
        return compare_handoff_with_format_health(
            plan, sent, received,
            sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.b} if receiver_present else {})

    def test_historical_formula_header_still_abstains(self):
        legacy = run_xlsx_column_case("xlsx_formula_header_unverified")
        self.assertEqual("UNKNOWN", legacy["verdict"])

    def test_unchanged_formula_and_cache_never_verify_header_label(self):
        raw = workbook_with_formula_header()
        r = self._run(raw, raw)
        self.assertEqual("UNKNOWN", r["verdict"])
        self.assertEqual("PASS_SCOPED", r["formula_status"])
        h = r["formula_header_results"]["ART-001:Data"]
        self.assertEqual(("UNKNOWN", "FORMULA_HEADER_VALUE_UNVERIFIED"),
                         (h["status"], h["code"]))
        self.assertTrue(h["cached_values_present"])
        self.assertFalse(h["calculated_header_labels_verified"])

    def test_missing_cached_value_is_still_unknown(self):
        raw = workbook_with_formula_header(cache=None)
        r = self._run(raw, raw)
        h = r["formula_header_results"]["ART-001:Data"]
        self.assertEqual("UNKNOWN", h["status"])
        self.assertFalse(h["cached_values_present"])

    def test_different_cached_value_does_not_create_false_alert(self):
        old = workbook_with_formula_header(cache="record_id")
        new = workbook_with_formula_header(cache="obsolete_name")
        r = self._run(old, new)
        self.assertEqual("UNKNOWN", r["formula_header_results"]["ART-001:Data"]["status"])
        self.assertEqual("PASS_SCOPED", r["formula_status"])
        # Raw byte comparison independently detects different bytes.
        self.assertEqual("ALERT", r["verdict"])

    def test_changed_formula_is_alert(self):
        old = workbook_with_formula_header()
        new = workbook_with_formula_header(formula='CONCAT("other","_id")')
        r = self._run(old, new)
        self.assertEqual("ALERT", r["verdict"])
        self.assertEqual("ALERT", r["formula_status"])
        self.assertIn("FORMULA_CHANGED_UNAUTHORIZED",
                      [x["code"] for x in r["formula_results"]["ART-001"]["alerts"]])

    def test_explicit_excel_error_is_alert(self):
        old = workbook_with_formula_header()
        new = workbook_with_formula_header(cache="#REF!", cell_type="e")
        r = self._run(old, new)
        self.assertEqual("ALERT", r["formula_status"])
        self.assertEqual("ALERT", r["verdict"])

    def test_receiver_unavailable_is_unknown(self):
        raw = workbook_with_formula_header()
        r = self._run(raw, raw, receiver_present=False)
        self.assertEqual("UNKNOWN", r["verdict"])
        self.assertEqual("FORMULA_HEADER_OBSERVATION_UNAVAILABLE",
                         r["formula_header_results"]["ART-001:Data"]["code"])

    def test_literal_headers_remain_scoped(self):
        raw = build_header_workbook("xlsx_columns_present")
        self.a.write_bytes(raw)
        self.b.write_bytes(raw)
        r = review_formula_headers(source_file=self.a, receiver_file=self.b,
                                   sheet_name="Data")
        self.assertEqual(("PASS_SCOPED", "NO_FORMULA_HEADERS_OBSERVED"),
                         (r["status"], r["code"]))


if __name__ == "__main__":
    unittest.main()
