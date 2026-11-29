"""Synthetic XLSX formula integrity tests; no Excel calculation engine."""
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from handoff_monitor.xlsx_formula_integrity import check_xlsx_formulas
from test_lot4_xlsx_columns import build_header_workbook


def workbook(formula="SUM(A2:A3)", error=None, external=False, header=True):
    raw = build_header_workbook("xlsx_columns_present")
    if external:
        formula = "'[other.xlsx]Data'!A1"
    t = ' t="e"' if error else ""
    value = ("<v>" + error + "</v>") if error else "<v>3</v>"
    extra = ('<row r="2"><c r="C2"' + t + '><f>' + formula +
             '</f>' + value + '</c></row>')
    result = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src:
        with zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED) as dest:
            for name in src.namelist():
                data = src.read(name)
                if name == "xl/worksheets/sheet1.xml":
                    xml = data.decode("utf-8")
                    xml = xml.replace("</sheetData>", extra + "</sheetData>")
                    data = xml.encode("utf-8")
                dest.writestr(name, data)
    return result.getvalue()


class XlsxFormulaIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.a = Path(self.temp.name) / "a.xlsx"
        self.b = Path(self.temp.name) / "b.xlsx"

    def run_review(self, old="SUM(A2:A3)", new="SUM(A2:A3)", **kw):
        self.a.write_bytes(workbook(old))
        self.b.write_bytes(workbook(new, error=kw.pop("error", None),
                                    external=kw.pop("external", False)))
        return check_xlsx_formulas(
            source_file=self.a, receiver_file=self.b,
            allowed_formula_changes=kw.pop("policy", None))

    def test_same_formula_without_errors_is_scoped_only(self):
        r = self.run_review()
        self.assertEqual("PASS_SCOPED", r["status"])
        self.assertFalse(r["full_calculation_verified"])

    def test_changed_formula_without_approval_alert(self):
        r = self.run_review(new="SUM(A2:A4)")
        self.assertIn("FORMULA_CHANGED_UNAUTHORIZED", [x["code"] for x in r["alerts"]])

    def test_exact_approved_formula_change_scoped(self):
        r = self.run_review(new="SUM(A2:A4)",
                            policy={"Data!C2": ("SUM(A2:A3)", "SUM(A2:A4)")})
        self.assertEqual("PASS_SCOPED", r["status"])

    def test_observed_excel_error_yields_exact_code(self):
        r = self.run_review(error="#DIV/0!")
        self.assertEqual("ALERT", r["status"])
        self.assertIn({"cell": "Data!C2", "code": "EXCEL_ERROR_OBSERVED",
                       "excel_error": "#DIV/0!", "role": "receiver"}, r["alerts"])

    def test_broken_reference_formula_alert(self):
        r = self.run_review(new="SUM(#REF!)")
        self.assertIn("EXPLICIT_BROKEN_REFERENCE", [x["code"] for x in r["alerts"]])

    def test_ref_in_string_literal_is_not_broken_reference(self):
        r = self.run_review(old='IF(A2=1,"#REF!",1)',
                            new='IF(A2=1,"#REF!",1)')
        self.assertFalse(r["alerts"])

    def test_external_workbook_dependency_is_explicit_unknown(self):
        self.a.write_bytes(workbook(external=True))
        self.b.write_bytes(workbook(external=True))
        r = check_xlsx_formulas(source_file=self.a, receiver_file=self.b)
        self.assertEqual("UNKNOWN", r["status"])
        self.assertIn("EXTERNAL_FORMULA_DEPENDENCY",
                      [x["code"] for x in r["unknowns"]])

    def test_missing_receiver_file_is_unknown(self):
        self.a.write_bytes(workbook())
        r = check_xlsx_formulas(source_file=self.a, receiver_file=self.b)
        self.assertEqual("FORMULA_BYTES_UNOBSERVABLE", r["code"])

    def test_unused_approval_must_not_mask_unmodified_formula(self):
        r = self.run_review(policy={"Data!C2": ("SUM(A2:A3)", "SUM(A2:A4)")})
        self.assertEqual("ALERT", r["status"])
        self.assertIn("FORMULA_CHANGE_LOG_MISMATCH",
                      [x["code"] for x in r["alerts"]])


if __name__ == "__main__":
    unittest.main()
