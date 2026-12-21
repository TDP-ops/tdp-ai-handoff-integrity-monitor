import io
import unittest
import zipfile

from handoff_monitor.xlsx_transform_integrity import compare_xlsx_replacements


PART = "xl/worksheets/sheet1.xml"
A = PART + "!A1"
B = PART + "!B1"


def workbook(a="1", b="2", formula="A1+B1", metadata="fixed"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("xl/workbook.xml", metadata)
        archive.writestr(PART,
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1">'
            f'<c r="A1"><v>{a}</v></c><c r="B1"><v>{b}</v></c>'
            f'<c r="C1"><f>{formula}</f><v>3</v></c>'
            '</row></sheetData></worksheet>')
    return buffer.getvalue()


class XLSXTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, permitted=(), replacements=None):
        return compare_xlsx_replacements(
            before=workbook(), after=after, required=(A,),
            permitted=permitted, replacements=replacements or {A: ["n", "4"]})

    def test_exact_replacement(self):
        self.assertEqual("PASS_SCOPED", self.compare(workbook(a="4"))["status"])

    def test_missing_and_incorrect(self):
        self.assertEqual([A], self.compare(workbook())["missing_required"])
        self.assertEqual([A], self.compare(workbook(a="5"))["incorrect"])

    def test_unauthorized_and_optional(self):
        after = workbook(a="4", b="6")
        self.assertEqual([B], self.compare(after)["unauthorized"])
        self.assertEqual("PASS_SCOPED", self.compare(
            after, permitted=(B,), replacements={A:["n","4"], B:["n","6"]})["status"])

    def test_other_package_content(self):
        for after in (workbook(a="4", formula="A1-B1"),
                      workbook(a="4", metadata="changed")):
            self.assertEqual("ALERT", self.compare(after)["status"])

    def test_invalid_archive(self):
        self.assertEqual("UNKNOWN", self.compare(b"invalid")["status"])

    def test_authorized_formula(self):
        key = PART + "!C1"
        result = compare_xlsx_replacements(
            before=workbook(), after=workbook(formula="A1-B1"),
            required=(key,), permitted=(), replacements={key:["formula","A1-B1"]})
        self.assertEqual("PASS_SCOPED", result["status"])

    def test_shared_string_reference(self):
        def shared(index):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("xl/sharedStrings.xml",
                    '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                    '<si><t>old</t></si><si><t>new</t></si></sst>')
                archive.writestr(PART,
                    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                    '<sheetData><row r="1"><c r="A1" t="s">'
                    f'<v>{index}</v></c></row></sheetData></worksheet>')
            return buffer.getvalue()
        for index, status in ((1, "PASS_SCOPED"), (0, "ALERT"), (2, "UNKNOWN")):
            result = compare_xlsx_replacements(
                before=shared(0), after=shared(index), required=(A,),
                permitted=(), replacements={A:["s","new"]})
            self.assertEqual(status, result["status"])
