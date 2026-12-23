import io
import unittest
import zipfile

from handoff_monitor.docx_transform_integrity import compare_docx_replacements

A = "body:0/run:0/text:0"
B = "body:1/row:0/cell:0/paragraph:0/run:0/text:0"


def document(a="old", b="cell", style="fixed"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("_rels/.rels", "<Relationships/>")
        archive.writestr("word/styles.xml", style)
        archive.writestr("word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body>'
            f'<w:p><w:r><w:t>{a}</w:t></w:r></w:p>'
            '<w:tbl><w:tr><w:tc>'
            f'<w:p><w:r><w:t>{b}</w:t></w:r></w:p>'
            '</w:tc></w:tr></w:tbl></w:body></w:document>')
    return buffer.getvalue()


class DOCXTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, permitted=(), replacements=None):
        return compare_docx_replacements(
            before=document(), after=after, required=(A,),
            permitted=permitted, replacements=replacements or {A:"new"})

    def test_exact_replacement(self):
        self.assertEqual("PASS_SCOPED", self.compare(document(a="new"))["status"])

    def test_missing_and_incorrect(self):
        self.assertEqual([A], self.compare(document())["missing_required"])
        self.assertEqual([A], self.compare(document(a="wrong"))["incorrect"])

    def test_table_replacement(self):
        after = document(a="new", b="updated")
        self.assertEqual([B], self.compare(after)["unauthorized"])
        self.assertEqual("PASS_SCOPED", self.compare(
            after, permitted=(B,), replacements={A:"new", B:"updated"})["status"])

    def test_other_package_content(self):
        self.assertEqual("ALERT", self.compare(
            document(a="new", style="changed"))["status"])

    def test_invalid_document(self):
        self.assertEqual("UNKNOWN", self.compare(b"invalid")["status"])
