import hashlib
import unittest

from handoff_monitor.pdf_transform_integrity import compare_pdf_replacements

A = "object:4:0"
B = "object:5:0"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pdf(a=b"0 0 m 10 10 l S", b=b"0 0 m 20 20 l S", width=100):
    def stream(data):
        return b"<< /Length %d >>\nstream\n" % len(data) + data + b"\nendstream"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d 100] /Contents 4 0 R >>" % width,
        stream(a), stream(b),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 5 0 R >>",
    ]
    raw = b"%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(raw))
        raw += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
    xref = len(raw)
    raw += b"xref\n0 7\n0000000000 65535 f \n"
    for offset in offsets:
        raw += b"%010d 00000 n \n" % offset
    return raw + b"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref


NEW = b"0 0 m 30 30 l S"
OTHER = b"0 0 m 40 40 l S"


class PDFTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, permitted=(), replacements=None):
        return compare_pdf_replacements(
            before=pdf(), after=after, required=(A,), permitted=permitted,
            replacements=replacements or {A:digest(NEW)})

    def test_exact_replacement(self):
        self.assertEqual("PASS_SCOPED", self.compare(pdf(a=NEW))["status"])

    def test_missing_and_incorrect(self):
        self.assertEqual([A], self.compare(pdf())["missing_required"])
        self.assertEqual([A], self.compare(pdf(a=OTHER))["incorrect"])

    def test_optional_and_unauthorized(self):
        after = pdf(a=NEW, b=OTHER)
        self.assertEqual([B], self.compare(after)["unauthorized"])
        self.assertEqual("PASS_SCOPED", self.compare(
            after, permitted=(B,), replacements={A:digest(NEW), B:digest(OTHER)})["status"])

    def test_other_object_changed(self):
        self.assertEqual("ALERT", self.compare(pdf(a=NEW, width=200))["status"])

    def test_invalid_pdf(self):
        self.assertEqual("UNKNOWN", self.compare(b"invalid")["status"])
