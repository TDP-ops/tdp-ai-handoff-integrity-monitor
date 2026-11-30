"""Optional bounded PDF fallback: strict pypdf observations, no OCR or AI.

The legacy classic-xref extractor is unchanged. Pypdf handles xref streams
and filtered page content. Positive findings prove only local scoped syntax
and decoded page-stream identity; not visual equivalence or remote custody.
"""
import hashlib
import io
import re
import zlib
from pathlib import Path

MAX_PDF_BYTES = 8 * 1024 * 1024
MAX_PAGES = 1000
MAX_DECODED_PAGE = 8 * 1024 * 1024
MAX_DECODED_TOTAL = 24 * 1024 * 1024


def _report(status, code, **details):
    return {"status": status, "code": code, "stage": "pdf_structure",
            "full_file_fidelity_proven": False, **details}


def _load_pdf_bytes(path):
    try:
        p = Path(path)
        if p.is_symlink() or not p.is_file():
            return None, _report("UNKNOWN", "PDF_FILE_NOT_OBSERVABLE")
        if p.stat().st_size > MAX_PDF_BYTES:
            return None, _report("UNKNOWN", "PDF_FILE_EXCEEDS_LIMIT")
        return p.read_bytes(), None
    except (OSError, TypeError, ValueError):
        return None, _report("UNKNOWN", "PDF_FILE_NOT_OBSERVABLE")


def _provable_classic_defect(raw):
    """Only classify a bad classic-xref target or demonstrably false Count.

    Do not call an xref stream malformed merely because it is not 'xref'.
    """
    from .pdf_structure import pdf_page_count
    marker = re.search(rb"startxref\s+(\d+)\s+%%EOF\s*\Z", raw)
    if not marker:
        return None
    pos = int(marker.group(1))
    if pos >= len(raw):
        return "PDF_XREF_TARGET_INVALID"
    if raw[pos:pos + 4] != b"xref":
        if re.match(rb"\d+\s+\d+\s+obj\b", raw[pos:pos + 50]):
            return None  # xref stream or non-classic object: optional parser
        return "PDF_XREF_TARGET_INVALID"
    # Check /Count only if the existing strict classic parser can prove it.
    try:
        pdf_page_count_from_bytes(raw)
    except ValueError as err:
        if "PDF page count declaration inconsistent" in str(err):
            return "PDF_PAGE_COUNT_INCONSISTENT"
    return None


def pdf_page_count_from_bytes(raw):
    """Use existing parser without touching user files or changing its rules."""
    from .pdf_structure import _objects, _one_reference, REF_RE
    objects, root = _objects(raw)
    catalog = objects.get(root)
    if catalog is None or not re.search(rb"/Type\s*/Catalog\b", catalog):
        raise ValueError("Unsupported PDF catalog")
    root_page = _one_reference(catalog, b"Pages")
    used = set()

    def visit(ref):
        if ref in used or ref not in objects:
            raise ValueError("Missing or cyclic page")
        used.add(ref)
        part = objects[ref]
        if re.search(rb"/Type\s*/Page\b", part):
            return 1
        if not re.search(rb"/Type\s*/Pages\b", part):
            raise ValueError("Unsupported page-tree object")
        kids = re.search(rb"/Kids\s*\[([^\]]*)\]", part)
        count = re.search(rb"/Count\s+(\d+)\b", part)
        if not kids or not count:
            raise ValueError("Unsupported page-tree shape")
        refs = REF_RE.findall(kids.group(1))
        if not refs or REF_RE.sub(b"", kids.group(1)).strip():
            raise ValueError("Malformed PDF kids")
        measured = sum(visit(tuple(map(int, x))) for x in refs)
        if measured != int(count.group(1)):
            raise ValueError("PDF page count declaration inconsistent")
        return measured
    return visit(root_page)


def observe_pdf_pages(path):
    raw, problem = _load_pdf_bytes(path)
    if problem:
        return problem
    if not raw.startswith(b"%PDF-"):
        return _report("UNKNOWN", "NOT_OBSERVED_AS_PDF")
    defect = _provable_classic_defect(raw)
    if defect:
        return _report("ALERT", defect)
    try:
        from pypdf import PdfReader
    except ImportError:
        return _report("UNKNOWN", "PDF_FALLBACK_DEPENDENCY_MISSING")
    try:
        pdf = PdfReader(io.BytesIO(raw), strict=True)
        if pdf.is_encrypted:
            return _report("UNKNOWN", "PDF_ENCRYPTED_UNSUPPORTED")
        pages = pdf.pages
        count = len(pages)
        if count < 1 or count > MAX_PAGES:
            return _report("UNKNOWN", "PDF_PAGE_COUNT_OUT_OF_SCOPE")
        hashes = []
        total = 0
        for index in range(count):
            page = pages[index]
            # get_contents() returns an already-decoded ContentStream in
            # pypdf 5.9.0. Inspect the original PDF stream instead: its
            # compressed bytes and /Filter declaration must be checked first.
            try:
                raw_content = page.raw_get("/Contents")
            except KeyError:
                raw_content = None
            if raw_content is None:
                data = b""
            else:
                stream_object = raw_content.get_object()
                # Arrays/multiple page streams need an explicit separately
                # versioned representation; do not claim scoped fidelity.
                if not hasattr(stream_object, "get_data"):
                    return _report("UNKNOWN", "PDF_CONTENT_LAYOUT_UNSUPPORTED")
                filter_name = stream_object.get("/Filter")
                if filter_name is None:
                    data = stream_object.get_data()
                elif str(filter_name) == "/FlateDecode":
                    encoded = getattr(stream_object, "_data", None)
                    if not isinstance(encoded, bytes):
                        return _report("UNKNOWN", "PDF_ENCODED_STREAM_UNOBSERVABLE")
                    try:
                        decoder = zlib.decompressobj()
                        data = decoder.decompress(encoded, MAX_DECODED_PAGE + 1)
                        if len(data) > MAX_DECODED_PAGE:
                            return _report("UNKNOWN", "PDF_DECODED_CONTENT_EXCEEDS_LIMIT")
                        if (not decoder.eof or decoder.unused_data
                                or decoder.unconsumed_tail or decoder.flush()):
                            return _report("UNKNOWN", "PDF_FLATE_STREAM_UNVERIFIABLE")
                    except zlib.error:
                        return _report("ALERT", "PDF_FLATE_STREAM_INVALID")
                    if data != stream_object.get_data():
                        return _report("UNKNOWN", "PDF_FLATE_DECODER_DISAGREEMENT")
                else:
                    return _report("UNKNOWN", "PDF_FILTER_UNSUPPORTED")
                if not isinstance(data, bytes):
                    return _report("UNKNOWN", "PDF_CONTENT_NOT_COMPARABLE")
            total += len(data)
            if len(data) > MAX_DECODED_PAGE or total > MAX_DECODED_TOTAL:
                return _report("UNKNOWN", "PDF_DECODED_CONTENT_EXCEEDS_LIMIT")
            # Stream-byte identity (not display/semantic identity).
            hashes.append(hashlib.sha256(data).hexdigest())
        return _report("PASS_SCOPED", "PDF_DECODED_PAGES_OBSERVED",
                       page_count=count, decoded_page_sha256=hashes)
    except (ValueError, TypeError, KeyError, IndexError, RecursionError,
            OverflowError, MemoryError, OSError, RuntimeError,
            AssertionError, ZeroDivisionError):
        return _report("UNKNOWN", "PDF_FALLBACK_UNVERIFIABLE")
    except Exception:
        # pypdf may raise parser-specific errors across pinned versions.
        # No unknown parse failure may create an ALERT or PASS.
        return _report("UNKNOWN", "PDF_FALLBACK_UNVERIFIABLE")


def compare_pdf_observations(source_file, receiver_file):
    a, b = observe_pdf_pages(source_file), observe_pdf_pages(receiver_file)
    result = {"sender": a, "receiver": b}
    if a["status"] == "ALERT" or b["status"] == "ALERT":
        return dict(result, status="ALERT", code="PDF_FORMAT_DEFECT_OBSERVED")
    if a["status"] != "PASS_SCOPED" or b["status"] != "PASS_SCOPED":
        return dict(result, status="UNKNOWN", code="PDF_COMPARISON_UNVERIFIABLE")
    if a["page_count"] != b["page_count"]:
        return dict(result, status="ALERT", code="PDF_PAGE_COUNT_CHANGED")
    if a["decoded_page_sha256"] != b["decoded_page_sha256"]:
        return dict(result, status="ALERT", code="PDF_DECODED_PAGE_CONTENT_CHANGED")
    return dict(result, status="PASS_SCOPED", code="PDF_DECODED_PAGES_MATCH",
                full_document_fidelity_proven=False)
