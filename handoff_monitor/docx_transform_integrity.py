"""Scoped DOCX text-node replacement comparison on captured bytes."""
import io
import zipfile
from xml.etree import ElementTree as ET
from .docx_structure import W, MAX_ZIP_BYTES, MAX_TOTAL_BYTES, MAX_MEMBERS


def _observe(raw):
    if len(raw) > MAX_ZIP_BYTES:
        raise ValueError("Oversized DOCX")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        names = [e.filename for e in entries]
        if (len(entries) > MAX_MEMBERS or len(set(names)) != len(names)
                or sum(e.file_size for e in entries) > MAX_TOTAL_BYTES
                or any(e.flag_bits & 1 or e.filename.startswith("/")
                       or "\\" in e.filename or ".." in e.filename.split("/")
                       for e in entries)
                or not {"[Content_Types].xml", "_rels/.rels",
                        "word/document.xml"}.issubset(names)):
            raise ValueError("Unsupported DOCX package")
        fixed = {name: archive.read(name) for name in names}
    root = ET.fromstring(fixed["word/document.xml"])
    body = root.find(W + "body")
    if root.tag != W + "document" or body is None:
        raise ValueError("Unsupported document")
    values = {}
    def paragraph(p, prefix):
        for i, run in enumerate(p):
            if run.tag != W + "r":
                continue
            for j, node in enumerate(run):
                if node.tag == W + "t" and not len(node):
                    key = f"{prefix}/run:{i}/text:{j}"
                    values[key] = node.text or ""
                    node.text = "__OBSERVED_TEXT__"
    for i, item in enumerate(body):
        if item.tag == W + "p":
            paragraph(item, f"body:{i}")
        elif item.tag == W + "tbl":
            for j, row in enumerate(item):
                if row.tag != W + "tr":
                    continue
                for k, cell in enumerate(row):
                    if cell.tag != W + "tc":
                        continue
                    for n, p in enumerate(cell):
                        if p.tag == W + "p":
                            paragraph(p, f"body:{i}/row:{j}/cell:{k}/paragraph:{n}")
    fixed["word/document.xml"] = ET.tostring(root)
    return fixed, values


def compare_docx_replacements(*, before, after, required, permitted, replacements):
    """Replace exact text nodes at original XML child positions.

    Other package parts must be byte-identical; remaining document XML
    must be structurally identical. No rendering equivalence is claimed.
    """
    try:
        fixed, left = _observe(before)
        other, right = _observe(after)
    except (ValueError, ET.ParseError, zipfile.BadZipFile, RuntimeError, EOFError):
        return {"status": "UNKNOWN", "code": "DOCX_CONTENT_NOT_COMPARABLE"}
    required, permitted = set(required), set(permitted)
    allowed = required | permitted
    if set(replacements) != allowed or any(
            not isinstance(v, str) for v in replacements.values()):
        return {"status": "UNKNOWN", "code": "DOCX_EXPECTED_VALUES_UNAVAILABLE"}
    if fixed != other or left.keys() != right.keys():
        return {"status": "ALERT", "code": "DOCX_OTHER_PACKAGE_CONTENT_CHANGED"}
    changed = {k for k in left if left[k] != right[k]}
    missing = required - changed
    unauthorized = changed - allowed
    incorrect = {k for k in changed & allowed if right[k] != replacements[k]}
    return {"status": "ALERT" if missing or unauthorized or incorrect else "PASS_SCOPED",
            "code": "DOCX_REPLACEMENT_COMPARISON",
            "missing_required": sorted(missing), "unauthorized": sorted(unauthorized),
            "incorrect": sorted(incorrect), "scope": "body_text_nodes_and_package_parts"}
