"""Versioned, ordered DOCX body text observation (paragraphs + simple tables).

This is a new representation, not a replacement for the v1 paragraph index
hash. It preserves paragraph/table order, table row/cell shape and text only.
It does not verify formatting, visual layout, hyperlinks, headers or custody.
"""
import hashlib
import json
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from .docx_structure import (
    W, MAX_ZIP_BYTES, MAX_TOTAL_BYTES, MAX_MEMBERS, _paragraph_text,
)
from .docx_table_integrity import _table_cells, MAX_CELLS

DOCX_ORDERED_EXTRACTOR_ID = "tdp-docx-body-ordered-text-v1"
MAX_BODY_ELEMENTS = 20000


def observe_docx_body(path):
    """Return a bounded canonical digest of ordered simple body content.

    A failure raises ValueError so the caller abstains. No payload text is
    returned, only the structural digest and bounded counts.
    """
    p = Path(path)
    if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_ZIP_BYTES:
        raise ValueError("DOCX path unavailable or exceeds limit")
    with zipfile.ZipFile(p) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        if (len(entries) > MAX_MEMBERS or len(set(names)) != len(names)
                or sum(e.file_size for e in entries) > MAX_TOTAL_BYTES
                or any(e.flag_bits & 1 or e.filename.startswith("/")
                       or "\\" in e.filename or ".." in e.filename.split("/")
                       for e in entries)
                or not {"[Content_Types].xml", "_rels/.rels",
                        "word/document.xml"}.issubset(names)
                or archive.testzip() is not None):
            raise ValueError("Unsafe or incomplete DOCX package")
        root = ET.fromstring(archive.read("word/document.xml"))
    if root.tag != W + "document":
        raise ValueError("Unsupported DOCX root")
    body = root.find(W + "body")
    if body is None:
        raise ValueError("DOCX body unavailable")
    if len(body) > MAX_BODY_ELEMENTS:
        raise ValueError("DOCX body element limit")
    # Existing table parser already guards merged cells, nested elements,
    # field/tracked-change markup and XML/ZIP resource bounds.
    cells = _table_cells(p)
    if len(cells) > MAX_CELLS:
        raise ValueError("DOCX cell limit")
    ordered = []
    table_index = 0
    paragraphs = 0
    section_seen = False
    for item in body:
        if item.tag == W + "sectPr":
            if section_seen or item is not body[-1]:
                raise ValueError("Unsupported DOCX section ordering")
            section_seen = True
            continue
        if section_seen:
            raise ValueError("Document content after section declaration")
        if item.tag == W + "p":
            ordered.append(["paragraph", _paragraph_text(item)])
            paragraphs += 1
        elif item.tag == W + "tbl":
            if any(child.tag not in (W + "tblPr", W + "tblGrid",
                                     W + "tr") for child in item):
                raise ValueError("Unsupported DOCX table structure")
            rows = []
            for row_index, row in enumerate(x for x in item if x.tag == W + "tr"):
                if any(x.tag not in (W + "trPr", W + "tc") for x in row):
                    raise ValueError("Unsupported DOCX table row")
                values = []
                for cell_index, _cell in enumerate(x for x in row if x.tag == W + "tc"):
                    key = f"table:{table_index}/row:{row_index}/cell:{cell_index}"
                    if key not in cells:
                        raise ValueError("DOCX table-cell mapping mismatch")
                    values.append(cells[key])
                rows.append(values)
            ordered.append(["table", rows])
            table_index += 1
        else:
            raise ValueError("Unsupported DOCX body content")
    representation = json.dumps(
        ["TDP-DOCX-BODY-ORDERED-TEXT-V1", ordered],
        ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return {"sha256": hashlib.sha256(representation).hexdigest(),
            "body_items": len(ordered), "paragraphs": paragraphs,
            "tables": table_index, "cells": len(cells)}


def compare_docx_bodies(*, source_file, receiver_file,
                        require_exact_body=True):
    """Compare local ordered body observations without proving remote custody.

    If exact body fidelity was not required, a detected change cannot
    automatically be called unauthorized. A separately verified policy
    must adjudicate the transformation.
    """
    try:
        a = observe_docx_body(source_file)
        b = observe_docx_body(receiver_file)
    except (OSError, ValueError, zipfile.BadZipFile, ET.ParseError,
            OverflowError, RuntimeError, MemoryError, EOFError):
        return {"status": "UNKNOWN", "code": "DOCX_ORDERED_BODY_UNOBSERVABLE",
                "full_document_fidelity_proven": False}
    result = {"sender": a, "receiver": b,
              "extractor_id": DOCX_ORDERED_EXTRACTOR_ID,
              "full_document_fidelity_proven": False}
    if a["sha256"] == b["sha256"]:
        return dict(result, status="PASS_SCOPED",
                    code="DOCX_ORDERED_BODY_MATCH")
    if require_exact_body:
        return dict(result, status="ALERT",
                    code="DOCX_ORDERED_BODY_CHANGED")
    return dict(result, status="UNKNOWN",
                code="DOCX_ORDERED_BODY_CHANGE_REQUIRES_POLICY")
