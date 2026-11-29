"""Scoped DOCX table-cell integrity comparison; no Word rendering or repair.

Only simple OOXML body tables (w:tbl/w:tr/w:tc/w:p/w:r/w:t) are
interpreted. Merged/nested/field/tracked-change content is not guessed.
This module verifies local observed cells, never remote custody.
"""
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from .docx_structure import W, MAX_ZIP_BYTES, MAX_TOTAL_BYTES, MAX_MEMBERS

MAX_CELLS = 20000
MAX_CELL_CHARS = 50000


def _table_cells(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_ZIP_BYTES:
        raise ValueError("DOCX file unavailable, unsafe or too large")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        if (len(entries) > MAX_MEMBERS or len(set(names)) != len(names)
                or sum(entry.file_size for entry in entries) > MAX_TOTAL_BYTES
                or any(e.flag_bits & 1 or e.filename.startswith("/")
                       or "\\" in e.filename or ".." in e.filename.split("/")
                       for e in entries)
                or not {"[Content_Types].xml", "_rels/.rels",
                        "word/document.xml"}.issubset(names)
                or archive.testzip() is not None):
            raise ValueError("Invalid or unsupported DOCX package")
        root = ET.fromstring(archive.read("word/document.xml"))
    if root.tag != W + "document":
        raise ValueError("Unsupported document namespace")
    body = root.find(W + "body")
    if body is None:
        raise ValueError("Missing Word body")
    cells = {}
    table_index = 0
    for element in body:
        if element.tag != W + "tbl":
            continue
        rows = [item for item in element if item.tag == W + "tr"]
        if any(item.tag not in (W + "tblPr", W + "tblGrid", W + "tr")
               for item in element):
            raise ValueError("Unsupported table children")
        for row_index, row in enumerate(rows):
            if any(item.tag not in (W + "trPr", W + "tc") for item in row):
                raise ValueError("Unsupported table row")
            columns = [item for item in row if item.tag == W + "tc"]
            for column_index, cell in enumerate(columns):
                if len(cells) >= MAX_CELLS:
                    raise ValueError("Too many cells")
                key = f"table:{table_index}/row:{row_index}/cell:{column_index}"
                text = []
                for paragraph in cell:
                    if paragraph.tag == W + "tcPr":
                        if (paragraph.find(W + "gridSpan") is not None
                                or paragraph.find(W + "vMerge") is not None
                                or paragraph.find(W + "hMerge") is not None):
                            raise ValueError("Merged cell cannot be mapped safely")
                        continue
                    if paragraph.tag != W + "p":
                        raise ValueError("Unsupported nested table or cell content")
                    fragments = []
                    for run in paragraph:
                        if run.tag == W + "pPr":
                            continue
                        if run.tag != W + "r":
                            raise ValueError("Unsupported text structure or tracked changes")
                        for node in run:
                            if node.tag == W + "rPr":
                                continue
                            if node.tag != W + "t":
                                raise ValueError("Unsupported field, break or run content")
                            fragments.append(node.text or "")
                    text.append("".join(fragments))
                value = "\n".join(text)
                if len(value) > MAX_CELL_CHARS:
                    raise ValueError("Cell text exceeds bound")
                cells[key] = value
        table_index += 1
    return cells


def review_docx_tables(*, source_file, result_file, authorized, change_log,
                       allowed_changes):
    """Review verified, reasoned cell edits with verifier-owned exact allowlist.

    allowed_changes: {cell_id: (old_text_or_None, new_text_or_None)}.
    change_log: [{"item": cell_id, "reason": nonempty explanation}].
    Missing cells have None; empty cells contain the empty string.
    """
    if not isinstance(allowed_changes, dict) or not isinstance(change_log, list):
        return {"status": "UNKNOWN", "code": "TABLE_CHANGE_SCOPE_UNAVAILABLE"}
    if any(not isinstance(k, str) or not k
           or not isinstance(v, (tuple, list)) or len(v) != 2
           or any(x is not None and not isinstance(x, str) for x in v)
           for k, v in allowed_changes.items()):
        return {"status": "ALERT", "code": "INVALID_TABLE_CHANGE_POLICY"}
    try:
        before, after = _table_cells(source_file), _table_cells(result_file)
    except (OSError, ValueError, RuntimeError, OverflowError, MemoryError,
            zipfile.BadZipFile, ET.ParseError):
        return {"status": "UNKNOWN", "code": "DOCX_TABLE_STRUCTURE_UNOBSERVABLE"}
    keys = sorted(set(before) | set(after))
    changed = {k: (before.get(k), after.get(k))
               for k in keys if before.get(k) != after.get(k)}
    records = {}
    for item in change_log:
        if (not isinstance(item, dict) or set(item) != {"item", "reason"}
                or not isinstance(item["item"], str) or not item["item"]
                or not isinstance(item["reason"], str) or not item["reason"].strip()
                or len(item["reason"]) > 1000 or item["item"] in records):
            return {"status": "ALERT", "code": "TABLE_CHANGE_LOG_INVALID"}
        records[item["item"]] = item["reason"]
    if set(records) != set(changed):
        return {"status": "ALERT", "code": "TABLE_CHANGE_LOG_MISMATCH",
                "unexplained": sorted(set(changed) - set(records)),
                "unobserved": sorted(set(records) - set(changed))}
    if not changed:
        return {"status": "PASS_SCOPED", "code": "DOCX_TABLE_CELLS_UNCHANGED",
                "changed": [], "full_document_fidelity_proven": False}
    if not isinstance(authorized, dict) or authorized.get("status") != "VERIFIED_POLICY_GRANT":
        return {"status": ("ALERT" if isinstance(authorized, dict)
                           and authorized.get("status") == "ALERT" else "UNKNOWN"),
                "code": "TABLE_CHANGE_AUTHORIZATION_UNVERIFIED"}
    unauthorized = [k for k, pair in changed.items()
                    if k not in allowed_changes or tuple(allowed_changes[k]) != pair]
    if unauthorized:
        return {"status": "ALERT", "code": "DOCX_TABLE_CHANGE_NOT_AUTHORIZED",
                "cells": unauthorized}
    if set(allowed_changes) != set(changed):
        return {"status": "ALERT", "code": "TABLE_CHANGE_POLICY_MISMATCH",
                "cells": sorted(set(allowed_changes) - set(changed))}
    return {"status": "PASS_SCOPED", "code": "DOCX_TABLE_CHANGES_AUTHORIZED",
            "changed": sorted(changed),
            "scope": "observed_simple_table_cell_text_only",
            "full_document_fidelity_proven": False}
