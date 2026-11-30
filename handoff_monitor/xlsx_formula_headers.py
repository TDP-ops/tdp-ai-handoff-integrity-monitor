"""Observe formula-based XLSX headers without treating cached values as truth.

Only first-row formula presence and cached-value metadata are inspected.
Formula expressions are compared by the existing xlsx_formula_integrity module.
No formula execution, cache validation, or remote receipt is implied.
"""
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from .xlsx_structure import SS, xlsx_sheet_names, _column_number


def _formula_headers(path, sheet_name):
    parts = xlsx_sheet_names(path, include_parts=True)
    if sheet_name not in parts:
        return None
    with zipfile.ZipFile(path) as archive:
        root = ET.fromstring(archive.read(parts[sheet_name]))
    if root.tag != SS + "worksheet":
        raise ValueError("Unsupported worksheet namespace")
    data = root.find(SS + "sheetData")
    if data is None:
        raise ValueError("Missing sheet data")
    first = next((r for r in data if r.tag == SS + "row"
                  and r.get("r") == "1"), None)
    if first is None:
        raise ValueError("Missing header row")
    used, observed = set(), {}
    for cell in first:
        if cell.tag != SS + "c":
            raise ValueError("Unsupported header cell")
        ref = cell.get("r", "")
        col = _column_number(ref)
        if col in used:
            raise ValueError("Duplicate header cell address")
        used.add(col)
        formula = cell.find(SS + "f")
        if formula is None:
            continue
        cache = cell.find(SS + "v")
        cached = cache.text if cache is not None else None
        observed[ref] = {
            "cached_value_present": cached is not None,
            "cached_error": cached if cell.get("t") == "e" else None,
            "formula_present": True,
        }
    return observed


def review_formula_headers(*, source_file, receiver_file, sheet_name,
                           formula_result=None):
    """Separate preserved formula from unverified calculated header label."""
    try:
        before = _formula_headers(source_file, sheet_name)
        after = _formula_headers(receiver_file, sheet_name)
    except (OSError, ValueError, ET.ParseError, zipfile.BadZipFile,
            RuntimeError, OverflowError, MemoryError):
        return {"status": "UNKNOWN", "code": "FORMULA_HEADER_OBSERVATION_UNAVAILABLE"}
    if before is None or after is None:
        return {"status": "UNKNOWN", "code": "FORMULA_HEADER_SHEET_UNOBSERVABLE"}
    cells = sorted(set(before) | set(after))
    if not cells:
        return {"status": "PASS_SCOPED", "code": "NO_FORMULA_HEADERS_OBSERVED",
                "calculated_header_labels_verified": False}
    errors = [(role, cell, value["cached_error"])
              for role, mapping in (("sender", before), ("receiver", after))
              for cell, value in mapping.items()
              if value["cached_error"] is not None]
    # Formula checker decides whether an observed cached error is supported,
    # and whether changed formula text was authorized. Do not overrule it.
    formula_status = (formula_result or {}).get("status", "UNKNOWN")
    if formula_status == "ALERT":
        return {"status": "ALERT", "code": "FORMULA_HEADER_FORMULA_ALERT",
                "formula_cells": cells, "formula_integrity_status": formula_status,
                "calculated_header_labels_verified": False}
    return {
        "status": "UNKNOWN",
        "code": "FORMULA_HEADER_VALUE_UNVERIFIED",
        "formula_cells": cells,
        "formula_integrity_status": formula_status,
        "cached_values_present": all(
            entry["cached_value_present"]
            for mapping in (before, after) for entry in mapping.values()),
        "cached_error_observations": len(errors),
        "calculated_header_labels_verified": False,
    }
