"""Bounded XLSX formula integrity: compare OOXML formulas, never calculate.

Verifies the stored expression and cached error cells from observed files.
It cannot prove calculated results are current. Shared/array formulas and
external workbook links are reported as unsupported dependencies, not errors.
No third-party runtime dependency or formula execution is introduced.
"""
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from .xlsx_structure import xlsx_sheet_names, SS

MAX_FORMULAS = 20000
CELL_REF = re.compile(r"[A-Z]{1,3}[1-9][0-9]{0,6}\Z", re.ASCII)
ERRORS = frozenset((
    "#NULL!", "#DIV/0!", "#VALUE!", "#REF!", "#NAME?", "#NUM!",
    "#N/A", "#SPILL!", "#CALC!", "#GETTING_DATA", "#FIELD!",
    "#BLOCKED!", "#UNKNOWN!", "#CONNECT!", "#BUSY!", "#PYTHON!",
))
EXPLICIT_REF_ERROR = re.compile(r"#REF!", re.I)


def _observations(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Symlink not supported")
    sheets = xlsx_sheet_names(path, include_parts=True)
    found = {}
    with zipfile.ZipFile(path) as archive:
        for sheet, part in sorted(sheets.items()):
            root = ET.fromstring(archive.read(part))
            if root.tag != SS + "worksheet":
                raise ValueError("Unsupported worksheet")
            data = root.find(SS + "sheetData")
            if data is None:
                raise ValueError("Worksheet without sheetData")
            for row in data:
                if row.tag != SS + "row":
                    continue
                for cell in row:
                    if cell.tag != SS + "c":
                        continue
                    addr = cell.get("r")
                    if not addr or not CELL_REF.fullmatch(addr):
                        raise ValueError("Unsupported or absent cell coordinate")
                    key = sheet + "!" + addr
                    if key in found:
                        raise ValueError("Duplicate cell coordinate")
                    f = cell.find(SS + "f")
                    v = cell.find(SS + "v")
                    raw_formula = (f.text or "") if f is not None else None
                    cached = (v.text or "") if v is not None else None
                    if f is None and cell.get("t") != "e":
                        continue
                    if len(found) >= MAX_FORMULAS:
                        raise ValueError("Formula observation limit exceeded")
                    if raw_formula is not None and len(raw_formula) > 8192:
                        raise ValueError("Formula too long")
                    # Shared/array formula ranges require a resolver and
                    # are never silently assumed equivalent to plain text.
                    unsupported = (f is not None and (
                        f.get("t") in ("shared", "array", "dataTable")
                        or bool(f.attrib)))
                    external = raw_formula is not None and (
                        "[" in raw_formula or "]" in raw_formula)
                    # Do not interpret #REF! occurring inside quoted string literals.
                    outside_strings = re.sub(r'"(?:[^"]|"")*"', '""',
                                             raw_formula or "")
                    broken_ref = bool(EXPLICIT_REF_ERROR.search(outside_strings))
                    error = cached if cell.get("t") == "e" else None
                    found[key] = {
                        "formula": raw_formula,
                        "cached_error": error,
                        "unsupported": bool(unsupported),
                        "external": bool(external),
                        "broken_ref": broken_ref,
                    }
    return found


def check_xlsx_formulas(*, source_file, receiver_file,
                        allowed_formula_changes=None):
    """Check actual formula changes and observed Excel error codes.

    allowed_formula_changes is a verifier-controlled mapping from sheet!cell
    to (old_formula, new_formula) tuples. Never source it from B's own claim.
    """
    if allowed_formula_changes is None:
        allowed_formula_changes = {}
    if not isinstance(allowed_formula_changes, dict):
        return {"status": "UNKNOWN", "code": "FORMULA_POLICY_UNAVAILABLE"}
    if any(not isinstance(k, str) or
           not isinstance(v, (tuple, list)) or len(v) != 2 or
           any(x is not None and not isinstance(x, str) for x in v)
           for k, v in allowed_formula_changes.items()):
        return {"status": "ALERT", "code": "INVALID_FORMULA_POLICY"}
    try:
        before, after = _observations(source_file), _observations(receiver_file)
    except (OSError, ValueError, ET.ParseError, zipfile.BadZipFile,
            RuntimeError, OverflowError, MemoryError):
        return {"status": "UNKNOWN", "code": "FORMULA_BYTES_UNOBSERVABLE"}
    alerts, unknowns = [], []
    for key in sorted(set(before) | set(after)):
        src = before.get(key)
        dst = after.get(key)
        old = src["formula"] if src else None
        new = dst["formula"] if dst else None
        if old != new and (old is not None or new is not None):
            approved = allowed_formula_changes.get(key)
            if approved is None or tuple(approved) != (old, new):
                alerts.append({"cell": key, "code": "FORMULA_CHANGED_UNAUTHORIZED",
                               "before": old, "after": new})
        for role, observation in (("sender", src), ("receiver", dst)):
            if observation is None:
                continue
            err = observation["cached_error"]
            if err is not None:
                if err in ERRORS:
                    alerts.append({"cell": key, "code": "EXCEL_ERROR_OBSERVED",
                                   "excel_error": err, "role": role})
                else:
                    unknowns.append({"cell": key, "code": "EXCEL_ERROR_CODE_UNSUPPORTED",
                                     "role": role})
            if observation["broken_ref"]:
                alerts.append({"cell": key, "code": "EXPLICIT_BROKEN_REFERENCE",
                               "role": role})
            if observation["external"]:
                unknowns.append({"cell": key, "code": "EXTERNAL_FORMULA_DEPENDENCY",
                                 "role": role})
            if observation["unsupported"]:
                unknowns.append({"cell": key, "code": "FORMULA_TYPE_UNSUPPORTED",
                                 "role": role})
    unused = set(allowed_formula_changes) - {
        key for key in set(before) | set(after)
        if (before.get(key) or {}).get("formula")
        != (after.get(key) or {}).get("formula")}
    if unused:
        alerts.append({"cell": sorted(unused)[0], "code": "FORMULA_CHANGE_LOG_MISMATCH"})
    status = "ALERT" if alerts else "UNKNOWN" if unknowns else "PASS_SCOPED"
    return {
        "status": status,
        "code": ("XLSX_FORMULA_ISSUES" if alerts
                 else "XLSX_FORMULA_EVIDENCE_LIMITED" if unknowns
                 else "XLSX_FORMULAS_PRESERVED"),
        "alerts": alerts, "unknowns": unknowns,
        "formulas_source": sum(v["formula"] is not None for v in before.values()),
        "formulas_receiver": sum(v["formula"] is not None for v in after.values()),
        "full_calculation_verified": False,
    }
