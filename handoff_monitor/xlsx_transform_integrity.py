"""Compare stored XLSX cell content, without executing formulas."""
import io
import zipfile
from xml.etree import ElementTree as ET

from .xlsx_structure import SS, MAX_FILE, MAX_MEMBERS, MAX_UNCOMPRESSED
from .xlsx_formula_integrity import CELL_REF


def _observations(raw):
    if len(raw) > MAX_FILE:
        raise ValueError("Oversized workbook")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        names = [e.filename for e in entries]
        if (len(entries) > MAX_MEMBERS or len(set(names)) != len(names)
                or sum(e.file_size for e in entries) > MAX_UNCOMPRESSED
                or any(e.flag_bits & 1 for e in entries)):
            raise ValueError("Unsupported workbook package")
        # Compare worksheet parts by exact package identity. Workbook mapping
        # and all other parts must remain byte-identical for this scope.
        fixed, cells = {}, {}
        shared = []
        if "xl/sharedStrings.xml" in names:
            strings = ET.fromstring(archive.read("xl/sharedStrings.xml"))
            if strings.tag != SS + "sst":
                raise ValueError("Unsupported shared strings")
            for item in strings:
                if item.tag != SS + "si" or len(item) != 1 or item[0].tag != SS + "t":
                    raise ValueError("Unsupported rich shared string")
                shared.append(item[0].text or "")
        for name in names:
            data = archive.read(name)
            if not (name.startswith("xl/worksheets/") and name.endswith(".xml")
                    and "/" not in name[len("xl/worksheets/"):]):
                fixed[name] = data
                continue
            root = ET.fromstring(data)
            sheet = root.find(SS + "sheetData")
            if root.tag != SS + "worksheet" or sheet is None:
                raise ValueError("Unsupported worksheet")
            for row in sheet:
                if row.tag != SS + "row":
                    raise ValueError("Unsupported row")
                for cell in list(row):
                    addr = cell.get("r", "")
                    key = name + "!" + addr
                    if cell.tag != SS + "c" or not CELL_REF.fullmatch(addr) or key in cells:
                        raise ValueError("Ambiguous cell")
                    value = cell.find(SS + "v")
                    formula = cell.find(SS + "f")
                    if (formula is not None and not formula.attrib and not len(formula)
                            and formula.text and "[" not in formula.text and "]" not in formula.text):
                        cells[key] = ["formula", formula.text]
                        formula.text = "__OBSERVED_FORMULA__"
                    elif (value is not None and formula is None and cell.get("t") == "s"
                          and not value.attrib and not len(value)):
                        index = value.text or ""
                        if not index.isascii() or not index.isdecimal() or int(index) >= len(shared):
                            raise ValueError("Invalid shared string reference")
                        cells[key] = ["s", shared[int(index)]]
                        value.text = "__OBSERVED_VALUE__"
                    elif (value is not None and not value.attrib and not len(value)
                            and formula is None and cell.get("t", "n") in ("n", "b", "str", "e")):
                        cells[key] = [cell.get("t", "n"), value.text or ""]
                        value.text = "__OBSERVED_VALUE__"
                    # Unsupported cells and structural XML stay fixed.
            fixed[name] = ET.tostring(root)
        if not cells:
            raise ValueError("No supported stored cells")
    return fixed, cells


def compare_xlsx_replacements(*, before, after, required, permitted, replacements):
    """Exact stored values; selectors worksheet-part!cell, typed string pairs."""
    try:
        left_fixed, left = _observations(before)
        right_fixed, right = _observations(after)
    except (ValueError, ET.ParseError, zipfile.BadZipFile, RuntimeError, EOFError):
        return {"status": "UNKNOWN", "code": "XLSX_CONTENT_NOT_COMPARABLE"}
    required, permitted = set(required), set(permitted)
    allowed = required | permitted
    if set(replacements) != allowed or any(
            not isinstance(v, list) or len(v) != 2
            or any(not isinstance(x, str) for x in v) for v in replacements.values()):
        return {"status": "UNKNOWN", "code": "XLSX_EXPECTED_VALUES_UNAVAILABLE"}
    if left_fixed != right_fixed or left.keys() != right.keys():
        return {"status": "ALERT", "code": "XLSX_OTHER_PACKAGE_CONTENT_CHANGED"}
    changed = {k for k in left if left[k] != right[k]}
    missing = required - changed
    unauthorized = changed - allowed
    incorrect = {k for k in changed & allowed if right[k] != replacements[k]}
    return {"status": "ALERT" if missing or unauthorized or incorrect else "PASS_SCOPED",
            "code": "XLSX_REPLACEMENT_COMPARISON",
            "missing_required": sorted(missing), "unauthorized": sorted(unauthorized),
            "incorrect": sorted(incorrect), "scope": "stored_scalar_cells"}
