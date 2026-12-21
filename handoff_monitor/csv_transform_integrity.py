"""Compare captured CSV bytes for exact authorized column removals."""
import csv
import io


def _rows(data):
    rows = list(csv.reader(io.StringIO(data.decode("utf-8-sig"), newline=""),
                           strict=True))
    if not rows or not rows[0] or any(not c for c in rows[0]):
        raise ValueError("Missing CSV header")
    if len(set(rows[0])) != len(rows[0]) or any(
            len(row) != len(rows[0]) for row in rows):
        raise ValueError("Ambiguous CSV structure")
    return rows


def compare_csv_removals(*, before, after, required, permitted):
    """Compare ordered logical CSV records; selectors are exact header names.

    Inputs and selectors must come from verified captures and signed policy.
    CSV serialization differences are outside this logical-content scope.
    """
    try:
        left, right = _rows(before), _rows(after)
    except (ValueError, UnicodeError, csv.Error):
        return {"status": "UNKNOWN", "code": "CSV_CONTENT_NOT_COMPARABLE"}
    required, permitted = set(required), set(permitted)
    removed = set(left[0]) - set(right[0])
    missing = required - removed
    unauthorized = removed - required - permitted
    added = set(right[0]) - set(left[0])
    keep = [i for i, name in enumerate(left[0]) if name not in removed]
    expected = [[row[i] for i in keep] for row in left]
    differences = []
    if len(expected) != len(right):
        differences.append({"code": "CSV_ROW_COUNT_CHANGED",
                            "expected": len(expected)-1, "actual": len(right)-1})
    for index, (a, b) in enumerate(zip(expected, right)):
        if a != b:
            differences.append({"code": "CSV_RECORD_CHANGED", "record": index})
    return {"status": "ALERT" if missing or unauthorized or added or differences
            else "PASS_SCOPED",
            "code": "CSV_REMOVAL_COMPARISON",
            "removed": sorted(removed), "missing_required": sorted(missing),
            "unauthorized_removed": sorted(unauthorized), "added": sorted(added),
            "differences": differences, "scope": "ordered_csv_logical_records"}
