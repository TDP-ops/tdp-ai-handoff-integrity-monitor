"""Scoped comparison of SQLite rows identified by explicit primary keys."""
import json
import sqlite3
from .db_structure import MAX_DB_BYTES, SQLITE_HEADER, _identifier


def _typed(value):
    if isinstance(value, bytes):
        return ["blob", value.hex()]
    if isinstance(value, float):
        return ["real", value.hex()]
    return [type(value).__name__, value]


def _observe(raw):
    if len(raw) > MAX_DB_BYTES or not raw.startswith(SQLITE_HEADER):
        raise ValueError("Unsupported database")
    connection = sqlite3.connect(":memory:")
    try:
        connection.deserialize(raw)
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA query_only=ON")
        budget = [0]
        def progress():
            budget[0] += 1
            return int(budget[0] > 10000)
        connection.set_progress_handler(progress, 1000)
        if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ValueError("Invalid database")
        schema = connection.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name"
        ).fetchall()
        tables = connection.execute("PRAGMA table_list").fetchall()
        if any(t[2] in ("virtual", "shadow") for t in tables):
            raise ValueError("Unsupported virtual table")
        rows = {}
        for _, name, kind, _, _, _ in tables:
            if kind != "table" or name == "sqlite_schema" or name == "sqlite_temp_schema":
                continue
            columns = connection.execute(
                "PRAGMA table_xinfo(" + _identifier(name) + ")").fetchall()
            if any(c[6] for c in columns):
                raise ValueError("Unsupported generated or hidden column")
            keys = sorted((c[5], c[0]) for c in columns if c[5])
            if not keys:
                raise ValueError("Explicit primary key required")
            for row in connection.execute("SELECT * FROM " + _identifier(name)):
                if len(rows) >= 100000 or any(row[i] is None for _, i in keys):
                    raise ValueError("Unsupported row identity or size")
                selector = json.dumps([name, [_typed(row[i]) for _, i in keys]],
                                      ensure_ascii=True, separators=(",", ":"))
                if selector in rows:
                    raise ValueError("Duplicate row identity")
                rows[selector] = [_typed(v) for v in row]
        return schema, rows
    finally:
        connection.close()


def compare_sqlite_removals(*, before, after, required, permitted):
    """Selectors encode table name and typed primary-key tuple as JSON.

    Scope covers schema and stored rows, not physical database layout.
    Inputs must originate from verified captures and signed policy.
    """
    try:
        schema, left = _observe(before)
        other, right = _observe(after)
    except (sqlite3.Error, ValueError, UnicodeError, OverflowError, AttributeError):
        return {"status": "UNKNOWN", "code": "SQLITE_CONTENT_NOT_COMPARABLE"}
    required, permitted = set(required), set(permitted)
    removed = left.keys() - right.keys()
    missing = required - removed
    unauthorized = removed - required - permitted
    added = right.keys() - left.keys()
    changed = {k for k in left.keys() & right.keys() if left[k] != right[k]}
    return {"status": "ALERT" if schema != other or missing or unauthorized or added or changed
            else "PASS_SCOPED", "code": "SQLITE_REMOVAL_COMPARISON",
            "schema_changed": schema != other, "missing_required": sorted(missing),
            "unauthorized_removed": sorted(unauthorized), "added": sorted(added),
            "changed": sorted(changed), "scope": "primary_key_rows_and_schema"}
