"""Evidence-based structural removal ledger for A -> B transformations.

Verified authorization alone never approves arbitrary deletions. The
verifier independently supplies allowed_removed identifiers. Sender's
explanation is mandatory but never its own permission.
"""
import csv
from pathlib import Path

from .xlsx_structure import xlsx_first_row_columns
from .pdf_structure import pdf_page_hash

MAX_BYTES = 8 * 1024 * 1024


def _pdf_page_identifiers(path):
    """Identify unique simple PDF content-stream pages, not rendered pages."""
    # pdf_page_count handles page-tree-only documents and deliberately rejects
    # content streams. The pinned page-stream extractor handles this subset.
    # One first out-of-range lookup returns None after a verified page tree.
    identities = []
    for index in range(1000):
        digest = pdf_page_hash(path, index)
        if digest is None:
            break
        identities.append("pdf-page-sha256:" + digest)
    else:
        raise ValueError("Too many PDF pages")
    if len(set(identities)) != len(identities):
        raise ValueError("Repeated identical pages cannot be identified uniquely")
    return set(identities)



def _csv_columns(path):
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > MAX_BYTES:
        raise ValueError("Unavailable or oversized CSV")
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        columns = next(csv.reader(stream, strict=True))
    if not columns or any(not c for c in columns) or len(set(columns)) != len(columns):
        raise ValueError("Ambiguous CSV header")
    return set(columns)


def review_structural_removals(
        *, kind, source_file, result_file, authorized, change_log,
        allowed_removed, sheet_name=None):
    """Validate observed removed columns against a verifier-owned allowlist.

    change_log consists of {"item": exact_item_id, "reason": explanation}.
    The allowlist MUST originate from a separately approved instruction,
    not the modifying agent. Simple supported PDFs use unique page-content
    stream hashes, not page numbers or rendered identity; unsupported and
    duplicate pages remain UNKNOWN rather than a false approval.
    """
    if kind not in ("csv", "xlsx", "pdf"):
        return {"status": "UNKNOWN", "code": "REMOVAL_EXTRACTOR_UNSUPPORTED"}
    if (not isinstance(change_log, list)
            or not isinstance(allowed_removed, (set, frozenset))
            or any(not isinstance(x, str) or not x for x in allowed_removed)):
        return {"status": "UNKNOWN", "code": "REMOVAL_POLICY_OR_LOG_UNAVAILABLE"}
    if kind == "xlsx" and (not isinstance(sheet_name, str) or not sheet_name):
        return {"status": "UNKNOWN", "code": "WORKSHEET_UNSPECIFIED"}
    try:
        if kind == "csv":
            before, after = _csv_columns(source_file), _csv_columns(result_file)
        elif kind == "pdf":
            before, after = _pdf_page_identifiers(source_file), _pdf_page_identifiers(result_file)
        else:
            before = xlsx_first_row_columns(source_file, sheet_name)
            after = xlsx_first_row_columns(result_file, sheet_name)
        if before is None or after is None:
            return {"status": "UNKNOWN", "code": "WORKSHEET_NOT_COMPARABLE"}
    except (OSError, ValueError, UnicodeError, csv.Error, StopIteration,
            RuntimeError, OverflowError, MemoryError, RecursionError):
        return {"status": "UNKNOWN", "code": "STRUCTURE_NOT_OBSERVABLE"}
    removed = before - after
    added = after - before
    if added:
        return {"status": "UNKNOWN", "code": "ADDED_COLUMNS_REQUIRE_SEPARATE_REVIEW",
                "added": sorted(added)}
    if not removed:
        if change_log:
            return {"status": "ALERT", "code": "REMOVAL_LOG_DISAGREES_WITH_FILE",
                    "removed": []}
        return {"status": "PASS_SCOPED", "code": "NO_COLUMNS_REMOVED",
                "removed": []}
    records = {}
    for entry in change_log:
        if (not isinstance(entry, dict) or set(entry) != {"item", "reason"}
                or not isinstance(entry["item"], str) or not entry["item"]
                or not isinstance(entry["reason"], str) or not entry["reason"].strip()
                or len(entry["reason"]) > 1000 or entry["item"] in records):
            return {"status": "ALERT", "code": "REMOVAL_EXPLANATION_INVALID",
                    "removed": sorted(removed)}
        records[entry["item"]] = entry["reason"]
    if removed - set(records):
        return {"status": "ALERT", "code": "REMOVAL_UNEXPLAINED",
                "removed": sorted(removed - set(records))}
    if set(records) != removed:
        return {"status": "ALERT", "code": "REMOVAL_LOG_DISAGREES_WITH_FILE",
                "removed": sorted(removed)}
    if not isinstance(authorized, dict) or authorized.get("status") != "VERIFIED_POLICY_GRANT":
        return {"status": "ALERT" if isinstance(authorized, dict) and
                authorized.get("status") == "ALERT" else "UNKNOWN",
                "code": "REMOVAL_AUTHORIZATION_UNVERIFIED",
                "removed": sorted(removed)}
    if removed - allowed_removed:
        return {"status": "ALERT", "code": "REMOVAL_NOT_PERMITTED",
                "removed": sorted(removed - allowed_removed)}
    return {"status": "PASS_SCOPED", "code": "AUTHORIZED_REMOVALS_EXPLAINED",
            "removed": sorted(removed),
            "scope": "verified_header_identifiers_only",
            "full_file_fidelity_proven": False}
