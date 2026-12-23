"""Scoped PDF raw stream comparison; not a rendering or semantic check."""
import hashlib
import re
from .pdf_structure import MAX_PDF, _objects


def _observe(raw):
    if len(raw) > MAX_PDF or not raw.startswith(b"%PDF-1.") or b"\x00" in raw:
        raise ValueError("Unsupported PDF")
    objects, root = _objects(raw, plain_streams=True)
    fixed, streams = {}, {}
    for ref, obj in objects.items():
        key = f"object:{ref[0]}:{ref[1]}"
        if isinstance(obj, tuple):
            dictionary, payload = obj
            if len(re.findall(rb"/Length\b", dictionary)) != 1:
                raise ValueError("Ambiguous stream length")
            fixed[key] = re.sub(rb"/Length\s+\d+\b", b"/Length 0", dictionary)
            streams[key] = hashlib.sha256(payload).hexdigest()
        else:
            fixed[key] = obj
    return root, fixed, streams


def compare_pdf_replacements(*, before, after, required, permitted, replacements):
    """Selectors identify indexed stream objects; expected values are SHA256.

    Covers raw unfiltered streams and indexed object dictionaries only.
    Trailer metadata, unindexed bytes and rendered appearance are excluded.
    """
    try:
        root, fixed, left = _observe(before)
        other_root, other_fixed, right = _observe(after)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return {"status": "UNKNOWN", "code": "PDF_CONTENT_NOT_COMPARABLE"}
    required, permitted = set(required), set(permitted)
    allowed = required | permitted
    if set(replacements) != allowed or any(
            not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v)
            for v in replacements.values()):
        return {"status": "UNKNOWN", "code": "PDF_EXPECTED_VALUES_UNAVAILABLE"}
    if root != other_root or fixed != other_fixed or left.keys() != right.keys():
        return {"status": "ALERT", "code": "PDF_OTHER_INDEXED_OBJECT_CHANGED"}
    changed = {k for k in left if left[k] != right[k]}
    missing = required - changed
    unauthorized = changed - allowed
    incorrect = {k for k in changed & allowed if right[k] != replacements[k]}
    return {"status": "ALERT" if missing or unauthorized or incorrect else "PASS_SCOPED",
            "code": "PDF_REPLACEMENT_COMPARISON",
            "missing_required": sorted(missing), "unauthorized": sorted(unauthorized),
            "incorrect": sorted(incorrect), "scope": "indexed_objects_and_raw_streams"}
