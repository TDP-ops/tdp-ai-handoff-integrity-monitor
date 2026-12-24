"""Independent TXT removal comparison using original line locators."""
from .text_structure import LINE_LOCATOR, MAX_TEXT_BYTES


def _lines(raw):
    if (len(raw) > MAX_TEXT_BYTES or raw.startswith(b"\xef\xbb\xbf")
            or b"\x00" in raw or b"\r" in raw):
        raise ValueError("Unsupported text")
    raw.decode("utf-8", errors="strict")
    return [
        part + b"\n" for part in raw.split(b"\n")[:-1]
    ] + ([raw.rsplit(b"\n", 1)[-1]] if raw and not raw.endswith(b"\n") else [])


def compare_text_removals(*, before, after, required, permitted, protected=()):
    """Exact original line locators; preserve all other bytes and order.

    Optional removals are not inferred when duplicate lines make their
    identity ambiguous. Inputs must be independently verified.
    """
    try:
        left, right = _lines(before), _lines(after)
        required, permitted = set(required), set(permitted)
        protected = set(protected)
        selectors = required | permitted | protected
        if any(not LINE_LOCATOR.fullmatch(s) or len(s) > 13 for s in selectors):
            raise ValueError("Unsupported selector")
        mandatory = {int(s[5:])-1 for s in required}
        optional = {int(s[5:])-1 for s in permitted}
        protected_indices = {int(s[5:])-1 for s in protected}
    except (ValueError, UnicodeError, TypeError):
        return {"status": "UNKNOWN", "code": "TEXT_CONTENT_NOT_COMPARABLE"}
    if any(i >= len(left) for i in protected_indices):
        return {"status": "ALERT", "code": "TEXT_PROTECTED_LINE_ABSENT",
                "protected_missing_source": sorted(f"line:{i+1}" for i in protected_indices if i >= len(left))}
    if any(i >= len(left) for i in mandatory):
        return {"status": "ALERT", "code": "TEXT_REQUIRED_LINE_ABSENT",
                "missing_required": sorted(f"line:{i+1}" for i in mandatory if i >= len(left))}
    if required and before == after:
        return {"status": "ALERT", "code": "TEXT_REQUIRED_REMOVALS_NOT_EXECUTED",
                "missing_required": sorted(required), "removed": [],
                "scope": "exact_remaining_utf8_bytes"}
    # Align without assuming the required removals actually happened.
    # Each original line can be kept or deleted; count distinct alignments.
    states = {0: (1, ())}
    work = 0
    for i, line in enumerate(left):
        following = {}
        for j, (count, removed) in states.items():
            work += 1
            if work > 1000000:
                return {"status": "UNKNOWN", "code": "TEXT_ALIGNMENT_LIMIT"}
            if len(left) - i > len(right) - j:
                prior, witness = following.get(j, (0, ()))
                following[j] = (min(2, prior + count),
                                witness if prior else removed + (i,))
            if j < len(right) and line == right[j]:
                prior, witness = following.get(j+1, (0, ()))
                following[j+1] = (min(2, prior + count),
                                  witness if prior else removed)
        states = following
        if not states:
            break
    count, witness = states.get(len(right), (0, ()))
    if count != 1:
        return {"status": "UNKNOWN" if count > 1 else "ALERT",
                "code": "TEXT_REMOVAL_IDENTITY_AMBIGUOUS" if count > 1
                        else "TEXT_NON_REMOVAL_CHANGE",
                "removed": [], "scope": "exact_remaining_utf8_bytes"}
    observed = set(witness)
    missing = mandatory - observed
    unauthorized = observed - mandatory - optional
    return {"status": "ALERT" if missing or unauthorized else "PASS_SCOPED",
            "code": "TEXT_REMOVAL_COMPARISON",
            "removed": sorted(f"line:{i+1}" for i in observed),
            "missing_required": sorted(f"line:{i+1}" for i in missing),
            "unauthorized_removed": sorted(f"line:{i+1}" for i in unauthorized),
            "protected_changed": sorted(f"line:{i+1}" for i in observed & protected_indices),
            "scope": "exact_remaining_utf8_bytes"}
