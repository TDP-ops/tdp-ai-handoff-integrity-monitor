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


def compare_text_removals(*, before, after, required, permitted):
    """Exact original line locators; preserve all other bytes and order.

    Optional removals are not inferred when duplicate lines make their
    identity ambiguous. Inputs must be independently verified.
    """
    try:
        left, right = _lines(before), _lines(after)
        required, permitted = set(required), set(permitted)
        selectors = required | permitted
        if any(not LINE_LOCATOR.fullmatch(s) or len(s) > 13 for s in selectors):
            raise ValueError("Unsupported selector")
        mandatory = {int(s[5:])-1 for s in required}
        optional = {int(s[5:])-1 for s in permitted}
    except (ValueError, UnicodeError, TypeError):
        return {"status": "UNKNOWN", "code": "TEXT_CONTENT_NOT_COMPARABLE"}
    if any(i >= len(left) for i in mandatory):
        return {"status": "ALERT", "code": "TEXT_REQUIRED_LINE_ABSENT",
                "missing_required": sorted(f"line:{i+1}" for i in mandatory if i >= len(left))}
    if required and before == after:
        return {"status": "ALERT", "code": "TEXT_REQUIRED_REMOVALS_NOT_EXECUTED",
                "missing_required": sorted(required), "removed": [],
                "scope": "exact_remaining_utf8_bytes"}
    if optional:
        # Count valid alignments, capped at two. A unique alignment proves
        # which original optional lines were actually removed.
        states = {0: (1, ())}
        work = 0
        for i, line in enumerate(left):
            if i in mandatory:
                continue
            following = {}
            for j, (count, removed) in states.items():
                work += 1
                if work > 1000000:
                    return {"status": "UNKNOWN", "code": "TEXT_ALIGNMENT_LIMIT"}
                if i in optional:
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
        count, removed = states.get(len(right), (0, ()))
        return {"status": ("PASS_SCOPED" if count == 1 else
                           "UNKNOWN" if count > 1 else "ALERT"),
                "code": "TEXT_OPTIONAL_REMOVAL_COMPARISON",
                "removed": sorted(f"line:{i+1}" for i in mandatory | set(removed)) if count == 1 else [],
                "scope": "exact_remaining_utf8_bytes"}
    expected = b"".join(line for i, line in enumerate(left) if i not in mandatory)
    return {"status": "PASS_SCOPED" if expected == after else "ALERT",
            "code": "TEXT_REMOVAL_COMPARISON",
            "required": sorted(required),
            "removed": sorted(required) if expected == after else [],
            "scope": "exact_remaining_utf8_bytes"}
