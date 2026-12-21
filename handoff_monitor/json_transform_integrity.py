"""Independent logical JSON comparison for object-member removals."""
import json
from decimal import Decimal
from .structure import _unique_pairs


def _reject_constant(value):
    raise ValueError("Nonstandard JSON constant")


def _parse(data):
    return json.loads(data, object_pairs_hook=_unique_pairs,
                      parse_float=Decimal, parse_constant=_reject_constant)


def _diff(left, right, path, removed, changed, added):
    if type(left) is not type(right):
        changed.append(path)
    elif isinstance(left, dict):
        for key in sorted(left.keys() | right.keys()):
            pointer = path + "/" + key.replace("~", "~0").replace("/", "~1")
            if key not in right:
                removed.append(pointer)
            elif key not in left:
                added.append(pointer)
            else:
                _diff(left[key], right[key], pointer, removed, changed, added)
    elif isinstance(left, list):
        if len(left) != len(right):
            changed.append(path)
        else:
            for index, (a, b) in enumerate(zip(left, right)):
                _diff(a, b, path + "/" + str(index), removed, changed, added)
    elif left != right:
        changed.append(path)


def compare_json_removals(*, before, after, required, permitted):
    """Selectors are exact JSON pointers to object members, not array items.

    Inputs must originate from verified captures and signed instructions.
    Object ordering and serialization whitespace are outside this scope.
    """
    removed, changed, added = [], [], []
    try:
        left, right = _parse(before), _parse(after)
        _diff(left, right, "", removed, changed, added)
    except (ValueError, UnicodeError, RecursionError, ArithmeticError):
        return {"status": "UNKNOWN", "code": "JSON_CONTENT_NOT_COMPARABLE"}
    required, permitted = set(required), set(permitted)
    missing = required - set(removed)
    unauthorized = set(removed) - required - permitted
    return {"status": "ALERT" if missing or unauthorized or changed or added
            else "PASS_SCOPED", "code": "JSON_REMOVAL_COMPARISON",
            "removed": sorted(removed), "missing_required": sorted(missing),
            "unauthorized_removed": sorted(unauthorized),
            "changed": sorted(changed), "added": sorted(added),
            "scope": "typed_json_object_members"}
