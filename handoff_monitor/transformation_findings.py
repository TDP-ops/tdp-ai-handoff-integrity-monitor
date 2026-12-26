"""Normalize observed transformation anomalies without inferring missing evidence."""
import json

_FIELDS = {
    "missing_required": "REQUIRED_CHANGE_MISSING",
    "incorrect": "INCORRECT_CHANGE",
    "unauthorized_removed": "UNAUTHORIZED_REMOVAL",
    "unauthorized": "UNAUTHORIZED_CHANGE",
    "changed": "UNAUTHORIZED_CHANGE",
    "added": "UNAUTHORIZED_ADDITION",
    "protected_changed": "PROTECTED_MEMBER_CHANGED",
    "protected_missing_source": "PROTECTED_MEMBER_ABSENT",
}


def consolidate_findings(*results):
    """Group reasons for the same exact selector; retain structural evidence."""
    members, other = {}, {}
    def add(item):
        key = json.dumps(item, sort_keys=True, ensure_ascii=True)
        other[key] = item
    for result in results:
        if result is None:
            continue
        observed = False
        for field, reason in _FIELDS.items():
            for selector in result.get(field, []):
                members.setdefault(selector, set()).add(reason)
                observed = True
        for difference in result.get("differences", []):
            add({"status": "ALERT", **difference})
            observed = True
        if result.get("schema_changed"):
            add({"status": "ALERT", "code": "SQLITE_SCHEMA_CHANGED"})
            observed = True
        status = result.get("status")
        if status in ("UNKNOWN", "ERROR") or (status == "ALERT" and not observed):
            add({"status": status, "code": result["code"]})
    return [
        {"status": "ALERT", "selector": selector, "reasons": sorted(reasons)}
        for selector, reasons in sorted(members.items())
    ] + [other[key] for key in sorted(other)]
