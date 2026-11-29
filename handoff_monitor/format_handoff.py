"""Opt-in file-format diagnostics attached to validated handoff evidence.

The same observed file paths are used for existing byte comparison and
format diagnostics. A failed format probe can only add ALERT; a successful
probe cannot upgrade an unproven receiver custody claim.
"""
from .validation import compare_handoff_validated
from .format_health import check_format_health


def compare_handoff_with_format_health(plan, sent, received, *,
                                      sender_files=None, receiver_files=None,
                                      **kwargs):
    result = compare_handoff_validated(
        plan, sent, received, sender_files=sender_files,
        receiver_files=receiver_files, **kwargs)
    result = dict(result, format_results={})
    if any(f.get("code") == "INVALID_MANIFEST"
           for f in result.get("findings", [])):
        result["format_status"] = "NOT_EVALUATED_INVALID_MANIFEST"
        return result
    checks = []
    for role, manifest, file_map in (
            ("sender", sent, sender_files), ("receiver", received, receiver_files)):
        for artifact in manifest.get("artifacts", []):
            aid = artifact["artifact_id"]
            kind = artifact.get("kind")
            if kind not in ("csv", "json", "xlsx"):
                continue
            path = file_map.get(aid) if isinstance(file_map, dict) else None
            if path is None:
                check = {"status": "UNKNOWN", "code": "FILE_NOT_OBSERVABLE"}
            else:
                check = check_format_health(kind=kind, file_path=path)
            result["format_results"][role + ":" + aid] = check
            checks.append(check)
    if any(c["status"] == "ALERT" for c in checks):
        result["format_status"] = "ALERT"
        result["verdict"] = "ALERT"
    elif checks and all(c["status"] == "PASS_SCOPED" for c in checks):
        result["format_status"] = "PASS_SCOPED"
    else:
        result["format_status"] = "UNKNOWN"
    return result
