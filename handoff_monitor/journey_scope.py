"""Separate structural multi-agent journey integrity from remote delivery proof.

The legacy journey verdict remains conservative UNKNOWN without independent
custody. The scoped verdict says whether the observed local transfer edges,
contracts, ordering and propagation are internally consistent. This is not
a remote end-to-end PASS and does not imply actual agent receipt.
"""
from .validation import compare_journey_validated


def compare_journey_with_scope(plan, handoffs, *, file_evidence=None):
    result = compare_journey_validated(
        plan, handoffs, file_evidence=file_evidence)
    if result["verdict"] == "ALERT":
        scoped = "ALERT"
    elif not result.get("handoffs"):
        scoped = "UNKNOWN"
    else:
        # The DAG and linear comparators append UNVERIFIABLE solely for
        # missing independent custody even if local byte evidence is complete.
        # Never suppress other unknown evidence or conflicts.
        non_custody_unknowns = [
            issue for issue in result.get("findings", [])
            if issue.get("verdict") == "UNKNOWN"
            and issue.get("explanation") not in (
                "DAG custody evidence not authenticated",
                "Independent agent custody not established",
            )
        ]
        all_edges_local = all(
            hop.get("verdict") == "PASS" for hop in result["handoffs"])
        scoped = (
            "PASS_SCOPED" if all_edges_local and not non_custody_unknowns
            else "UNKNOWN"
        )
    return {
        **result,
        "journey_integrity_status": scoped,
        "custody_status": "UNKNOWN"
        if result["verdict"] != "ALERT" else "NOT_EVALUATED_DUE_TO_ALERT",
        "scope": "local_manifest_and_byte_integrity_only",
    }
