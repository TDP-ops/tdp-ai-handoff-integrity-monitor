"""Validated multi-hop journey with scoped per-edge format integrity.

The journey's topology and per-hop manifests are validated by the established
linear/DAG checker first. The new format observations cannot authenticate
remote receiver custody or override a validated topology ALERT.
"""
from .validation import compare_journey_validated
from .format_handoff import compare_handoff_with_format_health
from .core import finding


def compare_journey_complete_validated(plan, handoffs, *, file_evidence=None):
    """Combine strict journey checks with supported local format checks per hop.

    file_evidence maps handoff_id -> {"sender_files": ..., "receiver_files": ...}.
    Existing legacy compare_journey_validated is intentionally unchanged.
    """
    base = compare_journey_validated(
        plan, handoffs, file_evidence=file_evidence)
    # Invalid input cannot be inspected safely or converted to a different
    # finding by any downstream format parser.
    if any(x.get("code") == "INVALID_MANIFEST"
           for x in base.get("findings", [])):
        return dict(base, format_journey_status="NOT_EVALUATED_INVALID_MANIFEST")
    # Reject unexpected or ambiguous mapping rather than trusting evidence
    # attached to a different handoff. Under DAG retries IDs stay distinct.
    evidence = file_evidence or {}
    observed_ids = [hop["sent"]["handoff_id"] for hop in handoffs]
    if set(evidence) - set(observed_ids):
        issue = finding("UNEXPECTED_FILE_EVIDENCE", "ALERT",
                        explanation="File evidence references an undeclared handoff")
        return dict(base, verdict="ALERT",
                    findings=base["findings"] + [issue],
                    format_journey_status="NOT_EVALUATED_UNEXPECTED_EVIDENCE")
    enhanced = []
    for hop in handoffs:
        sent, received = hop["sent"], hop["received"]
        provided = evidence.get(sent["handoff_id"], {})
        edge = compare_handoff_with_format_health(
            plan, sent, received,
            sender_files=provided.get("sender_files"),
            receiver_files=provided.get("receiver_files"))
        enhanced.append(edge)
    # Preserve all original per-hop results in the enriched return; they
    # are not discarded even when additional format findings are present.
    statuses = [r.get("format_status") for r in enhanced]
    statuses.extend(
        r.get(field)
        for r in enhanced
        for field in ("pdf_status", "docx_ordered_status",
                      "formula_status", "formula_header_status")
        if r.get(field) is not None
    )
    if any(r["verdict"] == "ALERT" for r in enhanced):
        verdict = "ALERT"
    else:
        verdict = base["verdict"]
    # Report format status separately from topology. A graph ALERT still
    # dominates the journey verdict, even when every format probe passes.
    format_status = (
        "ALERT" if any(r["verdict"] == "ALERT" for r in enhanced)
        else "UNKNOWN" if not enhanced or "UNKNOWN" in statuses
        else "PASS_SCOPED")
    return dict(
        base, verdict=verdict, handoffs=enhanced,
        legacy_handoffs=base["handoffs"],
        format_journey_status=format_status,
        scope="validated_local_format_and_journey_only",
        custody_status="UNKNOWN" if verdict != "ALERT"
        else "NOT_EVALUATED_DUE_TO_ALERT")
