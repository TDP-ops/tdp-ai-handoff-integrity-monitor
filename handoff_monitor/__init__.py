"""Standalone deterministic handoff integrity monitoring core.

Use the schema-first validated entrypoints for untrusted input. Legacy
comparators remain exported for callers that validate inputs separately.
Validated entrypoints load jsonschema only when called.
"""
from .core import compare_handoff, digest_file
from .journey import compare_journey


def compare_handoff_validated(plan, sent, received, **kwargs):
    """Schema-first single-handoff comparison (requires jsonschema)."""
    from .validation import compare_handoff_validated as validated
    return validated(plan, sent, received, **kwargs)


def compare_handoff_complete_validated(plan, sent, received, *,
                                       sender_files=None, receiver_files=None,
                                       formula_change_policies=None, **kwargs):
    """Recommended schema-first single-hop API with local format evidence.

    Performs existing strict validation, then scoped local format, PDF,
    DOCX-order and XLSX-formula diagnostics. Only independently observed
    defects can strengthen ALERT; successful scoped checks cannot create
    a false global PASS or authenticate remote receipt.

    The historical compare_handoff_validated remains available for exact
    legacy behavior and the frozen 155-case benchmark.
    """
    from .format_handoff import compare_handoff_with_format_health
    return compare_handoff_with_format_health(
        plan, sent, received,
        sender_files=sender_files, receiver_files=receiver_files,
        formula_change_policies=formula_change_policies, **kwargs)


def compare_handoff_with_summary_validated(plan, sent, received, *, summary_review, **kwargs):
    """Schema-first local handoff comparison with scoped summary findings."""
    from .validation import compare_handoff_with_summary_validated as validated
    return validated(plan, sent, received, summary_review=summary_review, **kwargs)


def compare_journey_complete_validated(
        plan, handoffs, *, file_evidence=None,
        outcome_reports_by_handoff=None, receiver_registry=None,
        receiver_ids_by_handoff=None):
    """Validated multi-hop format and optional signed receiver observations."""
    from .journey_complete import compare_journey_complete_validated as validated
    return validated(
        plan, handoffs, file_evidence=file_evidence,
        outcome_reports_by_handoff=outcome_reports_by_handoff,
        receiver_registry=receiver_registry,
        receiver_ids_by_handoff=receiver_ids_by_handoff)


def compare_journey_validated(plan, handoffs, *, file_evidence=None):
    """Schema-first linear journey comparison (requires jsonschema)."""
    from .validation import compare_journey_validated as validated
    return validated(plan, handoffs, file_evidence=file_evidence)


def observe_dispatch(*, plan, sent, artifact_id, file_path,
                     sender_id, key_id, private_key, dispatch):
    """Public sender boundary: invoke the configured transport and sign its outcome."""
    from .sender_adapter import observe_dispatch as observe
    return observe(
        plan=plan, sent=sent, artifact_id=artifact_id, file_path=file_path,
        sender_id=sender_id, key_id=key_id, private_key=private_key,
        dispatch=dispatch)


def observe_arrival(*, plan, sent, artifact_id, receiver_id, key_id,
                    private_key, receive):
    """Public receiver boundary: invoke the configured receiver and sign its observation."""
    from .receiver_adapter import observe_arrival as observe
    return observe(
        plan=plan, sent=sent, artifact_id=artifact_id, receiver_id=receiver_id,
        key_id=key_id, private_key=private_key, receive=receive)


__all__ = [
    "observe_dispatch", "observe_arrival",
    "compare_handoff_validated", "compare_handoff_complete_validated",
    "compare_handoff_with_summary_validated",
    "compare_journey_validated", "compare_journey_complete_validated",
    "compare_handoff", "compare_journey", "digest_file",
]
