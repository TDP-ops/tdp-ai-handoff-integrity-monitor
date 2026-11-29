"""Validated handoff with separately verified, signed policy event approvals.

This adapter does not change the legacy comparator, which still correctly
abstains on untrusted policy claims. It surfaces independent policy evidence
per event and never substitutes a policy signature for proof of execution.
"""
from .validation import compare_handoff_validated
from .policy_evidence import verify_event_policy_authorization


def compare_handoff_with_policy_validated(
        plan, sent, received, *, policy_approvals=None,
        trusted_issuer_keys=None, issuer_policy_scope=None,
        revoked_policy_refs=None, revoked_issuer_keys=None,
        **kwargs):
    """Verify policy approvals for each declared lifecycle event.

    policy_approvals maps (manifest_role, event_id) to signed policy grants.
    The issuer's trusted key and live revocation state must be independently
    administered. Without proof, no false authorization or global PASS.
    """
    base = compare_handoff_validated(plan, sent, received, **kwargs)
    output = dict(base, policy_status="UNKNOWN", policy_results={})
    if not isinstance(policy_approvals, dict):
        output["policy_status"] = "POLICY_EVIDENCE_MISSING"
        return output
    if any(x.get("code") == "INVALID_MANIFEST" for x in base.get("findings", [])):
        output["policy_status"] = "NOT_EVALUATED_INVALID_MANIFEST"
        return output
    declared = {}
    for role, manifest in (("sent", sent), ("received", received)):
        for event in manifest.get("lifecycle_events", []):
            if event.get("event_type") not in ("rejected", "retired", "replaced", "modified"):
                continue
            identity = (role, event["event_id"])
            if identity in declared:
                output["policy_status"] = "POLICY_EVENT_DUPLICATED"
                output["verdict"] = "ALERT"
                return output
            declared[identity] = (manifest, event)
    if set(policy_approvals) - set(declared):
        output["policy_status"] = "UNEXPECTED_POLICY_APPROVAL"
        output["verdict"] = "ALERT"
        return output
    for identity, (manifest, event) in declared.items():
        report = policy_approvals.get(identity)
        if report is None:
            output["policy_results"][identity[0] + ":" + identity[1]] = {
                "status": "UNKNOWN", "code": "SIGNED_POLICY_APPROVAL_MISSING"}
            continue
        output["policy_results"][identity[0] + ":" + identity[1]] = verify_event_policy_authorization(
            plan, manifest, event, report,
            trusted_issuer_keys=trusted_issuer_keys,
            issuer_policy_scope=issuer_policy_scope,
            revoked_policy_refs=revoked_policy_refs,
            revoked_issuer_keys=revoked_issuer_keys)
    results = list(output["policy_results"].values())
    if any(x["status"] == "ALERT" for x in results):
        output["policy_status"] = "ALERT"
        output["verdict"] = "ALERT"
    elif results and all(x["status"] == "VERIFIED_POLICY_GRANT" for x in results):
        output["policy_status"] = "VERIFIED_POLICY_AUTHORIZATIONS"
        # This verifies authorization, not transformation quality or receipt.
    else:
        output["policy_status"] = "UNKNOWN"
    return output
