"""Validated handoff with separately verified, signed policy event approvals.

This adapter does not change the legacy comparator, which still correctly
abstains on untrusted policy claims. It surfaces independent policy evidence
per event and never substitutes a policy signature for proof of execution.
"""
from .validation import compare_handoff_validated
from .policy_evidence import verify_event_policy_authorization
from .transform_integrity import check_text_transformation
from .structural_changes import review_structural_removals
from .docx_table_integrity import review_docx_tables


def compare_handoff_with_policy_validated(
        plan, sent, received, *, policy_approvals=None,
        trusted_issuer_keys=None, issuer_policy_scope=None,
        revoked_policy_refs=None, revoked_issuer_keys=None,
        transform_reviews=None, structural_reviews=None,
        table_reviews=None, expected_agent_ids=None, **kwargs):
    """Verify policy approvals for each declared lifecycle event.

    policy_approvals maps (manifest_role, event_id) to signed policy grants.
    The issuer's trusted key and live revocation state must be independently
    administered. Without proof, no false authorization or global PASS.
    """
    base = compare_handoff_validated(plan, sent, received, **kwargs)
    output = dict(base, policy_status="UNKNOWN", policy_results={},
                  transform_results={}, structural_results={}, table_results={})
    if not isinstance(policy_approvals, dict):
        output["policy_status"] = "POLICY_EVIDENCE_MISSING"
        return output
    if any(x.get("code") == "INVALID_MANIFEST" for x in base.get("findings", [])):
        output["policy_status"] = "NOT_EVALUATED_INVALID_MANIFEST"
        return output
    if expected_agent_ids is not None and (not isinstance(expected_agent_ids, dict)
            or set(expected_agent_ids) - {"sent", "received"}):
        output["policy_status"] = "INVALID_POLICY_AGENT_CONFIGURATION"
        output["verdict"] = "ALERT"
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
            revoked_issuer_keys=revoked_issuer_keys,
            expected_agent_id=(expected_agent_ids or {}).get(identity[0]))
    results = list(output["policy_results"].values())
    if any(x["status"] == "ALERT" for x in results):
        output["policy_status"] = "ALERT"
        output["verdict"] = "ALERT"
    elif results and all(x["status"] == "VERIFIED_POLICY_GRANT" for x in results):
        output["policy_status"] = "VERIFIED_POLICY_AUTHORIZATIONS"
        # This verifies authorization, not transformation quality or receipt.
    else:
        output["policy_status"] = "UNKNOWN"
    # Optional evidence-bound before/after review on modified events.
    # A signed authorization allows the operation; it does not certify output.
    if transform_reviews is not None:
        if not isinstance(transform_reviews, dict):
            output["verdict"] = "ALERT"
            output["transform_status"] = "INVALID_TRANSFORM_REVIEWS"
            return output
        modified = {
            (role, event["event_id"]): event
            for role, manifest in (("sent", sent), ("received", received))
            for event in manifest.get("lifecycle_events", [])
            if event.get("event_type") == "modified"
        }
        if set(transform_reviews) - set(modified):
            output["verdict"] = "ALERT"
            output["transform_status"] = "UNEXPECTED_TRANSFORM_REVIEW"
            return output
        for identity, event in modified.items():
            name = identity[0] + ":" + identity[1]
            policy = output["policy_results"].get(name, {"status": "UNKNOWN"})
            review = transform_reviews.get(identity)
            if review is None:
                output["transform_results"][name] = {
                    "status": "UNKNOWN", "code": "TRANSFORM_EVIDENCE_MISSING"}
            elif not isinstance(review, dict):
                output["transform_results"][name] = {
                    "status": "ALERT", "code": "INVALID_TRANSFORM_REVIEW"}
            elif policy.get("status") != "VERIFIED_POLICY_GRANT":
                output["transform_results"][name] = {
                    "status": "UNKNOWN", "code": "TRANSFORM_AUTHORIZATION_UNVERIFIED"}
            else:
                try:
                    output["transform_results"][name] = check_text_transformation(
                        authorized=policy, **review)
                except (TypeError, ValueError):
                    output["transform_results"][name] = {
                        "status": "ALERT", "code": "INVALID_TRANSFORM_REVIEW"}
        if any(x["status"] == "ALERT"
               for x in output["transform_results"].values()):
            output["transform_status"] = "ALERT"
            output["verdict"] = "ALERT"
        elif output["transform_results"] and all(
                x["status"] == "PASS_SCOPED"
                for x in output["transform_results"].values()):
            output["transform_status"] = "PASS_SCOPED"
        else:
            output["transform_status"] = "UNKNOWN"
    # Structural removals share the already-verified signed authorization.
    # approved item scope is separately supplied by the verifier, not B.
    if structural_reviews is not None:
        if not isinstance(structural_reviews, dict):
            output["verdict"] = "ALERT"
            output["structural_status"] = "INVALID_STRUCTURAL_REVIEWS"
            return output
        modified_ids = {
            (role, event["event_id"])
            for role, manifest in (("sent", sent), ("received", received))
            for event in manifest.get("lifecycle_events", [])
            if event.get("event_type") == "modified"
        }
        if set(structural_reviews) - modified_ids:
            output["verdict"] = "ALERT"
            output["structural_status"] = "UNEXPECTED_STRUCTURAL_REVIEW"
            return output
        for identity in sorted(modified_ids):
            name = identity[0] + ":" + identity[1]
            data = structural_reviews.get(identity)
            if data is None:
                output["structural_results"][name] = {
                    "status": "UNKNOWN", "code": "STRUCTURAL_REVIEW_MISSING"}
            elif not isinstance(data, dict):
                output["structural_results"][name] = {
                    "status": "ALERT", "code": "INVALID_STRUCTURAL_REVIEW"}
            else:
                try:
                    output["structural_results"][name] = review_structural_removals(
                        authorized=output["policy_results"].get(name, {"status": "UNKNOWN"}),
                        **data)
                    # The v1 signature approves the modified event, not an
                    # exact list of removed items. A caller-provided allowlist
                    # must not be promoted to signed item-level approval.
                    review_result = output["structural_results"][name]
                    if (review_result["status"] == "PASS_SCOPED"
                            and review_result.get("removed")):
                        signed_scope = output["policy_results"].get(name, {}).get("change_scope")
                        expected_scope = {
                            "type": "removed_items",
                            "items": sorted(data.get("allowed_removed", [])),
                        }
                        if signed_scope != expected_scope:
                            output["structural_results"][name] = {
                                **review_result,
                                "status": "UNKNOWN" if signed_scope is None else "ALERT",
                                "code": ("SIGNED_REMOVAL_SCOPE_UNVERIFIED"
                                         if signed_scope is None
                                         else "SIGNED_REMOVAL_SCOPE_MISMATCH"),
                            }
                except (TypeError, ValueError):
                    output["structural_results"][name] = {
                        "status": "ALERT", "code": "INVALID_STRUCTURAL_REVIEW"}
        if any(r["status"] == "ALERT" for r in output["structural_results"].values()):
            output["structural_status"] = "ALERT"
            output["verdict"] = "ALERT"
        elif output["structural_results"] and all(
                r["status"] == "PASS_SCOPED"
                for r in output["structural_results"].values()):
            output["structural_status"] = "PASS_SCOPED"
        else:
            output["structural_status"] = "UNKNOWN"
    # Table-cell edits use the same separately verified policy approval;
    # the verifier independently supplies exact old/new permitted cell values.
    if table_reviews is not None:
        if not isinstance(table_reviews, dict):
            output["verdict"] = "ALERT"
            output["table_status"] = "INVALID_TABLE_REVIEWS"
            return output
        modified_ids = {
            (role, event["event_id"])
            for role, manifest in (("sent", sent), ("received", received))
            for event in manifest.get("lifecycle_events", [])
            if event.get("event_type") == "modified"
        }
        if set(table_reviews) - modified_ids:
            output["verdict"] = "ALERT"
            output["table_status"] = "UNEXPECTED_TABLE_REVIEW"
            return output
        for identity in sorted(modified_ids):
            name = identity[0] + ":" + identity[1]
            data = table_reviews.get(identity)
            if data is None:
                output["table_results"][name] = {
                    "status": "UNKNOWN", "code": "TABLE_REVIEW_MISSING"}
            elif not isinstance(data, dict):
                output["table_results"][name] = {
                    "status": "ALERT", "code": "INVALID_TABLE_REVIEW"}
            else:
                try:
                    output["table_results"][name] = review_docx_tables(
                        authorized=output["policy_results"].get(
                            name, {"status": "UNKNOWN"}), **data)
                    # The signed v1 event grant contains no cell IDs or
                    # before/after values. Never certify a caller-provided
                    # allowlist as cryptographically approved specific edits.
                    review_result = output["table_results"][name]
                    if (review_result["status"] == "PASS_SCOPED"
                            and review_result.get("changed")):
                        signed_scope = output["policy_results"].get(name, {}).get("change_scope")
                        expected_scope = {
                            "type": "docx_cells",
                            "changes": [
                                {"cell": key, "before": pair[0], "after": pair[1]}
                                for key, pair in sorted(data.get("allowed_changes", {}).items())
                            ],
                        }
                        if signed_scope != expected_scope:
                            output["table_results"][name] = {
                                **review_result,
                                "status": "UNKNOWN" if signed_scope is None else "ALERT",
                                "code": ("SIGNED_TABLE_CHANGE_SCOPE_UNVERIFIED"
                                         if signed_scope is None
                                         else "SIGNED_TABLE_CHANGE_SCOPE_MISMATCH"),
                            }
                except (TypeError, ValueError):
                    output["table_results"][name] = {
                        "status": "ALERT", "code": "INVALID_TABLE_REVIEW"}
        if any(r["status"] == "ALERT"
               for r in output["table_results"].values()):
            output["table_status"] = "ALERT"
            output["verdict"] = "ALERT"
        elif output["table_results"] and all(
                r["status"] == "PASS_SCOPED"
                for r in output["table_results"].values()):
            output["table_status"] = "PASS_SCOPED"
        else:
            output["table_status"] = "UNKNOWN"
    return output
