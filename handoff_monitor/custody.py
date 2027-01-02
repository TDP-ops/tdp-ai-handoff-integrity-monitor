"""Lot 5: combine V0 local evaluation with receiver-signed evidence safely.

Never upgrade a local PASS or a valid key signature to a claim of authenticated
remote delivery. The independent verifier context must be caller-provisioned.
"""
from .core import observe_file
from . import compare_handoff_complete_validated


def _compare_handoff_with_receipts(
        plan, sent, received, *, sender_files=None, receiver_files=None,
        registry=None, receipts=None, expected_receiver_id=None,
        reference_files=None, history=None, policy_grants=None):
    """Report local integrity and independently checked signed receipts.

    The registry is verifier-owned; never pass a registry controlled by the
    sender/recipient. Only an independently observed sender file provides the
    digest to which the receiver receipt is bound. This local demonstration
    cannot authenticate physical separation of hosts or operators.
    """
    local = compare_handoff_complete_validated(
        plan, sent, received, sender_files=sender_files,
        receiver_files=receiver_files, reference_files=reference_files,
        history=history, policy_grants=policy_grants)
    results = {}
    if local["verdict"] == "ALERT":
        return {
            "verdict": "ALERT", "local_verdict": "ALERT",
            "custody_status": "NOT_EVALUATED",
            "receipt_results": results, "local_result": local,
        }

    # Treat absent or invalid custody configuration as lack of evidence;
    # never let receipt validation accept unsigned/manifest-only claims.
    if (registry is None or not callable(getattr(registry, "verify_and_record", None))
            or not isinstance(receipts, dict)
            or not isinstance(sender_files, dict)
            or not isinstance(expected_receiver_id, str)
            or not expected_receiver_id):
        return {
            "verdict": "UNKNOWN", "local_verdict": local["verdict"],
            "custody_status": "UNKNOWN", "receipt_results": results,
            "local_result": local,
        }

    inventory = received.get("artifacts", [])
    if not isinstance(inventory, list):
        return {
            "verdict": "ALERT", "local_verdict": local["verdict"],
            "custody_status": "ALERT", "receipt_results": results,
            "local_result": local,
        }
    required_ids = set()
    for contract in plan.get("contracts", []):
        if (contract.get("contract_id") == sent.get("contract_id")
                and contract.get("version") == sent.get("contract_version")
                and contract.get("from_step") == sent.get("from_step")
                and contract.get("to_step") == sent.get("to_step")):
            required_ids.update(contract.get("required_artifact_ids", []))
    required_ids.update(a.get("artifact_id") for a in inventory if a.get("required") is True)
    # A receipt may only assert a uniquely identified recipient artifact.
    by_id = {a["artifact_id"]: a for a in inventory if isinstance(a, dict) and "artifact_id" in a}
    if not required_ids or set(receipts) - set(by_id):
        return {
            "verdict": "ALERT" if set(receipts) - set(by_id) else "UNKNOWN",
            "local_verdict": local["verdict"],
            "custody_status": "ALERT" if set(receipts) - set(by_id) else "UNKNOWN",
            "receipt_results": results, "local_result": local,
        }

    for aid in sorted(required_ids):
        artifact = by_id.get(aid)
        receipt = receipts.get(aid)
        sender_path = sender_files.get(aid)
        if artifact is None or receipt is None:
            results[aid] = {"status": "UNKNOWN", "reason": "required_evidence_missing"}
            continue
        if sender_path is None:
            results[aid] = {"status": "UNKNOWN", "reason": "sender_bytes_unavailable"}
            continue
        try:
            sha, size = observe_file(sender_path)
        except (OSError, ValueError, TypeError):
            results[aid] = {"status": "UNKNOWN", "reason": "sender_bytes_unavailable"}
            continue
        if (artifact.get("content_sha256") != sha
                or artifact.get("size_bytes") not in (None, size)):
            results[aid] = {"status": "ALERT", "reason": "sender_manifest_mismatch"}
            continue
        expected = {
            "receiver_id": expected_receiver_id,
            "content_sha256": sha,
            "size_bytes": size,
            "run_id": plan["run_id"],
            "handoff_id": sent["handoff_id"],
            "contract_id": sent["contract_id"],
            "contract_version": sent["contract_version"],
            "from_step": sent["from_step"],
            "to_step": sent["to_step"],
            "sent_event_id": sent["event_id"],
            "received_event_id": received["event_id"],
            "artifact_id": aid,
            "artifact_version_id": artifact["artifact_version_id"],
            "attempt_number": received.get("attempt_number", 1),
        }
        results[aid] = registry.verify_and_record(receipt, expected=expected)

    statuses = [result["status"] for result in results.values()]
    if "ALERT" in statuses:
        custody_status = "ALERT"
        verdict = "ALERT"
    elif len(statuses) == len(required_ids) and all(
            x == "VERIFIED_SIGNATURE" for x in statuses):
        custody_status = "VERIFIED_SIGNATURES"
        # The independent remote deployment / key-provisioning boundary has
        # not been demonstrated, and the local comparator may be UNKNOWN.
        verdict = "UNKNOWN"
    else:
        custody_status = "UNKNOWN"
        verdict = "UNKNOWN"
    return {
        "verdict": verdict, "local_verdict": local["verdict"],
        "custody_status": custody_status, "receipt_results": results,
        "local_result": local,
    }



def compare_handoff_with_custody(
        plan, sent, received, *, sender_files=None, receiver_files=None,
        registry=None, receipts=None, outcome_reports=None,
        expected_receiver_id=None, reference_files=None,
        history=None, policy_grants=None):
    """Combine the existing receipt check with signed receiver outcomes.

    A signed NOT_RECEIVED/INCOMPLETE/INTEGRITY_MISMATCH is an explicit
    receiver-local ALERT, not proof of the precise transport failure location.
    Missing receiver response is UNKNOWN, never fabricated NOT_RECEIVED.
    Positive outcomes confirm signed local inspection, not remote custody.
    """
    base = _compare_handoff_with_receipts(
        plan, sent, received, sender_files=sender_files,
        receiver_files=receiver_files, registry=registry,
        receipts=receipts, expected_receiver_id=expected_receiver_id,
        reference_files=reference_files, history=history,
        policy_grants=policy_grants)
    if outcome_reports is None:
        return base
    base["outcome_results"] = {}
    base["receiver_status"] = "UNKNOWN"
    if not isinstance(outcome_reports, dict):
        base["verdict"] = "ALERT"
        base["receiver_status"] = "INVALID_OUTCOME_REPORTS"
        return base
    # Preserve an existing local ALERT without attributing it to receiver B.
    if base["local_verdict"] == "ALERT":
        base["receiver_status"] = "NOT_EVALUATED_LOCAL_ALERT"
        return base
    # Never make independently signed reports legitimize invalid manifests.
    if any(f.get("code") == "INVALID_MANIFEST"
           for f in base["local_result"].get("findings", [])):
        base["receiver_status"] = "NOT_EVALUATED_INVALID_MANIFEST"
        return base
    if (registry is None
            or not callable(getattr(registry, "verify_outcome_and_record", None))
            or not isinstance(sender_files, dict)
            or not isinstance(expected_receiver_id, str)
            or not expected_receiver_id):
        base["receiver_status"] = "OUTCOME_VERIFIER_UNAVAILABLE"
        return base

    contracts = [
        c for c in plan.get("contracts", [])
        if (c.get("contract_id"), c.get("version"),
            c.get("from_step"), c.get("to_step")) == (
                sent.get("contract_id"), sent.get("contract_version"),
                sent.get("from_step"), sent.get("to_step"))]
    if len(contracts) != 1:
        base["verdict"] = "ALERT"
        base["receiver_status"] = "CONTRACT_MISMATCH"
        return base
    required_ids = set(contracts[0].get("required_artifact_ids", []))
    sent_artifacts = {
        a["artifact_id"]: a for a in sent["artifacts"]
    }
    required_ids.update(a["artifact_id"] for a in sent["artifacts"]
                        if a["required"])
    required_ids.update(a["artifact_id"] for a in received["artifacts"]
                        if a["required"])
    # Enforce independent expected identity and one evidence type per item.
    if (set(outcome_reports) - set(sent_artifacts)
            or set(outcome_reports) & set(receipts or {})):
        base["verdict"] = "ALERT"
        base["receiver_status"] = "OUTCOME_EVIDENCE_CONFLICT"
        return base

    for aid in sorted(required_ids):
        report = outcome_reports.get(aid)
        if report is None:
            base["outcome_results"][aid] = {
                "status": "UNKNOWN", "code": "RECEIVER_REPORT_MISSING",
                "reason": "No signed report received from the recipient"}
            continue
        path = sender_files.get(aid)
        if path is None or aid not in sent_artifacts:
            base["outcome_results"][aid] = {
                "status": "UNKNOWN", "code": "EXPECTED_SENDER_BYTES_UNAVAILABLE"}
            continue
        try:
            sha, size = observe_file(path)
        except (OSError, ValueError, TypeError):
            base["outcome_results"][aid] = {
                "status": "UNKNOWN", "code": "EXPECTED_SENDER_BYTES_UNAVAILABLE"}
            continue
        sender_artifact = sent_artifacts[aid]
        if (sender_artifact.get("content_sha256") != sha
                or sender_artifact.get("size_bytes") not in (None, size)):
            base["outcome_results"][aid] = {
                "status": "ALERT", "code": "SENDER_MANIFEST_MISMATCH"}
            continue
        expected = {
            "receiver_id": expected_receiver_id,
            "run_id": sent["run_id"], "handoff_id": sent["handoff_id"],
            "artifact_id": aid, "expected_sha256": sha,
            "expected_size": size,
        }
        observed = registry.verify_outcome_and_record(
            report, expected=expected)
        base["outcome_results"][aid] = dict(observed, stage="receiver_observation")

    statuses = [r["status"] for r in base["outcome_results"].values()]
    failures = {
        aid: r["code"] for aid, r in base["outcome_results"].items()
        if r["status"] == "ALERT" and r.get("code")
    }
    base["receiver_failure_codes"] = failures
    if "ALERT" in statuses:
        base["receiver_status"] = "ALERT"
        base["verdict"] = "ALERT"
    elif (required_ids
          and len(statuses) == len(required_ids)
          and all(x == "VERIFIED_LOCAL_RECEIPT" for x in statuses)):
        base["receiver_status"] = "VERIFIED_LOCAL_RECEIPTS"
        # An observed local file is not an authenticated remote delivery.
    else:
        base["receiver_status"] = "UNKNOWN"
    return base


def compare_transfer_evidence(plan, sent, *, registry, evidence_by_artifact,
                              expected_sender_id, expected_receiver_id, collected=False,
                              instruction_registry=None, instruction_snapshots=None):
    """Correlate independently pinned sender and receiver observations.

    This scoped result does not replace the core integrity or policy verdict.
    """
    from .validation import _validators

    def result(status, code, artifacts=None):
        return {"status": status, "code": code, "artifacts": artifacts or {}}

    validators = _validators()
    if (not validators["run_plan"].is_valid(plan)
            or not validators["event"].is_valid(sent)
            or sent["manifest_role"] != "sent"
            or sent["run_id"] != plan["run_id"]):
        return result("ALERT", "INVALID_MANIFEST")
    contracts = [c for c in plan["contracts"] if (
        c["contract_id"], c["version"], c["from_step"], c["to_step"]) == (
        sent["contract_id"], sent["contract_version"], sent["from_step"], sent["to_step"])]
    if len(contracts) != 1 or sent.get("attempt_number", 1) > contracts[0].get("max_attempts", 1):
        return result("ALERT", "CONTRACT_MISMATCH")
    from .transport_adapter import TransferRun
    direct = collected and isinstance(registry, TransferRun) and registry.direct_observation
    if (not (direct or callable(getattr(registry, "verify_transfer_event", None)))
            or not isinstance(expected_sender_id, str) or not expected_sender_id
            or not isinstance(expected_receiver_id, str) or not expected_receiver_id):
        return result("UNKNOWN", "TRANSFER_VERIFIER_UNAVAILABLE")
    if collected:
        if evidence_by_artifact is not None:
            return result("ALERT", "AMBIGUOUS_TRANSFER_EVIDENCE_MODE")
        evidence_by_artifact = {}
    if not isinstance(evidence_by_artifact, dict):
        return result("ALERT", "INVALID_TRANSFER_EVIDENCE")
    inventory = {a["artifact_id"]: a for a in sent["artifacts"]}
    if len(inventory) != len(sent["artifacts"]) or set(evidence_by_artifact) - set(inventory):
        return result("ALERT", "TRANSFER_INVENTORY_MISMATCH")
    required = set(contracts[0]["required_artifact_ids"])
    required.update(a["artifact_id"] for a in sent["artifacts"] if a["required"])
    results = {}
    from .instruction_registry import InstructionRegistry

    def track_instructions(artifact, outcome, dispatch, arrival, source_ids=None):
        nonlocal instruction_registry
        if not any(report is not None and "instructions" in report["body"]
                   for report in (dispatch, arrival)):
            return
        if instruction_registry is None:
            instruction_registry = InstructionRegistry(plan["run_id"])
        if not isinstance(instruction_registry, InstructionRegistry):
            outcome["instruction_integrity"] = {
                "status": "ALERT", "reason": "instruction_registry_invalid"}
            return
        outcome["instruction_integrity"] = instruction_registry._record_authenticated_transfer(
            plan=plan, sent=sent, artifact=artifact, dispatch=dispatch, arrival=arrival,
            **({"authentication": "VERIFIED_DIRECT_OBSERVATION"} if direct else {}),
            source_ids=source_ids,
            **({"snapshots": instruction_snapshots.get(artifact["artifact_id"], {})}
               if instruction_snapshots is not None else {}))

    for aid in sorted(required | (set(inventory) if collected else set(evidence_by_artifact))):
        artifact = inventory.get(aid)
        bundle = evidence_by_artifact.get(aid)
        if artifact is None:
            results[aid] = result("ALERT", "REQUIRED_SENDER_ARTIFACT_MISSING")
            continue
        if collected:
            checks = read_collected_transfer_checks(
                plan, sent, registry=registry, artifact_id=aid,
                expected_sender_id=expected_sender_id,
                expected_receiver_id=expected_receiver_id)
            results[aid] = correlate_collected_transfer_checks(checks)
            track_instructions(artifact, results[aid],
                checks["dispatch"].get("dispatch") if checks["dispatch"].get(
                    "authentication_status") in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION") else None,
                checks["arrival"].get("arrival") if checks["arrival"].get(
                    "authentication_status") in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION") else None,
                source_ids={"sent": checks["dispatch"].get("source_id"),
                            "received": checks["arrival"].get("source_id")})
            continue
        if bundle is None:
            results[aid] = result("UNKNOWN", "TRANSFER_EVIDENCE_MISSING")
            continue
        if not isinstance(bundle, dict) or set(bundle) - {"observation", "dispatch", "arrival"}:
            results[aid] = result("ALERT", "INVALID_TRANSFER_EVIDENCE")
            continue
        context = {k: sent[k] for k in (
            "run_id", "handoff_id", "contract_id", "contract_version", "from_step", "to_step")}
        context.update(sent_event_id=sent["event_id"], artifact_id=aid,
                       artifact_version_id=artifact["artifact_version_id"],
                       attempt_number=sent.get("attempt_number", 1),
                       retry_of_handoff_id=sent.get("retry_of_handoff_id"))
        source = dict(context, sender_id=expected_sender_id)
        if artifact.get("content_sha256") is None or artifact.get("size_bytes") is None:
            results[aid] = result("UNKNOWN", "EXPECTED_SENDER_MEASUREMENT_MISSING")
            continue
        source.update(content_sha256=artifact["content_sha256"],
                      size_bytes=artifact["size_bytes"])
        checks = {}
        for name, stage, expected in (
                ("observation", "sender_local_observation", source),
                ("dispatch", "sender_dispatch", source),
                ("arrival", "receiver_arrival", dict(context, receiver_id=expected_receiver_id))):
            report = bundle.get(name)
            if report is None:
                checks[name] = {"status": "UNKNOWN", "reason": name + "_missing"}
                continue
            checks[name] = registry.verify_transfer_event(report, stage=stage, expected=expected)
        statuses = [check["status"] for check in checks.values()]
        if "ALERT" in statuses:
            status, code = "ALERT", "TRANSFER_EVIDENCE_INVALID"
        else:
            dispatch = checks["dispatch"]
            arrival = checks["arrival"]
            observed = arrival["status"] == "VERIFIED_SIGNATURE" and arrival.get("code") == "ARRIVAL_OBSERVED"
            from .sender_adapter import classify_collected_dispatch
            dispatch_result = classify_collected_dispatch({**dispatch, "dispatch": bundle.get("dispatch") or {}})
            rejected = dispatch_result.get("dispatch_status") == "TRANSPORT_REJECTED"
            dispatch["egress_status"] = dispatch_result.get("dispatch_status")
            dispatch["egress_reason"] = dispatch_result.get("reason")
            if dispatch_result.get("reason") == "dispatch_bytes_mismatch":
                status, code = "ALERT", "TRANSFER_BYTES_MISMATCH"
            elif observed and rejected:
                status, code = "ALERT", "TRANSFER_EVIDENCE_CONFLICT"
            elif rejected:
                status, code = "ALERT", "TRANSPORT_REJECTED"
            elif arrival["status"] == "VERIFIED_SIGNATURE" and arrival.get("code") == "ARRIVAL_REJECTED":
                status, code = "ALERT", "ARRIVAL_REJECTED"
            elif all(s == "VERIFIED_SIGNATURE" for s in statuses):
                a = bundle["observation"]["body"]
                d = bundle["dispatch"]["body"]
                b = bundle["arrival"]["body"]
                if a["observation_id"] != d["observation_id"] or a["key_id"] != d["key_id"]:
                    status, code = "ALERT", "SENDER_OBSERVATION_CONFLICT"
                elif observed and (b["content_sha256"], b["size_bytes"]) != (
                        a["content_sha256"], a["size_bytes"]):
                    status, code = "ALERT", "TRANSFER_BYTES_MISMATCH"
                elif observed and dispatch_result["status"] == "VERIFIED" and (
                        d["egress"]["content_sha256"], d["egress"]["size_bytes"]) == (
                        b["content_sha256"], b["size_bytes"]):
                    status, code = "VERIFIED", "MATCHING_TRANSFER_OBSERVATIONS"
                else:
                    status, code = "UNKNOWN", "TRANSFER_OUTCOME_UNCONFIRMED"
            else:
                status, code = "UNKNOWN", "TRANSFER_EVIDENCE_INCOMPLETE"
        results[aid] = {"status": status, "code": code, "checks": checks}
        track_instructions(artifact, results[aid],
            bundle.get("dispatch") if checks["dispatch"]["status"] == "VERIFIED_SIGNATURE" else None,
            bundle.get("arrival") if checks["arrival"]["status"] == "VERIFIED_SIGNATURE" else None)
    if any(r["status"] == "ALERT" for r in results.values()):
        return result("ALERT", "TRANSFER_ALERT", results)
    if results and all(r["status"] == "VERIFIED" for r in results.values()):
        return result("VERIFIED", "MATCHING_TRANSFER_OBSERVATIONS", results)
    return result("UNKNOWN", "TRANSFER_UNCONFIRMED", results)


def read_collected_transfer_checks(plan, sent, *, registry, artifact_id,
                                   expected_sender_id, expected_receiver_id):
    """Retrieve both passive checks for the same expected artifact.

    Preserve each scoped result and original signed report. Do not consume
    pending evidence, synthesize an observation, or issue a custody verdict.
    """
    from .sender_adapter import verify_collected_dispatch
    from .receiver_adapter import verify_collected_arrival

    dispatch = verify_collected_dispatch(
        plan=plan, sent=sent, artifact_id=artifact_id,
        sender_id=expected_sender_id, registry=registry)
    arrival = verify_collected_arrival(
        plan=plan, sent=sent, artifact_id=artifact_id,
        receiver_id=expected_receiver_id, registry=registry)
    checks = {"dispatch": dispatch, "arrival": arrival}
    if registry is not None:
        rejection = read_collected_rejection_check(
            registry=registry, arrival=arrival,
            expected_sender_id=expected_sender_id,
            expected_receiver_id=expected_receiver_id)
        # An absent optional rejection report is not a missing delivery stage.
        if rejection["status"] != "UNKNOWN":
            checks["rejection"] = rejection
    return checks


def read_collected_rejection_check(*, registry, arrival, expected_sender_id,
                                   expected_receiver_id):
    """Retrieve rejection evidence bound to an authenticated arrival."""
    from .transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS, TransferRun

    authentication = arrival.get("authentication_status")
    if registry is None or authentication not in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION"):
        return {"status": "UNKNOWN", "reason": "authenticated_arrival_unavailable"}
    body = arrival.get("arrival", {}).get("body", {})
    if body.get("code") != "ARRIVAL_OBSERVED" or not all(
            field in body for field in TRANSFER_EVENT_CONTEXT_FIELDS):
        return {"status": "UNKNOWN", "reason": "observed_arrival_unavailable"}
    context = {field: body[field] for field in TRANSFER_EVENT_CONTEXT_FIELDS}
    if isinstance(registry, TransferRun) and registry.direct_observation:
        check = registry._read_direct_observation(
            "rejection", dict(context, receiver_id=expected_receiver_id))
        if check["status"] != "VERIFIED_DIRECT_OBSERVATION":
            return check
        rejection = check["rejection"]
    else:
        pair = registry.match_pending_transfer(
            context=context, expected_sender_id=expected_sender_id,
            expected_receiver_id=expected_receiver_id)
        rejection = pair.get("evidence", {}).get("rejection")
        if pair.get("status") == "ALERT":
            return {"status": "ALERT", "reason": pair.get("reason")}
        if not rejection or pair.get("checks", {}).get("rejection", {}).get(
                "status") != "VERIFIED_SIGNATURE":
            return {"status": "UNKNOWN", "reason": "rejection_evidence_unavailable"}
    if any(rejection["body"].get(field) != body.get(field) for field in (
            "arrival_id", "content_sha256", "size_bytes", "receiver_id")):
        return {"status": "ALERT", "reason": "rejection_arrival_conflict"}
    return {"status": "VERIFIED", "authentication_status": authentication,
            "rejection": rejection}


def correlate_collected_transfer_checks(checks):
    """Correlate independently authenticated, context-bound reports."""
    dispatch, arrival = checks["dispatch"], checks["arrival"]

    def result(status, code):
        return {"status": status, "code": code, "checks": checks,
                "scope": "collected_dispatch_and_arrival",
                "unconfirmed_stages": [name for name, check in checks.items()
                                       if check["status"] == "UNKNOWN"],
                "stage_reasons": {name: check.get("reason")
                                  for name, check in checks.items()}}

    dcode = dispatch.get("dispatch_status")
    acode = arrival.get("arrival_status")
    d_authenticated = dispatch.get("authentication_status") in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION")
    a_authenticated = arrival.get("authentication_status") in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION")
    # An authenticated observed arrival can contradict rejection even when
    # the received bytes fail the expected measurement comparison.
    observed = (a_authenticated and arrival.get("code") == "ARRIVAL_OBSERVED")
    rejected = d_authenticated and dcode == "TRANSPORT_REJECTED"
    if rejected and observed:
        return result("ALERT", "TRANSFER_EVIDENCE_CONFLICT")
    if (arrival.get("reason") == "arrival_bytes_mismatch"
            or dispatch.get("reason") == "dispatch_bytes_mismatch"):
        return result("ALERT", "TRANSFER_BYTES_MISMATCH")
    if rejected:
        return result("ALERT", "TRANSPORT_REJECTED")
    if a_authenticated and acode == "ARRIVAL_REJECTED":
        return result("ALERT", "ARRIVAL_REJECTED")
    if dispatch["status"] == "ALERT" or arrival["status"] == "ALERT":
        return result("ALERT", "TRANSFER_EVIDENCE_INVALID")
    rejection = checks.get("rejection", {})
    if rejection.get("status") == "ALERT":
        return result("ALERT", "REJECTION_EVIDENCE_INVALID")
    if (observed and rejection.get("status") == "VERIFIED"
            and rejection.get("authentication_status") in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION")):
        outcome = result("ALERT", "ARTIFACT_REJECTED")
        reason = rejection["rejection"]["body"].get("reason")
        if reason is not None:
            outcome["reported_rejection_reason"] = reason
        return outcome
    if dispatch["status"] == "UNKNOWN" and arrival["status"] == "UNKNOWN":
        return result("UNKNOWN", "TRANSFER_EVIDENCE_INCOMPLETE")
    if dispatch["status"] != "VERIFIED":
        return result("UNKNOWN", "DISPATCH_UNCONFIRMED")
    if arrival["status"] != "VERIFIED":
        return result("UNKNOWN", "ARRIVAL_UNCONFIRMED")
    a = dispatch["dispatch"]["body"]
    b = arrival["arrival"]["body"]
    from .transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS
    if any(a[k] != b[k] for k in TRANSFER_EVENT_CONTEXT_FIELDS):
        return result("ALERT", "TRANSFER_CONTEXT_MISMATCH")
    if (a["egress"]["content_sha256"], a["egress"]["size_bytes"]) != (b["content_sha256"], b["size_bytes"]):
        return result("ALERT", "TRANSFER_BYTES_MISMATCH")
    return result("VERIFIED", "MATCHING_COLLECTED_TRANSFER_OBSERVATIONS")

