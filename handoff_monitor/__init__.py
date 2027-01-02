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
                                       formula_change_policies=None, transfer_evidence=None,
                                       transfer_registry=None, expected_sender_id=None,
                                       expected_receiver_id=None, collected_transfer=False,
                                       instruction_registry=None, instruction_snapshots=None, **kwargs):
    """Recommended schema-first single-hop API with local format evidence.

    Performs existing strict validation, then scoped local format, PDF,
    DOCX-order and XLSX-formula diagnostics. Only independently observed
    defects can strengthen ALERT; successful scoped checks cannot create
    a false global PASS or authenticate remote receipt.

    The historical compare_handoff_validated remains available for exact
    legacy behavior and the frozen 155-case benchmark.
    """
    from .format_handoff import compare_handoff_with_format_health
    local = compare_handoff_with_format_health(
        plan, sent, received,
        sender_files=sender_files, receiver_files=receiver_files,
        formula_change_policies=formula_change_policies, **kwargs)
    if (transfer_evidence is None and not collected_transfer) or local['verdict'] == 'ALERT':
        return local
    from .custody import compare_transfer_evidence
    from .core import merge_transfer_result
    transfer = compare_transfer_evidence(
        plan, sent, registry=transfer_registry, evidence_by_artifact=transfer_evidence,
        expected_sender_id=expected_sender_id, expected_receiver_id=expected_receiver_id,
        collected=collected_transfer, instruction_registry=instruction_registry,
        **({"instruction_snapshots": instruction_snapshots} if instruction_snapshots is not None else {}))
    return merge_transfer_result(local, transfer, received=received,
                                 sender_files=sender_files)


def compare_handoff_with_summary_validated(plan, sent, received, *, summary_review, **kwargs):
    """Schema-first local handoff comparison with scoped summary findings."""
    from .validation import compare_handoff_with_summary_validated as validated
    return validated(plan, sent, received, summary_review=summary_review, **kwargs)


def compare_journey_complete_validated(
        plan, handoffs, *, file_evidence=None,
        outcome_reports_by_handoff=None, receiver_registry=None,
        receiver_ids_by_handoff=None, transfer_evidence_by_handoff=None,
        transfer_registry=None, sender_ids_by_handoff=None, collected_transfer=False,
        instruction_registry=None, instruction_snapshots=None,
        native_payloads=None, native_technical_contract_ids=()):
    """Validated multi-hop format and optional signed receiver observations."""
    from .journey_complete import compare_journey_complete_validated as validated
    return validated(
        plan, handoffs, file_evidence=file_evidence,
        outcome_reports_by_handoff=outcome_reports_by_handoff,
        receiver_registry=receiver_registry,
        receiver_ids_by_handoff=receiver_ids_by_handoff,
        transfer_evidence_by_handoff=transfer_evidence_by_handoff,
        transfer_registry=transfer_registry, sender_ids_by_handoff=sender_ids_by_handoff,
        collected_transfer=collected_transfer, instruction_registry=instruction_registry,
        native_payloads=native_payloads, native_technical_contract_ids=native_technical_contract_ids,
        **({"instruction_snapshots": instruction_snapshots} if instruction_snapshots is not None else {}))


def compare_journey_validated(plan, handoffs, *, file_evidence=None):
    """Schema-first linear journey comparison (requires jsonschema)."""
    from .validation import compare_journey_validated as validated
    return validated(plan, handoffs, file_evidence=file_evidence)


def observe_dispatch(*, plan, sent, artifact_id, file_path,
                     sender_id, key_id, private_key, dispatch, observe_egress=None):
    """Public sender boundary: observe outgoing transport bytes separately from its report."""
    from .sender_adapter import observe_dispatch as observe
    return observe(
        plan=plan, sent=sent, artifact_id=artifact_id, file_path=file_path,
        sender_id=sender_id, key_id=key_id, private_key=private_key,
        dispatch=dispatch, observe_egress=observe_egress)


def observe_arrival(*, plan, sent, artifact_id, receiver_id, key_id,
                    private_key, receive):
    """Public receiver boundary: invoke the configured receiver and sign its observation."""
    from .receiver_adapter import observe_arrival as observe
    return observe(
        plan=plan, sent=sent, artifact_id=artifact_id, receiver_id=receiver_id,
        key_id=key_id, private_key=private_key, receive=receive)


def execute_authorized_transformation(*, instruction_registry, grant_id,
                                      source_file, incoming, plan, handoff,
                                      action, expected_agent_id,
                                      trusted_issuer_keys, issuer_policy_scope,
                                      revoked_policy_refs, revoked_issuer_keys,
                                      execute):
    """Invoke a trusted execution callback only after capture and authorization.

    The callback receives immutable authenticated input bytes. Its output
    is not verified here; authenticated output capture and closure follow.
    """
    if not isinstance(instruction_registry, InstructionRegistry) or not callable(execute):
        return {"status": "ALERT", "code": "INVALID_EXECUTION_CONFIGURATION",
                "decision": "BLOCK"}
    decision = instruction_registry.capture_authorized_input(
        grant_id, source_file=source_file, incoming=incoming, plan=plan,
        handoff=handoff, action=action, expected_agent_id=expected_agent_id,
        trusted_issuer_keys=trusted_issuer_keys, issuer_policy_scope=issuer_policy_scope,
        revoked_policy_refs=revoked_policy_refs, revoked_issuer_keys=revoked_issuer_keys)
    if decision["decision"] != "ALLOW":
        return decision
    data = instruction_registry.get(grant_id)["before_capture"]["data"]
    try:
        output = execute(data)
    except Exception as exc:
        return {"status": "ERROR", "code": "AUTHORIZED_EXECUTION_FAILED",
                "error_type": type(exc).__name__, "grant_id": grant_id}
    return {"status": "EXECUTED_UNVERIFIED", "grant_id": grant_id,
            "output": output}


def capture_authorized_output(*, instruction_registry, grant_id,
                              result_file, outgoing):
    """Capture output against authenticated dispatch and arrival evidence.

    Capture alone does not establish that the authorized transformation
    was correctly executed, and does not close the instruction.
    """
    if not isinstance(instruction_registry, InstructionRegistry):
        return {"status": "ALERT", "code": "INVALID_INSTRUCTION_REGISTRY"}
    return instruction_registry.capture_after(
        grant_id, result_file=result_file, outgoing=outgoing)


def finalize_authorized_transformation(*, instruction_registry, grant_id,
                                       result_file, outgoing):
    """Capture authenticated output and close only a verified transformation."""
    capture = capture_authorized_output(
        instruction_registry=instruction_registry, grant_id=grant_id,
        result_file=result_file, outgoing=outgoing)
    if capture["status"] != "CAPTURED":
        return capture
    closure = instruction_registry.close_verified(grant_id)
    return dict(closure, capture=capture)


def inspect_transfer_sources(sources):
    """Inspect authorized log sources without reading transfer evidence."""
    from .transport_adapter import inspect_transfer_sources as inspect
    return inspect(sources)


def create_authenticated_transfer_collector(sources, *, registry, expected_context,
                                            max_bytes=32 * 1024 * 1024):
    """Connect authorized native logs to the verifier's existing trust registry.

    Expected context must come from the verifier, not from untrusted log
    claims. Collection retains authenticated evidence for later comparison.
    """
    from .transport_adapter import TransferLogCollector
    if registry is None or any(
            not callable(getattr(registry, name, None)) for name in (
                "authenticate_collected_event", "load_transfer_checkpoint",
                "save_transfer_checkpoint")):
        raise TypeError("An authenticated transfer registry is required")
    if not callable(expected_context):
        raise TypeError("A verifier-controlled expected context is required")
    return TransferLogCollector(
        sources, registry=registry, expected_context=expected_context,
        max_bytes=max_bytes)


def verify_collected_transfers(run, *, sources=None, registry=None, related_runs=(),
                               max_bytes=32 * 1024 * 1024,
                               policy_approvals=None, trusted_issuer_keys=None,
                               issuer_policy_scope=None, revoked_policy_refs=None,
                               revoked_issuer_keys=None, policy_approvals_by_handoff=None,
                               instruction_registry=None):
    """Verify a connected native run without user-supplied manifest files."""
    from .transport_adapter import TransferRun
    from .core import finding

    if not isinstance(run, TransferRun):
        return {"verdict": "ALERT", "findings": [
            finding("INVALID_NATIVE_TRANSFER_INPUTS", "ALERT")], "collection_results": {}}
    try:
        if run.direct_observation:
            if sources is not None or registry is not None:
                raise ValueError("Direct observation cannot import external evidence")
            registry = run
        elif sources is None or registry is None or isinstance(registry, TransferRun):
            raise ValueError("External observation requires sources and a trust registry")
        native = run.verification_inputs(related_runs=related_runs, _include_payloads=True)
    except (ValueError, TypeError, KeyError) as exc:
        return {"verdict": "ALERT", "findings": [
            finding("INVALID_NATIVE_TRANSFER_CONTEXT", "ALERT",
                    explanation=str(exc))], "collection_results": {}}
    except LookupError as exc:
        return {"verdict": "UNKNOWN", "findings": [
            finding("NATIVE_TRANSFER_OBSERVATION_MISSING", "UNKNOWN",
                    explanation=str(exc))], "collection_results": {}}
    # Existing format validators consume file paths. Give them the historical
    # observed bytes, not a working file a later agent may have overwritten.
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from uuid import uuid4
    try:
        with TemporaryDirectory(prefix="handoff-native-") as directory:
            for hid, artifacts in native["native_payloads"].items():
                paths = native["file_evidence"][hid]
                for aid, payloads in artifacts.items():
                    for side, data in payloads.items():
                        role = "sender_files" if side == "sent" else "receiver_files"
                        mapping = paths.setdefault(role, {})
                        suffix = Path(mapping[aid]).suffix if aid in mapping else ""
                        path = Path(directory) / (uuid4().hex + suffix)
                        path.write_bytes(data)
                        mapping[aid] = path
            return _verify_collected_transfers(
                **native, sources=sources, registry=registry, max_bytes=max_bytes,
                policy_approvals=policy_approvals, trusted_issuer_keys=trusted_issuer_keys,
                issuer_policy_scope=issuer_policy_scope, revoked_policy_refs=revoked_policy_refs,
                revoked_issuer_keys=revoked_issuer_keys,
                policy_approvals_by_handoff=policy_approvals_by_handoff,
                instruction_registry=instruction_registry)
    except OSError as exc:
        return {"verdict": "ERROR", "findings": [], "collection_results": {},
                "technical_errors": [{"status": "ERROR", "code": "NATIVE_CAPTURE_IO_ERROR",
                                      "error_type": type(exc).__name__}]}


def _verify_collected_transfers(plan, handoffs, *, sources, registry,
                                sender_ids_by_handoff, receiver_ids_by_handoff,
                                file_evidence=None, max_bytes=32 * 1024 * 1024,
                                policy_approvals=None, trusted_issuer_keys=None,
                                issuer_policy_scope=None, revoked_policy_refs=None,
                                revoked_issuer_keys=None, policy_approvals_by_handoff=None,
                                instruction_registry=None, instruction_snapshots=None,
                                native_payloads=None, native_technical_contract_ids=()):
    """Internal verifier for resolved manifests and deterministic replay fixtures."""
    from .validation import _validators
    from .transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS, TransferRun
    from .core import finding

    validators = _validators()
    if (not validators["run_plan"].is_valid(plan)
            or not isinstance(handoffs, list) or not handoffs
            or any(not isinstance(hop, dict)
                   or not validators["event"].is_valid(hop.get("sent"))
                   or not validators["event"].is_valid(hop.get("received"))
                   or hop["sent"]["manifest_role"] != "sent"
                   or hop["sent"]["run_id"] != plan["run_id"]
                   for hop in handoffs)):
        return {"verdict": "ALERT", "findings": [
            finding("INVALID_MANIFEST", "ALERT")], "collection_results": {}}
    ids = [hop["sent"]["handoff_id"] for hop in handoffs]
    if (len(set(ids)) != len(ids)
            or any(not isinstance(mapping, dict) or set(mapping) != set(ids)
                   or any(not isinstance(value, str) or not value
                          for value in mapping.values())
                   for mapping in (sender_ids_by_handoff, receiver_ids_by_handoff))):
        return {"verdict": "ALERT", "findings": [
            finding("INVALID_TRANSFER_CONFIGURATION", "ALERT")],
            "collection_results": {}}

    expected = {}
    for hop in handoffs:
        sent = hop["sent"]
        hid = sent["handoff_id"]
        for artifact in sent["artifacts"]:
            aid = artifact["artifact_id"]
            context = {key: sent[key] for key in (
                "run_id", "handoff_id", "contract_id", "contract_version",
                "from_step", "to_step")}
            context.update(sent_event_id=sent["event_id"], artifact_id=aid,
                           artifact_version_id=artifact["artifact_version_id"],
                           attempt_number=sent.get("attempt_number", 1),
                           retry_of_handoff_id=sent.get("retry_of_handoff_id"))
            key = tuple(context[field] for field in TRANSFER_EVENT_CONTEXT_FIELDS)
            if key in expected:
                return {"verdict": "ALERT", "findings": [
                    finding("TRANSFER_INVENTORY_MISMATCH", "ALERT")],
                    "collection_results": {}}
            expected[key] = {
                "sender_dispatch": dict(context, sender_id=sender_ids_by_handoff[hid],
                                        content_sha256=artifact.get("content_sha256"),
                                        size_bytes=artifact.get("size_bytes")),
                "receiver_arrival": dict(context, receiver_id=receiver_ids_by_handoff[hid]),
                "receiver_rejection": dict(context, receiver_id=receiver_ids_by_handoff[hid])}

    def expected_context(context, stage):
        key = tuple(context[field] for field in TRANSFER_EVENT_CONTEXT_FIELDS)
        return dict(expected[key][stage])

    # Validate the existing local/topology checks before retaining evidence.
    evidence = file_evidence if file_evidence is not None else {}
    if (not isinstance(evidence, dict) or set(evidence) - set(ids)
            or any(not isinstance(value, dict) for value in evidence.values())):
        return {"verdict": "ALERT", "findings": [
            finding("INVALID_TRANSFER_CONFIGURATION", "ALERT")],
            "collection_results": {}}

    def compare(collected):
        if len(handoffs) == 1 and plan.get("journey_mode", "linear") == "linear" and len(plan["steps"]) == 2:
            hop = handoffs[0]
            hid = ids[0]
            if (not isinstance(evidence, dict) or set(evidence) - {hid}
                    or not isinstance(evidence.get(hid, {}), dict)):
                return {"verdict": "ALERT", "findings": [
                    finding("INVALID_TRANSFER_CONFIGURATION", "ALERT")]}
            supplied = evidence.get(hid, {})
            return compare_handoff_complete_validated(
                plan, hop["sent"], hop["received"],
                sender_files=supplied.get("sender_files"),
                receiver_files=supplied.get("receiver_files"),
                transfer_registry=registry, expected_sender_id=sender_ids_by_handoff[hid],
                expected_receiver_id=receiver_ids_by_handoff[hid],
                collected_transfer=collected,
                instruction_registry=instruction_registry if collected else None,
                **({"instruction_snapshots": instruction_snapshots.get(hid, {})}
                   if collected and instruction_snapshots is not None else {}))
        return compare_journey_complete_validated(
            plan, handoffs, file_evidence=evidence, transfer_registry=registry,
            sender_ids_by_handoff=sender_ids_by_handoff,
            receiver_ids_by_handoff=receiver_ids_by_handoff,
            collected_transfer=collected,
            native_payloads=native_payloads if collected else None,
            native_technical_contract_ids=native_technical_contract_ids,
            **({"instruction_snapshots": instruction_snapshots}
               if collected and instruction_snapshots is not None else {}),
            **({"instruction_registry": instruction_registry}
               if collected and isinstance(instruction_registry, InstructionRegistry)
               and instruction_registry._run_id == plan["run_id"] else {}))

    single = (len(handoffs) == 1 and plan.get("journey_mode", "linear") == "linear"
              and len(plan["steps"]) == 2)
    if (policy_approvals is not None and
            (not single or policy_approvals_by_handoff is not None)
            or policy_approvals_by_handoff is not None and
            (not isinstance(policy_approvals_by_handoff, dict)
             or set(policy_approvals_by_handoff) - set(ids)
             or any(not isinstance(value, dict)
                    for value in policy_approvals_by_handoff.values()))):
        return {"verdict": "ALERT", "findings": [
            finding("INVALID_POLICY_CONFIGURATION", "ALERT")],
            "collection_results": {}}
    approvals = ({ids[0]: policy_approvals} if policy_approvals is not None
                 else policy_approvals_by_handoff)

    baseline = compare(False)
    if baseline["verdict"] == "ALERT":
        return dict(baseline, collection_results={})
    if isinstance(registry, TransferRun) and registry.direct_observation:
        collection = {}
    else:
        collector = create_authenticated_transfer_collector(
            sources, registry=registry, expected_context=expected_context,
            max_bytes=max_bytes)
        collection = collector.poll()
    result = compare(True)
    journey_findings = list(result.get("findings", []))
    if approvals is not None:
        from .policy_handoff import compare_handoff_with_policy_validated
        policy_edges = {}
        for hop in handoffs:
            hid = hop["sent"]["handoff_id"]
            declared = any(
                event.get("event_type") in ("rejected", "retired", "replaced", "modified")
                for manifest in (hop["sent"], hop["received"])
                for event in manifest.get("lifecycle_events", []))
            supplied = approvals.get(hid, {})
            if not declared and not supplied:
                policy_edges[hid] = {"policy_status": "NOT_APPLICABLE",
                                     "policy_results": {}}
                continue
            policy = compare_handoff_with_policy_validated(
                plan, hop["sent"], hop["received"],
                policy_approvals=supplied,
                trusted_issuer_keys=trusted_issuer_keys,
                issuer_policy_scope=issuer_policy_scope,
                revoked_policy_refs=revoked_policy_refs,
                revoked_issuer_keys=revoked_issuer_keys,
                expected_agent_ids={"sent": sender_ids_by_handoff[hid],
                                    "received": receiver_ids_by_handoff[hid]})
            policy_edges[hid] = {"policy_status": policy["policy_status"],
                                 "policy_results": policy["policy_results"]}
            if policy["verdict"] == "ALERT":
                result["verdict"] = "ALERT"
                issue = finding("POLICY_AUTHORIZATION_FAILED", "ALERT",
                                explanation=policy["policy_status"])
            elif policy["policy_status"] != "VERIFIED_POLICY_AUTHORIZATIONS":
                if result["verdict"] != "ALERT":
                    result["verdict"] = "UNKNOWN"
                issue = finding("POLICY_AUTHORIZATION_UNVERIFIED", "UNKNOWN")
            else:
                continue
            issue["handoff_id"] = hid
            result["findings"] = list(result.get("findings", [])) + [issue]
        result["policy_edge_results"] = policy_edges
        if single:
            result.update(policy_edges[ids[0]])
    if instruction_registry is not None:
        if (not isinstance(instruction_registry, InstructionRegistry)
                or instruction_registry._run_id != plan["run_id"]):
            result["verdict"] = "ALERT"
            result["findings"] = list(result.get("findings", [])) + [
                finding("INVALID_INSTRUCTION_REGISTRY", "ALERT")]
        else:
            transfers = result.get("transfer_edge_results", {})
            if single:
                transfers = {ids[0]: result.get("transfer_result", {})}
            protection = []
            for hop in handoffs:
                hid = hop["sent"]["handoff_id"]
                artifacts = transfers.get(hid, {}).get("artifacts", {})
                for artifact in hop["sent"].get("artifacts", []):
                    aid = artifact["artifact_id"]
                    check = instruction_registry.verify_pending_transfer(
                        artifact_id=aid, outcome=artifacts.get(aid, {}))
                    if check["status"] != "NOT_APPLICABLE":
                        protection.append(dict(check, handoff_id=hid, artifact_id=aid))
            steps_by_handoff = {hop['sent']['handoff_id']: hop['sent']['to_step']
                                for hop in handoffs}
            for boundary in result.get("transfer_continuity_results", []):
                left = boundary["incoming_handoff_id"]
                right = boundary["outgoing_handoff_id"]
                incoming = transfers.get(left, {}).get("artifacts", {})
                outgoing = transfers.get(right, {}).get("artifacts", {})
                for aid in sorted(set(incoming) | set(outgoing)):
                    check = instruction_registry.verify_pending_boundary(
                        artifact_id=aid, incoming=incoming.get(aid, {}),
                        outgoing=outgoing.get(aid, {}), plan=plan,
                        step_id=steps_by_handoff[left])
                    if check["status"] != "NOT_APPLICABLE":
                        protection.append(dict(check, artifact_id=aid,
                                               incoming_handoff_id=left,
                                               outgoing_handoff_id=right))
            result["pending_protection_results"] = protection
            for check in protection:
                if check["status"] == "ERROR":
                    result.setdefault("technical_errors", []).append(dict(check))
                    if result["verdict"] != "ALERT":
                        result["verdict"] = "ERROR"
                    continue
                if check["status"] in ("ALERT", "UNKNOWN"):
                    if check["status"] == "ALERT" or result["verdict"] not in ("ALERT", "ERROR"):
                        result["verdict"] = check["status"]
                    issue = finding(check["code"], check["status"], check["artifact_id"])
                    for key in ("handoff_id", "incoming_handoff_id", "outgoing_handoff_id"):
                        if key in check:
                            issue[key] = check[key]
                    result["findings"] = list(result.get("findings", [])) + [issue]
    # Surface authentication failures instead of silently losing them when
    # a rejected candidate is not retained by the registry.
    failures = [finding("COLLECTED_EVENT_AUTHENTICATION_FAILED", "ALERT",
                        explanation="Authentication failed for source " + source_id)
                for source_id, source in collection.items()
                for item in source.get("authentication_results", [])
                if item["result"]["status"] == "ALERT"]
    failures.extend(
        finding("MALFORMED_COLLECTED_EVENT", "ALERT",
                explanation="Invalid transfer candidate in source " + source_id)
        for source_id, source in collection.items()
        if source.get("normalization_errors") or source.get("invalid_indices"))
    if failures:
        result = dict(result, verdict="ALERT",
                      findings=list(result.get("findings", [])) + failures)
    # Only finalize previously activated instructions, never authorize replay.
    if (isinstance(instruction_registry, InstructionRegistry)
            and instruction_registry._run_id == plan["run_id"]
            and result["verdict"] not in ("ALERT", "ERROR")
            and not failures):
        closures = []
        candidates = {}
        for boundary in result.get("transfer_continuity_results", []):
            left = boundary["incoming_handoff_id"]
            right = boundary["outgoing_handoff_id"]
            incoming = transfers.get(left, {}).get("artifacts", {})
            outgoing = transfers.get(right, {}).get("artifacts", {})
            for aid in set(incoming) & set(outgoing):
                for gid in instruction_registry.executing_for_boundary(
                        artifact_id=aid, incoming_handoff_id=left,
                        step_id=steps_by_handoff[left]):
                    candidates.setdefault(gid, []).append((left, right, aid, outgoing[aid]))
        for gid, matches in sorted(candidates.items()):
            if len(matches) != 1:
                closure = {"status": "UNKNOWN", "code": "AMBIGUOUS_EXECUTION_BOUNDARY"}
            else:
                left, right, aid, outgoing = matches[0]
                files = evidence.get(right, {}).get("sender_files") or {}
                if aid not in files:
                    closure = {"status": "UNKNOWN", "code": "AFTER_CAPTURE_FILE_MISSING"}
                else:
                    closure = finalize_authorized_transformation(
                        instruction_registry=instruction_registry, grant_id=gid,
                        result_file=files[aid], outgoing=outgoing)
            closures.append(dict(closure, grant_id=gid))
            if closure["status"] in ("ALERT", "ERROR", "UNKNOWN"):
                if closure["status"] == "ERROR":
                    result.setdefault("technical_errors", []).append(dict(closure))
                else:
                    result.setdefault("findings", []).append(
                        finding(closure["code"], closure["status"]))
                if result["verdict"] != "ALERT" and (
                        closure["status"] != "UNKNOWN" or result["verdict"] != "ERROR"):
                    result["verdict"] = closure["status"]
        # Re-evaluate continuity with newly closed references, retaining
        # the original policy and protection checks and their findings.
        if any(item["status"] == "VERIFIED" and item.get("state") == "CLOSED"
               for item in closures):
            refreshed = compare(True)
            # Refresh the entire journey snapshot, not just its boundary list.
            # Independent policy/protection/collection evidence is retained.
            previous_verdict = result["verdict"]
            pre_closure_findings = list(result.get("findings", []))
            result.update(refreshed)
            result["post_closure_journey_verdict"] = refreshed["verdict"]
            # Preserve independent findings; replace only the journey findings
            # that the refreshed comparison actually resolved.
            original_journey_findings = journey_findings
            independent = list(pre_closure_findings)
            for issue in original_journey_findings:
                if issue in independent:
                    independent.remove(issue)
            result["findings"] = list(refreshed.get("findings", [])) + independent
            statuses = {item.get("verdict") for item in independent}
            statuses.update(item.get("status") for item in closures)
            statuses.add(refreshed["verdict"])
            if result.get("technical_errors"):
                statuses.add("ERROR")
            if previous_verdict in ("ALERT", "ERROR"):
                statuses.add(previous_verdict)
            result["verdict"] = next(
                (status for status in ("ALERT", "ERROR", "UNKNOWN")
                 if status in statuses), refreshed["verdict"])
        if closures:
            result["instruction_closure_results"] = closures
            # Publish only references independently verified and closed.
            result["validated_transformation_references"] = [
                dict(item["reference"], grant_id=item["grant_id"])
                for item in closures
                if item["status"] == "VERIFIED" and item.get("state") == "CLOSED"
            ]
    return dict(result, collection_results=collection)


from .instruction_registry import InstructionRegistry
from .transport_adapter import ObservedSender, ObservedReceiver, TransferRun


__all__ = [
    "InstructionRegistry", "ObservedSender", "ObservedReceiver", "TransferRun", "inspect_transfer_sources",
    "create_authenticated_transfer_collector", "verify_collected_transfers",
    "observe_dispatch", "observe_arrival",
    "compare_handoff_validated", "compare_handoff_complete_validated",
    "compare_handoff_with_summary_validated",
    "compare_journey_validated", "compare_journey_complete_validated",
    "compare_handoff", "compare_journey", "digest_file",
]

