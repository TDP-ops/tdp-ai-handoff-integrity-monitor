"""Validated multi-hop journey with scoped per-edge format integrity.

The journey's topology and per-hop manifests are validated by the established
linear/DAG checker first. The new format observations cannot authenticate
remote receiver custody or override a validated topology ALERT.
"""
from .validation import compare_journey_validated
from .format_handoff import compare_handoff_with_format_health
from .core import finding


def _compare_collected_boundary(previous, following, transfers, instruction_registry=None,
                                *, plan=None, native_payloads=None, ancestors=None,
                                native_technical_contract_ids=()):
    """Compare authenticated observations across one intermediate step."""
    left = previous["received"]
    right = following["sent"]
    incoming = transfers[left["handoff_id"]]["artifacts"]
    outgoing = transfers[right["handoff_id"]]["artifacts"]
    results = {}
    for aid in sorted(set(incoming) & set(outgoing)):
        before, after = incoming[aid], outgoing[aid]
        entry = {"status": "UNKNOWN", "code": "INTERHOP_EVIDENCE_INCOMPLETE"}
        if before["status"] == after["status"] == "VERIFIED":
            arrival = before["checks"]["arrival"]["arrival"]["body"]
            dispatch = after["checks"]["dispatch"]["dispatch"]["body"]
            if (arrival["run_id"] != dispatch["run_id"]
                    or arrival["to_step"] != dispatch["from_step"]
                    or arrival["receiver_id"] != dispatch["sender_id"]
                    or arrival["artifact_id"] != dispatch["artifact_id"]):
                entry = {"status": "ALERT", "code": "INTERHOP_CONTEXT_MISMATCH"}
            elif arrival["artifact_version_id"] != dispatch["artifact_version_id"]:
                entry = {"status": "UNKNOWN", "code": "INTERHOP_TRANSFORMATION_UNVERIFIED"}
            elif (arrival["content_sha256"], arrival["size_bytes"]) != (
                    dispatch["content_sha256"], dispatch["size_bytes"]):
                entry = {"status": "ALERT", "code": "INTERHOP_BYTES_MISMATCH"}
            else:
                entry = {"status": "VERIFIED", "code": "INTERHOP_OBSERVATIONS_MATCH"}
        if (instruction_registry is not None
                and entry["code"] == "INTERHOP_TRANSFORMATION_UNVERIFIED"):
            check = instruction_registry.verify_closed_boundary(
                artifact_id=aid, step_id=right["from_step"],
                handoff_id=right["handoff_id"], incoming=before, outgoing=after)
            if check["code"] != "CLOSED_REFERENCE_UNAVAILABLE":
                entry = check
        if native_payloads is not None and instruction_registry is not None:
            left_id, right_id = left["handoff_id"], right["handoff_id"]
            check = instruction_registry.verify_observed_boundary(
                plan=plan, artifact_id=aid, step_id=right["from_step"],
                origins=ancestors(left_id, aid), incoming=before, outgoing=after,
                before=native_payloads.get(left_id, {}).get(aid, {}).get("received"),
                after=native_payloads.get(right_id, {}).get(aid, {}).get("sent"))
            if check["status"] in ("ALERT", "ERROR", "UNKNOWN") and entry["status"] != "ALERT":
                entry = check
            elif (check["code"] if "code" in check else None) == "NATIVE_INSTRUCTION_TRANSFORMATION_VERIFIED":
                # An explicit technical route has no transformation policy of
                # its own. Never override an explicit contract or a byte conflict.
                if (entry["code"] == "INTERHOP_TRANSFORMATION_UNVERIFIED"
                        and right["contract_id"] in native_technical_contract_ids):
                    artifact = next(a for a in right["artifacts"] if a["artifact_id"] == aid)
                    if artifact.get("parent_version_ids") == [arrival["artifact_version_id"]] and not (
                            artifact.get("derived_from_artifact_ids") or artifact.get("replaces_artifact_id")):
                        entry = check
                else:
                    entry["native_instruction_check"] = check
        results[aid] = entry
    return results


def _reconcile_closed_edge_findings(handoffs, enhanced, boundaries, registry,
                                    *, native_verified=(), continuity=()):
    """Resolve only direct ancestry and lifecycle claims covered by closure."""
    by_id = {hop["sent"]["handoff_id"]: (hop, edge)
             for hop, edge in zip(handoffs, enhanced)}
    covered_events = {}
    covered_lineage = {}
    for boundary in boundaries:
        left, right = boundary["incoming_handoff_id"], boundary["outgoing_handoff_id"]
        aid = boundary["artifact_id"]
        record = registry.get(boundary["grant_id"])
        context = record["context"]
        instruction = record["grant"]["body"]["instruction"]
        before = record["before_capture"]["arrival"]
        after = record["after_capture"]["dispatch"]
        for hid, role, observed in ((left, "received", before), (right, "sent", after)):
            hop, _ = by_id[hid]
            for event in hop[role].get("lifecycle_events", []):
                if (all(event.get(k) == context[k] for k in
                        ("artifact_id", "step_id", "event_type", "event_id", "policy_ref"))
                        and event.get("transform_id") == instruction["parameters"]["transform_id"]
                        and event.get("artifact_version_id", observed["artifact_version_id"])
                        == observed["artifact_version_id"]):
                    covered_events.setdefault(hid, set()).add((role, event["event_id"]))
        # A direct, authenticated parent is sufficient only for this simple
        # ancestry. Extra parents, derivations and replacements remain unknown.
        old, new = before["artifact_version_id"], after["artifact_version_id"]
        prior = [a for role in ("sent", "received") for a in by_id[left][0][role]["artifacts"]
                 if a["artifact_id"] == aid]
        if (len(prior) == 2 and all(
                a["artifact_version_id"] == old and not a.get("parent_version_ids")
                and not a.get("derived_from_artifact_ids") and not a.get("replaces_artifact_id")
                for a in prior)):
            covered_lineage.setdefault(right, set()).add((aid, new, old))
    # Propagate a native, independently verified simple parent relationship
    # through the exact authenticated path (including later unchanged hops).
    if native_verified:
        links = [(boundary["incoming_handoff_id"], boundary["outgoing_handoff_id"], aid)
                 for boundary in continuity for aid, item in boundary["artifacts"].items()
                 if item["status"] == "VERIFIED"]
        def artifact_pair(hid, aid):
            hop = by_id[hid][0]
            return [a for side in ("sent", "received") for a in hop[side]["artifacts"]
                    if a["artifact_id"] == aid]
        changed = True
        while changed:
            changed = False
            for left, right, aid in links:
                prior, following = artifact_pair(left, aid), artifact_pair(right, aid)
                if len(prior) != 2 or len(following) != 2:
                    continue
                def ancestry(a):
                    return (a["artifact_version_id"], tuple(a.get("parent_version_ids", ())),
                            bool(a.get("derived_from_artifact_ids") or a.get("replaces_artifact_id")))
                old, parents, complex_parent = ancestry(prior[0])
                new, new_parents, complex_new = ancestry(following[0])
                if (ancestry(prior[1]) != ancestry(prior[0])
                        or ancestry(following[1]) != ancestry(following[0])
                        or complex_parent or complex_new or len(new_parents) != 1):
                    continue
                previous_known = not parents or (len(parents) == 1 and
                    (aid, old, parents[0]) in covered_lineage.get(left, set()))
                if not previous_known:
                    continue
                if (((left, right, aid) in native_verified and new_parents == (old,))
                        or (old == new and parents == new_parents and parents)):
                    item = (aid, new, new_parents[0])
                    known = covered_lineage.setdefault(right, set())
                    if item not in known:
                        known.add(item)
                        changed = True
    for hid, (hop, edge) in by_id.items():
        if edge["verdict"] != "UNKNOWN":
            continue
        events = [(role, e) for role in ("sent", "received")
                  for e in hop[role].get("lifecycle_events", [])
                  if e.get("event_type") in ("modified", "rejected", "retired", "replaced")]
        claims = [a for role in ("sent", "received") for a in hop[role]["artifacts"]
                  if a.get("parent_version_ids") or a.get("derived_from_artifact_ids")
                  or a.get("replaces_artifact_id")]
        def resolved(issue):
            if issue.get("code") != "UNVERIFIABLE" or issue.get("verdict") != "UNKNOWN":
                return False
            if issue.get("explanation") == "Policy grant not independently supplied":
                relevant = [(role, e) for role, e in events
                            if e["artifact_id"] == issue.get("artifact_id")]
                return bool(relevant) and all(
                    (role, e["event_id"]) in covered_events.get(hid, set())
                    for role, e in relevant)
            if issue.get("explanation") == "Lineage history unavailable":
                return bool(claims) and all(
                    len(a.get("parent_version_ids", [])) == 1
                    and not a.get("derived_from_artifact_ids") and not a.get("replaces_artifact_id")
                    and (a["artifact_id"], a["artifact_version_id"], a["parent_version_ids"][0])
                    in covered_lineage.get(hid, set()) for a in claims)
            return False
        remaining = [issue for issue in edge["findings"] if not resolved(issue)]
        if len(remaining) == len(edge["findings"]):
            continue
        edge["findings"] = remaining
        if (not any(i.get("verdict") in ("UNKNOWN", "ALERT", "ERROR") for i in remaining)
                and edge.get("transfer_result", {}).get("status") == "VERIFIED"
                and not any(v in ("UNKNOWN", "ALERT", "ERROR") for k, v in edge.items()
                            if k.endswith("_status"))):
            edge["verdict"] = "PASS"


def _dag_collected_boundaries(handoffs):
    """Use the final validated attempt on each declared edge."""
    final = {}
    for hop in handoffs:
        sent = hop["sent"]
        edge = (sent["from_step"], sent["to_step"])
        number = sent.get("attempt_number", 1)
        if edge not in final or number > final[edge]["sent"].get("attempt_number", 1):
            final[edge] = hop
    return [(previous, following)
            for edge, previous in sorted(final.items())
            for next_edge, following in sorted(final.items())
            if edge[1] == next_edge[0]]


def compare_journey_complete_validated(
        plan, handoffs, *, file_evidence=None,
        outcome_reports_by_handoff=None, receiver_registry=None,
        receiver_ids_by_handoff=None, transfer_evidence_by_handoff=None,
        transfer_registry=None, sender_ids_by_handoff=None, collected_transfer=False,
        instruction_registry=None, instruction_snapshots=None,
        native_payloads=None, native_technical_contract_ids=()):
    """Combine strict journey checks with supported local format checks per hop.

    file_evidence maps handoff_id -> {"sender_files": ..., "receiver_files": ...}.
    Existing legacy compare_journey_validated is intentionally unchanged.
    Optional outcome_reports_by_handoff contains B-signed per-artifact reports
    keyed by handoff_id. Receiver IDs and trusted keys belong to the verifier.
    """
    base = compare_journey_validated(
        plan, handoffs, file_evidence=file_evidence,
        _native_technical_contract_ids=native_technical_contract_ids)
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
    edge_verdicts = [r["verdict"] for r in enhanced]
    verdicts = [base["verdict"], *edge_verdicts]
    verdict = ("ALERT" if "ALERT" in verdicts else
               "UNKNOWN" if "UNKNOWN" in verdicts else base["verdict"])
    # Report format status separately from topology. A graph ALERT still
    # dominates the journey verdict, even when every format probe passes.
    format_status = (
        "ALERT" if any(r["verdict"] == "ALERT" for r in enhanced)
        else "UNKNOWN" if not enhanced or "UNKNOWN" in statuses
        else "PASS_SCOPED")
    result = dict(
        base, verdict=verdict, handoffs=enhanced,
        legacy_handoffs=base["handoffs"],
        format_journey_status=format_status,
        scope="validated_local_format_and_journey_only",
        custody_status="UNKNOWN" if verdict != "ALERT"
        else "NOT_EVALUATED_DUE_TO_ALERT")
    if transfer_evidence_by_handoff is not None or collected_transfer:
        from .custody import compare_transfer_evidence
        from .core import merge_transfer_result
        mappings = (sender_ids_by_handoff, receiver_ids_by_handoff)
        if not collected_transfer:
            mappings += (transfer_evidence_by_handoff,)
        elif transfer_evidence_by_handoff is not None:
            result["findings"] = result["findings"] + [
                finding("AMBIGUOUS_TRANSFER_EVIDENCE_MODE", "ALERT")]
            result["verdict"] = "ALERT"
            return result
        if any(not isinstance(m, dict) or set(m) - set(observed_ids) for m in mappings):
            result["findings"] = result["findings"] + [
                finding("INVALID_TRANSFER_CONFIGURATION", "ALERT")]
            result["verdict"] = "ALERT"
            return result
        if result["verdict"] != "ALERT":
            transfers = {}
            from .instruction_registry import InstructionRegistry
            # Share one capture registry across every edge in this run. The
            # existing grant/closure registry remains independently governed.
            capture_registry = instruction_registry
            if capture_registry is None:
                try:
                    capture_registry = InstructionRegistry(plan["run_id"])
                except ValueError:
                    # Legacy manifest identifiers may not be signing identities.
                    capture_registry = None
            for index, hop in enumerate(handoffs):
                sent = hop["sent"]
                hid = sent["handoff_id"]
                transfer = compare_transfer_evidence(
                    plan, sent, registry=transfer_registry,
                    evidence_by_artifact=(None if collected_transfer else
                                          transfer_evidence_by_handoff.get(hid, {})),
                    expected_sender_id=sender_ids_by_handoff.get(hid),
                    expected_receiver_id=receiver_ids_by_handoff.get(hid),
                    collected=collected_transfer, instruction_registry=capture_registry,
                    **({"instruction_snapshots": instruction_snapshots.get(hid, {})}
                       if instruction_snapshots is not None else {}))
                transfers[hid] = transfer
                enhanced[index] = merge_transfer_result(
                    enhanced[index], transfer, received=hop['received'],
                    sender_files=evidence.get(hid, {}).get('sender_files'))
            statuses = [t["status"] for t in transfers.values()]
            result["transfer_edge_results"] = transfers
            if collected_transfer:
                boundaries = list(_dag_collected_boundaries(handoffs)
                                  if plan.get("journey_mode", "linear") == "dag"
                                  else zip(handoffs, handoffs[1:]))
                predecessors = {}
                for previous, following in boundaries:
                    predecessors.setdefault(following["sent"]["handoff_id"], set()).add(
                        previous["sent"]["handoff_id"])

                def ancestors(hid, aid):
                    # Traverse only the actual observed path of this artifact,
                    # not other branches of the workflow's declared graph.
                    seen, pending = set(), [hid]
                    while pending:
                        current = pending.pop()
                        if current in seen or transfers[current]["artifacts"].get(aid, {}).get("status") != "VERIFIED":
                            continue
                        seen.add(current)
                        pending.extend(predecessors.get(current, ()))
                    return seen

                result["transfer_continuity_results"] = [
                    {"incoming_handoff_id": previous["sent"]["handoff_id"],
                     "outgoing_handoff_id": following["sent"]["handoff_id"],
                     "artifacts": _compare_collected_boundary(
                         previous, following, transfers,
                         capture_registry if native_payloads is not None else instruction_registry,
                         plan=plan, native_payloads=native_payloads, ancestors=ancestors,
                         native_technical_contract_ids=native_technical_contract_ids)}
                    for previous, following in boundaries]
                continuity = result["transfer_continuity_results"]
                # Preserve exact boundary identity alongside the independently
                # verified closed reference. Do not change verdicts here.
                result["verified_transformation_boundaries"] = [
                    {"incoming_handoff_id": boundary["incoming_handoff_id"],
                     "outgoing_handoff_id": boundary["outgoing_handoff_id"],
                     "artifact_id": aid,
                     "grant_id": entry["grant_id"],
                     "reference": dict(entry["reference"])}
                    for boundary in continuity
                    for aid, entry in boundary["artifacts"].items()
                    if entry["status"] == "VERIFIED"
                    and entry["code"] == "CLOSED_BOUNDARY_REFERENCE_MATCH"]
                verified_boundaries = {
                    (entry["incoming_handoff_id"], entry["outgoing_handoff_id"],
                     entry["artifact_id"])
                    for entry in result["verified_transformation_boundaries"]}
                native_verified = {
                    (boundary["incoming_handoff_id"], boundary["outgoing_handoff_id"], aid)
                    for boundary in continuity for aid, entry in boundary["artifacts"].items()
                    if entry["status"] == "VERIFIED"
                    and entry["code"] == "NATIVE_INSTRUCTION_TRANSFORMATION_VERIFIED"}
                if instruction_registry is not None or native_verified:
                    _reconcile_closed_edge_findings(
                        handoffs, enhanced, result["verified_transformation_boundaries"],
                        instruction_registry, native_verified=native_verified, continuity=continuity)
                # Supersede only the legacy finding for this exact proven
                # transition. Preserve all unrelated findings and ALERTs.
                result["findings"] = [
                    issue for issue in result["findings"]
                    if not (
                        issue.get("code") == "UNVERIFIABLE"
                        and issue.get("verdict") == "UNKNOWN"
                        and ((issue.get("explanation") ==
                              "Version transition declared but not authenticated"
                              and (issue.get("incoming_handoff_id"), issue.get("outgoing_handoff_id"),
                                   issue.get("artifact_id")) in verified_boundaries)
                             or (issue.get("explanation") ==
                                 "Native version transition needs observed instruction verification"
                                 and (issue.get("incoming_handoff_id"), issue.get("outgoing_handoff_id"),
                                      issue.get("artifact_id")) in native_verified)))]
                boundary_statuses = []
                for boundary in continuity:
                    artifact_statuses = [entry["status"]
                                         for entry in boundary["artifacts"].values()]
                    boundary["status"] = (
                        "ALERT" if "ALERT" in artifact_statuses else
                        "ERROR" if "ERROR" in artifact_statuses else
                        "VERIFIED" if artifact_statuses and all(
                            status == "VERIFIED" for status in artifact_statuses)
                        else "UNKNOWN")
                    boundary_statuses.append(boundary["status"])
                result["transfer_continuity_status"] = (
                    "ALERT" if "ALERT" in boundary_statuses else
                    "ERROR" if "ERROR" in boundary_statuses else
                    "NOT_APPLICABLE" if not boundary_statuses else
                    "VERIFIED" if all(status == "VERIFIED"
                                      for status in boundary_statuses)
                    else "UNKNOWN")

            result["transfer_journey_status"] = (
                "ALERT" if "ALERT" in statuses else
                "UNKNOWN" if not statuses or "UNKNOWN" in statuses else "VERIFIED")
            for boundary in result.get("transfer_continuity_results", []):
                for aid, entry in boundary["artifacts"].items():
                    if entry["status"] == "ERROR":
                        result.setdefault("technical_errors", []).append(dict(
                            entry, artifact_id=aid,
                            incoming_handoff_id=boundary["incoming_handoff_id"],
                            outgoing_handoff_id=boundary["outgoing_handoff_id"]))
                    elif entry["status"] in ("ALERT", "UNKNOWN"):
                        issue = finding(entry["code"], entry["status"], aid,
                                        "Authenticated interhop continuity mismatch"
                                        if entry["status"] == "ALERT" else
                                        "Authenticated interhop continuity not established")
                        issue["incoming_handoff_id"] = boundary["incoming_handoff_id"]
                        issue["outgoing_handoff_id"] = boundary["outgoing_handoff_id"]
                        result["findings"] = result["findings"] + [issue]
            if (result["transfer_journey_status"] == "ALERT"
                    or result.get("transfer_continuity_status") == "ALERT"
                    or any(edge["verdict"] == "ALERT" for edge in enhanced)):
                result["verdict"] = "ALERT"
            elif result.get("transfer_continuity_status") == "ERROR":
                result["verdict"] = "ERROR"
            elif (result["transfer_journey_status"] == "UNKNOWN"
                  or result.get("transfer_continuity_status") == "UNKNOWN"):
                result["verdict"] = "UNKNOWN"
            elif (collected_transfer
                  and result["transfer_journey_status"] == "VERIFIED"
                  and result.get("transfer_continuity_status") == "VERIFIED"
                  and enhanced and all(edge["verdict"] == "PASS" for edge in enhanced)):
                # Only supersede the legacy custody placeholder. All other
                # topology, lineage and integrity findings remain binding.
                placeholders = {"Independent agent custody not established",
                                "DAG custody evidence not authenticated"}
                remaining = [issue for issue in result["findings"]
                             if not (issue.get("code") == "UNVERIFIABLE"
                                     and issue.get("verdict") == "UNKNOWN"
                                     and issue.get("explanation") in placeholders
                                     and "artifact_id" not in issue)]
                if not any(issue.get("verdict") in ("UNKNOWN", "ALERT")
                           for issue in remaining):
                    result["findings"] = remaining
                    result["verdict"] = "PASS"
                    result["custody_status"] = "VERIFIED_COLLECTED_OBSERVATIONS"
                    result["scope"] = "authenticated_collected_journey_observations"
            # Keep instruction integrity distinct from X custody and its
            # transformation authorization. New instructions at a later edge
            # may be legitimate: compare each edge, not unrelated instructions.
            instruction_edges = {
                hid: {aid: item["instruction_integrity"]
                      for aid, item in edge["artifacts"].items()
                      if item.get("instruction_integrity") is not None}
                for hid, edge in transfers.items()}
            instruction_edges = {hid: items for hid, items in instruction_edges.items() if items}
            if instruction_edges:
                result["instruction_edge_results"] = instruction_edges
                instruction_statuses = [entry["status"] for items in instruction_edges.values()
                                        for entry in items.values()]
                result["instruction_journey_status"] = (
                    "ALERT" if "ALERT" in instruction_statuses else
                    "UNKNOWN" if "UNKNOWN" in instruction_statuses else "VERIFIED")
                for hid, items in instruction_edges.items():
                    for aid, entry in items.items():
                        if entry["status"] in ("ALERT", "UNKNOWN"):
                            issue = finding(entry["reason"].upper(), entry["status"], aid,
                                            "Authenticated transfer instruction content")
                            issue["handoff_id"] = hid
                            result["findings"].append(issue)
                if result["instruction_journey_status"] == "ALERT":
                    result["verdict"] = "ALERT"
                elif (result["instruction_journey_status"] == "UNKNOWN"
                      and result["verdict"] not in ("ALERT", "ERROR")):
                    result["verdict"] = "UNKNOWN"
        else:
            result["transfer_journey_status"] = "NOT_EVALUATED_JOURNEY_ALERT"
    # Signed receiver observations are a separate, explicit opt-in. The
    # legacy journey/format behavior is unchanged when no reports are given.
    if outcome_reports_by_handoff is None:
        return result
    if (not isinstance(outcome_reports_by_handoff, dict)
            or not isinstance(receiver_ids_by_handoff, dict)
            or receiver_registry is None
            or not callable(getattr(receiver_registry,
                                    "verify_outcome_and_record", None))
            or set(outcome_reports_by_handoff) - set(observed_ids)
            or set(receiver_ids_by_handoff) - set(observed_ids)):
        issue = finding("INVALID_RECEIVER_OUTCOME_CONFIGURATION", "ALERT",
                        explanation="Receiver evidence mapping or verifier is invalid")
        result["findings"] = result["findings"] + [issue]
        result["verdict"] = "ALERT"
        result["receiver_journey_status"] = "NOT_EVALUATED_INVALID_CONFIGURATION"
        return result
    # Do not consume signed reports or modify the verifier's replay store if
    # the input manifests or journey topology are already contradictory.
    if base["verdict"] == "ALERT":
        result["receiver_journey_status"] = "NOT_EVALUATED_JOURNEY_ALERT"
        return result
    from .custody import compare_handoff_with_custody
    receiver_edges = {}
    for hop in handoffs:
        sent, received = hop["sent"], hop["received"]
        hid = sent["handoff_id"]
        provided = evidence.get(hid, {})
        signed = outcome_reports_by_handoff.get(hid, {})
        receiver_id = receiver_ids_by_handoff.get(hid)
        verified = compare_handoff_with_custody(
            plan, sent, received,
            sender_files=provided.get("sender_files"),
            receiver_files=provided.get("receiver_files"),
            registry=receiver_registry, receipts={},
            outcome_reports=signed, expected_receiver_id=receiver_id)
        outcome_results = verified.get("outcome_results", {})
        # Only a verified B-signed local receipt says RECEIVED. A signed
        # NOT_RECEIVED is a definite negative local observation. Other
        # anomalies have their own code; do not relabel them as NOT_RECEIVED.
        statuses = [entry.get("status") for entry in outcome_results.values()]
        codes = [entry.get("code") for entry in outcome_results.values()]
        if verified.get("receiver_status") == "VERIFIED_LOCAL_RECEIPTS":
            delivery = "RECEIVED"
        elif "NOT_RECEIVED" in codes and verified.get("receiver_status") == "ALERT":
            delivery = "NOT_RECEIVED"
        elif verified.get("receiver_status") == "ALERT":
            delivery = "RECEIVER_FAILURE"
        else:
            delivery = "UNKNOWN"
        receiver_edges[hid] = {
            "delivery_status": delivery,
            "receiver_status": verified.get("receiver_status", "UNKNOWN"),
            "outcome_results": outcome_results,
            "failure_codes": verified.get("receiver_failure_codes", {}),
            "local_verdict": verified["local_verdict"],
            "scope": "verified_receiver_local_observation_only",
        }
        if verified["verdict"] == "ALERT":
            result["verdict"] = "ALERT"
    result["receiver_edge_results"] = receiver_edges
    deliveries = [entry["delivery_status"] for entry in receiver_edges.values()]
    result["receiver_journey_status"] = (
        "NOT_RECEIVED" if "NOT_RECEIVED" in deliveries
        else "RECEIVER_FAILURE" if "RECEIVER_FAILURE" in deliveries
        else "UNKNOWN" if not deliveries or "UNKNOWN" in deliveries
        else "RECEIVED")
    # A chain of signed *local* observations cannot prove independently
    # operated remote transport; the journey global PASS stays unavailable.
    return result

