"""Run-scoped authenticated instruction registry owned by the verifier."""
from copy import deepcopy
from threading import RLock

from .policy_evidence import IDENTITY, verify_policy_grant


class InstructionRegistry:
    """Keep verified instructions in memory, isolated from caller mutation.

    The registry is not persistent across process restarts. Registration
    verifies authority, but does not activate or execute an instruction.
    """

    def __init__(self, run_id):
        if not isinstance(run_id, str) or not IDENTITY.fullmatch(run_id):
            raise ValueError("Invalid registry run identifier")
        self._run_id = run_id
        self._records = {}
        self._transfer_instructions = {}
        self._lock = RLock()

    @property
    def transfer_instructions(self):
        """Detached, run-scoped record of authenticated transfer instruction observations."""
        with self._lock:
            return tuple(deepcopy(list(self._transfer_instructions.values())))

    def _record_authenticated_transfer(self, *, plan, sent, artifact, dispatch, arrival, snapshots=None,
                                       authentication="VERIFIED_SIGNATURE", source_ids=None):
        """Record only envelopes already authenticated by the existing custody check.

        Transfer instructions are observations, never policy grants. In particular,
        this method cannot register, activate or close an authorized transformation.
        """
        from .receiver_evidence import _compare_instruction_commitments, instruction_commitment
        from .transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS

        reports = {"sent": dispatch, "received": arrival}
        if not any(report is not None and "instructions" in report["body"]
                   for report in reports.values()):
            return None
        if plan["run_id"] != self._run_id or sent["run_id"] != self._run_id:
            return {"status": "ALERT", "reason": "instruction_registry_run_mismatch"}
        context = {k: sent[k] for k in (
            "run_id", "handoff_id", "contract_id", "contract_version",
            "from_step", "to_step")}
        context.update(sent_event_id=sent["event_id"], artifact_id=artifact["artifact_id"],
                       artifact_version_id=artifact["artifact_version_id"],
                       attempt_number=sent.get("attempt_number", 1),
                       retry_of_handoff_id=sent.get("retry_of_handoff_id"))
        matches = [c for c in plan["contracts"] if (
            c["contract_id"], c["version"], c["from_step"], c["to_step"]) == (
            context["contract_id"], context["contract_version"],
            context["from_step"], context["to_step"])]
        if len(matches) != 1:
            return {"status": "ALERT", "reason": "instruction_contract_reference_invalid"}
        if any(report is not None and any(report["body"].get(k) != context[k]
                                          for k in TRANSFER_EVENT_CONTEXT_FIELDS)
               for report in reports.values()):
            return {"status": "ALERT", "reason": "instruction_transfer_context_mismatch"}

        reference = {k: context[k] for k in (
            "contract_id", "contract_version", "from_step", "to_step")}
        reference["plan_version"] = plan["plan_version"]
        key = tuple(context[k] for k in TRANSFER_EVENT_CONTEXT_FIELDS)
        with self._lock:
            record = self._transfer_instructions.get(key, {
                "context": context, "contract_reference": reference, "evidence": {}})
            if record["contract_reference"] != reference:
                return {"status": "ALERT", "reason": "instruction_contract_reference_conflict"}
            # An identical poll is idempotent. A different authenticated report for the
            # same side and transfer must never replace the first observation.
            for side, report in reports.items():
                if (report is not None and side in record["evidence"]
                        and record["evidence"][side] != report):
                    return {"status": "ALERT", "reason": "instruction_evidence_conflict"}
            for side, report in reports.items():
                if report is not None:
                    record["evidence"][side] = deepcopy(report)
            # Compare only evidence authenticated in this invocation (a cached
            # signature may have since been revoked or become unavailable).
            commitment = {side: report["body"].get("instructions") if report else None
                          for side, report in reports.items()}
            integrity = _compare_instruction_commitments(
                commitment["sent"], commitment["received"])
            # Provenance is supplied by custody, never asserted by the directive.
            provenance = {}
            for side, report in reports.items():
                if report is None:
                    provenance[side] = None
                    continue
                body = report["body"]
                sender = side == "sent"
                origin = {
                    "step_id": context["from_step" if sender else "to_step"],
                    "participant_id": body.get("sender_id" if sender else "receiver_id"),
                    "evidence_id": body.get("dispatch_id" if sender else "arrival_id"),
                    "authentication_status": authentication,
                }
                if authentication == "VERIFIED_SIGNATURE":
                    origin["key_id"] = body.get("key_id")
                    if source_ids is not None and source_ids.get(side) is not None:
                        origin["source_id"] = source_ids[side]
                provenance[side] = origin
            integrity.update(context=deepcopy(context), contract_reference=deepcopy(reference),
                             commitments=deepcopy(commitment), provenance=provenance,
                             authentication_status=authentication)
            # Preserve already verified original content, but never use a
            # snapshot that fails the current authenticated commitment.
            prior = record.get("authenticated_content", {})
            verified_content = {}
            invalid = snapshots is not None and (
                not isinstance(snapshots, dict) or set(snapshots) - set(reports))
            if invalid:
                integrity.update(status="ALERT", reason="instruction_snapshot_invalid")
            else:
                for side, expected in commitment.items():
                    if expected is None:
                        continue
                    if snapshots is None:
                        if expected["status"] == "OBSERVED" and side in prior:
                            snapshot = {"status": "OBSERVED", "content": prior[side]}
                        else:
                            continue  # Legacy hash-only evidence remains supported.
                    elif side not in snapshots:
                        if expected["status"] == "OBSERVED" and integrity["status"] != "ALERT":
                            integrity.update(status="UNKNOWN", reason="instruction_snapshot_missing")
                        continue
                    else:
                        snapshot = snapshots[side]
                    try:
                        actual = instruction_commitment(snapshot)
                    except (KeyError, TypeError, ValueError):
                        integrity.update(status="ALERT", reason="instruction_snapshot_invalid")
                        continue
                    if actual != expected:
                        integrity.update(status="ALERT", reason="instruction_snapshot_mismatch")
                        continue
                    if expected["status"] == "OBSERVED":
                        verified_content[side] = deepcopy(snapshot["content"])
            if snapshots is not None or prior:
                record["authenticated_content"] = {**prior, **verified_content}
                # Associate explicit native routing without inferring authority.
                content = verified_content.get("sent")
                candidates = content if isinstance(content, (list, tuple)) else [content]
                reachable = {context["to_step"]}
                while True:
                    expanded = reachable | {c["to_step"] for c in plan["contracts"]
                                            if c["from_step"] in reachable}
                    if expanded == reachable:
                        break
                    reachable = expanded
                targets = []
                unresolved = 0
                for candidate in candidates:
                    if content is None:
                        break
                    body = candidate.get("body") if isinstance(candidate, dict) else None
                    if isinstance(body, dict) and body.get("version") == "tdp-policy-grant-v3":
                        target, action = body.get("step_id"), body.get("instruction")
                        valid = (body.get("run_id") == self._run_id
                                 and body.get("artifact_id") == context["artifact_id"]
                                 and isinstance(action, dict))
                    elif isinstance(candidate, dict):
                        target, action = candidate.get("target_step"), candidate.get("action")
                        valid = (candidate.get("artifact_id", context["artifact_id"])
                                 == context["artifact_id"]
                                 and candidate.get("origin_step", context["from_step"])
                                 == context["from_step"]
                                 and isinstance(action, (str, dict)) and bool(action))
                    else:
                        target, action, valid = None, None, False
                    if not valid or not isinstance(target, str) or target not in reachable:
                        unresolved += 1
                        continue
                    targets.append({"origin_step": context["from_step"],
                                    "artifact_id": context["artifact_id"],
                                    "target_step": target,
                                    "action": deepcopy(action),
                                    "candidate": deepcopy(candidate)})
                record["observed_targets"] = targets
                record["unresolved_target_count"] = unresolved
            record["integrity"] = deepcopy(integrity)
            self._transfer_instructions[key] = record
            return integrity

    def register(self, grant, *, expected, trusted_issuer_keys,
                 issuer_policy_scope, revoked_policy_refs, revoked_issuer_keys):
        if not isinstance(expected, dict) or expected.get("run_id") != self._run_id:
            return {"status": "ALERT", "code": "INSTRUCTION_REGISTRY_RUN_MISMATCH"}
        snapshot = deepcopy(grant)
        outcome = verify_policy_grant(
            snapshot, expected=expected, trusted_issuer_keys=trusted_issuer_keys,
            issuer_policy_scope=issuer_policy_scope,
            revoked_policy_refs=revoked_policy_refs,
            revoked_issuer_keys=revoked_issuer_keys)
        if outcome["status"] != "VERIFIED_POLICY_GRANT":
            return outcome
        if "instruction" not in outcome:
            return {"status": "ALERT", "code": "SIGNED_INSTRUCTION_REQUIRED"}
        grant_id = outcome["grant_id"]
        with self._lock:
            if grant_id in self._records:
                return {"status": "ALERT", "code": "INSTRUCTION_ALREADY_REGISTERED"}
            self._records[grant_id] = {
                "state": "PENDING", "grant": snapshot,
                "context": deepcopy(expected)}
        return {"status": "REGISTERED", "grant_id": grant_id, "state": "PENDING"}

    def get(self, grant_id):
        """Return an isolated audit snapshot, including closed instructions."""
        with self._lock:
            return deepcopy(self._records.get(grant_id))

    def active_for(self, *, artifact_id):
        """Return pending or executing instructions for this run's artifact."""
        with self._lock:
            return [deepcopy(record) for record in self._records.values()
                    if record["state"] in ("PENDING", "EXECUTING")
                    and record["context"]["artifact_id"] == artifact_id]

    def observed_for(self, *, artifact_id, target_step=None):
        """Retrieve captured directives for an artifact and optional target step.

        Use the existing authenticated transfer records directly. Observations
        remain separate from authorized PENDING/EXECUTING instructions.
        """
        with self._lock:
            return [
                deepcopy(dict(target, transfer_context=record["context"],
                              integrity=record["integrity"]["status"],
                              provenance=record["integrity"]["provenance"]["sent"]))
                for record in self._transfer_instructions.values()
                if record["context"]["artifact_id"] == artifact_id
                for target in record.get("observed_targets", ())
                if target_step is None or target["target_step"] == target_step
            ]

    def verify_observed_boundary(self, *, plan, artifact_id, step_id, origins,
                                 incoming, outgoing, before, after):
        """Verify native directives against actual bytes without granting authority.

        Only directives from authenticated ancestor transfers apply. A passive
        comparison never activates a policy grant or invokes the application.
        """
        import hashlib
        from .policy_evidence import _valid_instruction
        from .transformation_dispatch import compare_captured_transformation
        from .protection_integrity import verify_protected_members

        if incoming.get("status") != "VERIFIED" or outgoing.get("status") != "VERIFIED":
            return {"status": "NOT_APPLICABLE"}
        arrival = incoming["checks"]["arrival"]["arrival"]["body"]
        dispatch = outgoing["checks"]["dispatch"]["dispatch"]["body"]
        if (arrival["run_id"] != self._run_id or dispatch["run_id"] != self._run_id
                or arrival["artifact_id"] != artifact_id or dispatch["artifact_id"] != artifact_id
                or arrival["to_step"] != step_id or dispatch["from_step"] != step_id
                or arrival["receiver_id"] != dispatch["sender_id"]):
            return {"status": "ALERT", "code": "NATIVE_INSTRUCTION_CONTEXT_MISMATCH"}
        reachable = {step_id}
        while True:
            expanded = reachable | {c["to_step"] for c in plan["contracts"]
                                    if c["from_step"] in reachable}
            if expanded == reachable:
                break
            reachable = expanded
        directives = [target for target in self.observed_for(artifact_id=artifact_id)
                      if target["integrity"] == "VERIFIED"
                      and target["transfer_context"]["handoff_id"] in origins
                      and target["target_step"] in reachable
                      # A policy grant is not established merely by observing it.
                      and "target_step" in target["candidate"]]
        if not directives:
            return {"status": "NOT_APPLICABLE"}
        current = []
        pending = []
        for target in directives:
            action = target["action"]
            group = current if target["target_step"] == step_id else pending
            if action not in group:
                group.append(action)
        if not current and not any(_valid_instruction(item) for item in pending):
            return {"status": "NOT_APPLICABLE"}
        if not isinstance(before, bytes) or not isinstance(after, bytes):
            return {"status": "UNKNOWN", "code": "NATIVE_TRANSFORMATION_CAPTURE_MISSING"}
        for data, body in ((before, arrival), (after, dispatch)):
            if (hashlib.sha256(data).hexdigest(), len(data)) != (
                    body["content_sha256"], body["size_bytes"]):
                return {"status": "ALERT", "code": "NATIVE_TRANSFORMATION_CAPTURE_MISMATCH"}
        comparison = None
        if current:
            if len(current) != 1 or not _valid_instruction(current[0]):
                return {"status": "UNKNOWN", "code": "NATIVE_INSTRUCTION_SCOPE_UNVERIFIABLE"}
            action = current[0]
            if action["agent_id"] != arrival["receiver_id"]:
                return {"status": "ALERT", "code": "NATIVE_INSTRUCTION_AGENT_MISMATCH"}
            comparison = compare_captured_transformation({
                "status": "CAPTURED", "instruction": action,
                "before": {"data": before}, "after": {"data": after}})
            if comparison["status"] != "PASS_SCOPED":
                return comparison
        # Protect the explicitly named members reserved for a later step.
        # The existing format comparator, not a new parser, establishes changes.
        for action in pending:
            if not _valid_instruction(action) or before == after:
                continue
            selectors = sorted(set(action["required"] + action["permitted"] + action["protected"]))
            fmt = action["parameters"].get("format")
            if fmt == "txt":
                if comparison is None or current[0]["parameters"].get("format") != "txt":
                    return {"status": "UNKNOWN", "code": "NATIVE_PENDING_TEXT_SCOPE_UNVERIFIABLE"}
                # Text removal locators refer to original input lines.
                if set(comparison.get("removed", ())) & set(selectors):
                    return {"status": "ALERT", "code": "PREMATURE_ARTIFACT_MODIFICATION"}
            else:
                protection = verify_protected_members(fmt, before, after, selectors)
                if protection["status"] != "VERIFIED":
                    return dict(protection, code=("PREMATURE_ARTIFACT_MODIFICATION"
                                                  if protection["status"] == "ALERT" else protection["code"]))
        if comparison is not None:
            return {"status": "VERIFIED", "code": "NATIVE_INSTRUCTION_TRANSFORMATION_VERIFIED",
                    "comparison": comparison}
        return {"status": "VERIFIED", "code": "NATIVE_PENDING_PROTECTION_VERIFIED"}

    def _transition(self, grant_id, *, previous, following):
        """Internal atomic state transition; callers must verify evidence first."""
        if (previous, following) not in (
                ("PENDING", "EXECUTING"), ("EXECUTING", "CLOSED")):
            return {"status": "ALERT", "code": "INVALID_INSTRUCTION_TRANSITION"}
        with self._lock:
            record = self._records.get(grant_id)
            if record is None:
                return {"status": "ALERT", "code": "INSTRUCTION_NOT_REGISTERED"}
            if record["state"] != previous:
                return {"status": "ALERT", "code": "INSTRUCTION_STATE_MISMATCH",
                        "state": record["state"]}
            record["state"] = following
            return {"status": "TRANSITIONED", "grant_id": grant_id,
                    "state": following}

    def authorize_pending(self, grant_id, *, plan, handoff, action,
                          expected_agent_id, trusted_issuer_keys,
                          issuer_policy_scope, revoked_policy_refs,
                          revoked_issuer_keys):
        """Check a registered pending instruction against live policy and action.

        This is a read-only check; activation must atomically consume the
        pending state before dispatching any operation.
        """
        from .policy_evidence import authorize_action_before_execution
        with self._lock:
            record = self._records.get(grant_id)
            if record is None or record["state"] != "PENDING":
                return {"decision": "BLOCK", "status": "ALERT",
                        "code": "INSTRUCTION_NOT_PENDING"}
            return authorize_action_before_execution(
                plan, handoff, action, deepcopy(record["grant"]),
                expected_agent_id=expected_agent_id,
                trusted_issuer_keys=trusted_issuer_keys,
                issuer_policy_scope=issuer_policy_scope,
                revoked_policy_refs=revoked_policy_refs,
                revoked_issuer_keys=revoked_issuer_keys)

    def pending_protection(self, *, artifact_id):
        """Identify signed selectors that must remain unchanged before activation.

        Selectors are exact format-specific identifiers. The full artifact
        remains subject to the existing integrity checks; this inventory
        does not authorize changes to unlisted data.
        """
        with self._lock:
            return [
                {"grant_id": grant_id,
                 "step_id": record["context"]["step_id"],
                 "agent_id": record["grant"]["body"]["instruction"]["agent_id"],
                 "selectors": sorted({
                     selector
                     for category in ("required", "permitted", "protected")
                     for selector in record["grant"]["body"]["instruction"][category]
                 })}
                for grant_id, record in self._records.items()
                if record["state"] == "PENDING"
                and record["context"]["artifact_id"] == artifact_id
            ]

    def protection_before_step(self, *, artifact_id, step_id, plan):
        """Return instructions whose target is strictly downstream of this step.

        Historical protection is independent of the current instruction state.
        Use declared directed contract reachability, not list ordering.
        """
        with self._lock:
            if plan.get("run_id") != self._run_id:
                raise ValueError("Protection plan run mismatch")
            successors = {}
            for contract in plan["contracts"]:
                successors.setdefault(contract["from_step"], set()).add(
                    contract["to_step"])
            reachable = set()
            remaining = list(successors.get(step_id, ()))
            while remaining:
                following = remaining.pop()
                if following in reachable:
                    continue
                reachable.add(following)
                remaining.extend(successors.get(following, ()))
            if step_id in reachable:
                raise ValueError("Cyclic protection plan")
            return [
                {"grant_id": grant_id,
                 "step_id": record["context"]["step_id"],
                 "agent_id": record["grant"]["body"]["instruction"]["agent_id"]}
                for grant_id, record in self._records.items()
                if record["context"]["artifact_id"] == artifact_id
                and record["context"]["step_id"] in reachable
            ]

    def verify_pending_integrity(self, *, artifact_id, before_path, after_path):
        """Compare actual bytes while a signed instruction is pending.

        Paths must be verifier-controlled observations of the same artifact.
        This conservative whole-artifact check does not authorize any change
        before activation. Technical read errors are not integrity verdicts.
        """
        from .core import digest_file
        with self._lock:
            pending = self.pending_protection(artifact_id=artifact_id)
            if not pending:
                return {"status": "NOT_APPLICABLE"}
            try:
                before = digest_file(before_path)
                after = digest_file(after_path)
            except (OSError, TypeError, ValueError) as exc:
                return {"status": "ERROR", "code": "PENDING_INTEGRITY_READ_ERROR",
                        "error_type": type(exc).__name__}
            return {
                "status": "VERIFIED" if before == after else "ALERT",
                "code": ("PENDING_ARTIFACT_UNCHANGED" if before == after
                         else "PREMATURE_ARTIFACT_MODIFICATION"),
                "artifact_id": artifact_id,
                "grant_ids": [item["grant_id"] for item in pending],
                "before_sha256": before, "after_sha256": after}

    def verify_pending_transfer(self, *, artifact_id, outcome):
        """Check a transfer using the engine's verified dispatch/arrival result.

        The caller must supply an authenticated collector result, not a
        participant declaration. This check covers transport, not execution.
        """
        with self._lock:
            pending = self.pending_protection(artifact_id=artifact_id)
            if not pending:
                return {"status": "NOT_APPLICABLE"}
            if outcome.get("scope") != "collected_dispatch_and_arrival":
                return {"status": "UNKNOWN", "code": "PENDING_TRANSFER_EVIDENCE_MISSING"}
            if outcome.get("status") != "VERIFIED":
                return {"status": outcome["status"], "code": outcome["code"]}
            dispatch = outcome["checks"]["dispatch"]["dispatch"]["body"]
            arrival = outcome["checks"]["arrival"]["arrival"]["body"]
            if (dispatch["run_id"] != self._run_id
                    or arrival["run_id"] != self._run_id
                    or dispatch["artifact_id"] != artifact_id
                    or arrival["artifact_id"] != artifact_id):
                return {"status": "ALERT", "code": "PENDING_TRANSFER_CONTEXT_MISMATCH"}
            unchanged = (dispatch["content_sha256"], dispatch["size_bytes"]) == (
                arrival["content_sha256"], arrival["size_bytes"])
            return {"status": "VERIFIED" if unchanged else "ALERT",
                    "code": ("PENDING_ARTIFACT_UNCHANGED" if unchanged
                             else "PREMATURE_ARTIFACT_MODIFICATION"),
                    "artifact_id": artifact_id,
                    "grant_ids": [item["grant_id"] for item in pending]}

    def verify_pending_boundary(self, *, artifact_id, incoming, outgoing, plan=None, step_id=None):
        """Compare verified arrival and next dispatch at an intermediate step."""
        with self._lock:
            pending = (self.pending_protection(artifact_id=artifact_id)
                       if plan is None else self.protection_before_step(
                           artifact_id=artifact_id, step_id=step_id, plan=plan))
            if not pending:
                return {"status": "NOT_APPLICABLE"}
            for outcome in (incoming, outgoing):
                if (outcome.get("scope") != "collected_dispatch_and_arrival"
                        or outcome.get("status") != "VERIFIED"):
                    return {"status": outcome.get("status") if outcome.get("status") in ("ALERT", "ERROR")
                        else "UNKNOWN", "code": outcome.get("code", "PENDING_BOUNDARY_EVIDENCE_UNVERIFIED")}
            arrival = incoming["checks"]["arrival"]["arrival"]["body"]
            dispatch = outgoing["checks"]["dispatch"]["dispatch"]["body"]
            if (arrival["run_id"] != self._run_id
                    or dispatch["run_id"] != self._run_id
                    or arrival["artifact_id"] != artifact_id
                    or dispatch["artifact_id"] != artifact_id
                    or (plan is not None and arrival["to_step"] != step_id)
                    or arrival["to_step"] != dispatch["from_step"]
                    or arrival["receiver_id"] != dispatch["sender_id"]):
                return {"status": "ALERT", "code": "PENDING_BOUNDARY_CONTEXT_MISMATCH"}
            unchanged = (arrival["content_sha256"], arrival["size_bytes"]) == (
                dispatch["content_sha256"], dispatch["size_bytes"])
            return {"status": "VERIFIED" if unchanged else "ALERT",
                    "code": ("PENDING_ARTIFACT_UNCHANGED" if unchanged
                             else "PREMATURE_ARTIFACT_MODIFICATION"),
                    "artifact_id": artifact_id,
                    "grant_ids": [item["grant_id"] for item in pending]}

    def activate(self, grant_id, *, plan, handoff, action, expected_agent_id,
                 trusted_issuer_keys, issuer_policy_scope, revoked_policy_refs,
                 revoked_issuer_keys):
        """Atomically authorize and consume a pending instruction before execution."""
        with self._lock:
            outcome = self.authorize_pending(
                grant_id, plan=plan, handoff=handoff, action=action,
                expected_agent_id=expected_agent_id,
                trusted_issuer_keys=trusted_issuer_keys,
                issuer_policy_scope=issuer_policy_scope,
                revoked_policy_refs=revoked_policy_refs,
                revoked_issuer_keys=revoked_issuer_keys)
            if outcome["decision"] != "ALLOW":
                return outcome
            transition = self._transition(
                grant_id, previous="PENDING", following="EXECUTING")
            if transition["status"] != "TRANSITIONED":
                return dict(transition, decision="BLOCK")
            return dict(outcome, state="EXECUTING")

    def executing_for_boundary(self, *, artifact_id, incoming_handoff_id, step_id):
        """Identify activated instructions bound to the exact incoming handoff."""
        with self._lock:
            return [grant_id for grant_id, record in self._records.items()
                    if record["state"] == "EXECUTING"
                    and record["context"]["artifact_id"] == artifact_id
                    and record["context"]["handoff_id"] == incoming_handoff_id
                    and record["context"]["step_id"] == step_id]

    def capture_authorized_input(self, grant_id, *, source_file, incoming,
                                 plan, handoff, action, expected_agent_id,
                                 trusted_issuer_keys, issuer_policy_scope,
                                 revoked_policy_refs, revoked_issuer_keys):
        """Trusted execution boundary: capture input and activate before dispatch.

        This must be invoked before the operation, not by retrospective replay.
        A failed authorization or capture never activates the instruction.
        """
        with self._lock:
            policy = dict(plan=plan, handoff=handoff, action=action,
                          expected_agent_id=expected_agent_id,
                          trusted_issuer_keys=trusted_issuer_keys,
                          issuer_policy_scope=issuer_policy_scope,
                          revoked_policy_refs=revoked_policy_refs,
                          revoked_issuer_keys=revoked_issuer_keys)
            decision = self.authorize_pending(grant_id, **policy)
            if decision["decision"] != "ALLOW":
                return decision
            capture = self.capture_before(grant_id, source_file=source_file,
                                          incoming=incoming)
            if capture["status"] != "CAPTURED":
                return dict(capture, decision="BLOCK")
            decision = self.activate(grant_id, **policy)
            if decision["decision"] != "ALLOW":
                self._records[grant_id].pop("before_capture", None)
                return decision
            return dict(decision, capture=capture)

    def capture_before(self, grant_id, *, source_file, incoming):
        """Retain immutable input bytes matching a verified arrival.

        The caller is the trusted verifier and supplies its own file path
        and authenticated transfer outcome. No agent-provided claim is trusted.
        """
        import hashlib
        from pathlib import Path
        from .receiver_evidence import MAX_BYTES
        with self._lock:
            record = self._records.get(grant_id)
            if record is None or record["state"] != "PENDING":
                return {"status": "ALERT", "code": "INSTRUCTION_NOT_PENDING"}
            if "before_capture" in record:
                return {"status": "ALERT", "code": "BEFORE_CAPTURE_ALREADY_EXISTS"}
            if (incoming.get("scope") != "collected_dispatch_and_arrival"
                    or incoming.get("status") != "VERIFIED"):
                return {"status": incoming.get("status") if incoming.get("status") in ("ALERT", "ERROR")
                        else "UNKNOWN", "code": incoming.get("code", "BEFORE_ARRIVAL_UNVERIFIED")}
            body = incoming["checks"]["arrival"]["arrival"]["body"]
            context = record["context"]
            for field in ("run_id", "handoff_id", "contract_id",
                          "contract_version", "artifact_id"):
                if body.get(field) != context[field]:
                    return {"status": "ALERT", "code": "BEFORE_CAPTURE_CONTEXT_MISMATCH"}
            if (body.get("to_step") != context["step_id"]
                    or body.get("receiver_id") != record["grant"]["body"]["instruction"]["agent_id"]):
                return {"status": "ALERT", "code": "BEFORE_CAPTURE_OWNER_MISMATCH"}
            try:
                with Path(source_file).open("rb") as stream:
                    data = stream.read(MAX_BYTES + 1)
            except (OSError, TypeError, ValueError) as exc:
                return {"status": "ERROR", "code": "BEFORE_CAPTURE_READ_ERROR",
                        "error_type": type(exc).__name__}
            if len(data) > MAX_BYTES:
                return {"status": "ERROR", "code": "BEFORE_CAPTURE_SIZE_UNSUPPORTED"}
            digest = hashlib.sha256(data).hexdigest()
            if (digest, len(data)) != (body["content_sha256"], body["size_bytes"]):
                return {"status": "ALERT", "code": "BEFORE_CAPTURE_BYTES_MISMATCH"}
            record["before_capture"] = {
                "data": data, "content_sha256": digest, "size_bytes": len(data),
                "arrival": deepcopy(body)}
            return {"status": "CAPTURED", "grant_id": grant_id,
                    "content_sha256": digest, "size_bytes": len(data)}

    def capture_after(self, grant_id, *, result_file, outgoing):
        """Retain immutable output bytes matching a verified next dispatch."""
        import hashlib
        from pathlib import Path
        from .receiver_evidence import MAX_BYTES
        with self._lock:
            record = self._records.get(grant_id)
            if record is None or record["state"] != "EXECUTING":
                return {"status": "ALERT", "code": "INSTRUCTION_NOT_EXECUTING"}
            if "before_capture" not in record:
                return {"status": "UNKNOWN", "code": "BEFORE_CAPTURE_MISSING"}
            if "after_capture" in record:
                return {"status": "ALERT", "code": "AFTER_CAPTURE_ALREADY_EXISTS"}
            if (outgoing.get("scope") != "collected_dispatch_and_arrival"
                    or outgoing.get("status") != "VERIFIED"):
                return {"status": outgoing.get("status") if outgoing.get("status") in ("ALERT", "ERROR")
                        else "UNKNOWN", "code": outgoing.get("code", "AFTER_DISPATCH_UNVERIFIED")}
            body = outgoing["checks"]["dispatch"]["dispatch"]["body"]
            context = record["context"]
            before = record["before_capture"]["arrival"]
            if (body.get("run_id") != context["run_id"]
                    or body.get("artifact_id") != context["artifact_id"]
                    or body.get("from_step") != context["step_id"]
                    or body.get("sender_id") != before["receiver_id"]):
                return {"status": "ALERT", "code": "AFTER_CAPTURE_CONTEXT_MISMATCH"}
            try:
                with Path(result_file).open("rb") as stream:
                    data = stream.read(MAX_BYTES + 1)
            except (OSError, TypeError, ValueError) as exc:
                return {"status": "ERROR", "code": "AFTER_CAPTURE_READ_ERROR",
                        "error_type": type(exc).__name__}
            if len(data) > MAX_BYTES:
                return {"status": "ERROR", "code": "AFTER_CAPTURE_SIZE_UNSUPPORTED"}
            digest = hashlib.sha256(data).hexdigest()
            if (digest, len(data)) != (body["content_sha256"], body["size_bytes"]):
                return {"status": "ALERT", "code": "AFTER_CAPTURE_BYTES_MISMATCH"}
            record["after_capture"] = {
                "data": data, "content_sha256": digest, "size_bytes": len(data),
                "dispatch": deepcopy(body)}
            return {"status": "CAPTURED", "grant_id": grant_id,
                    "content_sha256": digest, "size_bytes": len(data)}

    def transformation_evidence(self, grant_id):
        """Return the isolated before/after pair for independent verification.

        Capture availability is not proof that the instruction was executed.
        """
        with self._lock:
            record = self._records.get(grant_id)
            if record is None or record["state"] != "EXECUTING":
                return {"status": "ALERT", "code": "INSTRUCTION_NOT_EXECUTING"}
            if "before_capture" not in record or "after_capture" not in record:
                return {"status": "UNKNOWN", "code": "TRANSFORMATION_CAPTURE_INCOMPLETE"}
            return {"status": "CAPTURED", "grant_id": grant_id,
                    "context": deepcopy(record["context"]),
                    "instruction": deepcopy(record["grant"]["body"]["instruction"]),
                    "before": deepcopy(record["before_capture"]),
                    "after": deepcopy(record["after_capture"])}

    def verify_transformation(self, grant_id):
        """Independently compare immutable captures using the registered grant.

        This scoped result does not close the grant or upgrade journey verdicts.
        """
        from .transformation_dispatch import compare_captured_transformation
        with self._lock:
            evidence = self.transformation_evidence(grant_id)
            if evidence["status"] != "CAPTURED":
                return evidence
            outcome = compare_captured_transformation(evidence)
            return dict(outcome, grant_id=grant_id,
                        before_sha256=evidence["before"]["content_sha256"],
                        after_sha256=evidence["after"]["content_sha256"])

    def validated_reference(self, grant_id):
        """Derive a scoped reference only from independently verified captures.

        This does not close the instruction or certify the entire journey.
        """
        with self._lock:
            outcome = self.verify_transformation(grant_id)
            if outcome["status"] != "PASS_SCOPED":
                return outcome
            record = self._records[grant_id]
            after = record["after_capture"]
            dispatch = after["dispatch"]
            reference = {
                "run_id": record["context"]["run_id"],
                "artifact_id": record["context"]["artifact_id"],
                "step_id": record["context"]["step_id"],
                "handoff_id": dispatch["handoff_id"],
                "content_sha256": after["content_sha256"],
                "size_bytes": after["size_bytes"],
            }
            return {"status": "VERIFIED", "code": "SCOPED_REFERENCE_VALIDATED",
                    "grant_id": grant_id, "reference": reference,
                    "comparison": outcome}

    def close_verified(self, grant_id):
        """Atomically close a verified instruction and retain its audit reference.

        Failed or indeterminate comparisons never close the instruction.
        Closure prevents reuse within this registry's run and lifetime.
        """
        with self._lock:
            outcome = self.validated_reference(grant_id)
            if outcome["status"] != "VERIFIED":
                return outcome
            snapshot = deepcopy(outcome)
            transition = self._transition(
                grant_id, previous="EXECUTING", following="CLOSED")
            if transition["status"] != "TRANSITIONED":
                return transition
            self._records[grant_id]["closure"] = snapshot
            return dict(outcome, state="CLOSED")

    def closed_reference(self, *, artifact_id, step_id, handoff_id):
        """Retrieve a unique closed reference for the exact outgoing boundary."""
        with self._lock:
            matches = [
                record["closure"] for record in self._records.values()
                if record["state"] == "CLOSED" and "closure" in record
                and record["context"]["artifact_id"] == artifact_id
                and record["context"]["step_id"] == step_id
                and record["closure"]["reference"]["handoff_id"] == handoff_id
            ]
            if not matches:
                return {"status": "UNKNOWN", "code": "CLOSED_REFERENCE_UNAVAILABLE"}
            if len(matches) != 1:
                return {"status": "UNKNOWN", "code": "CLOSED_REFERENCE_AMBIGUOUS"}
            return deepcopy(matches[0])

    def verify_closed_boundary(self, *, artifact_id, step_id, handoff_id,
                               incoming, outgoing):
        """Match both authenticated observations to the exact closed captures."""
        with self._lock:
            closure = self.closed_reference(artifact_id=artifact_id,
                                            step_id=step_id, handoff_id=handoff_id)
            if closure["status"] != "VERIFIED":
                return closure
            for observation in (incoming, outgoing):
                if observation.get("status") in ("ALERT", "ERROR"):
                    return {"status": observation["status"], "code": observation["code"]}
                if (observation.get("scope") != "collected_dispatch_and_arrival"
                        or observation.get("status") != "VERIFIED"):
                    return {"status": "UNKNOWN", "code": "CLOSED_BOUNDARY_EVIDENCE_UNVERIFIED"}
            record = self._records[closure["grant_id"]]
            arrival = incoming["checks"]["arrival"]["arrival"]["body"]
            dispatch = outgoing["checks"]["dispatch"]["dispatch"]["body"]
            received = outgoing["checks"]["arrival"]["arrival"]["body"]
            if (arrival != record["before_capture"]["arrival"]
                    or dispatch != record["after_capture"]["dispatch"]):
                return {"status": "ALERT", "code": "CLOSED_BOUNDARY_CAPTURE_MISMATCH"}
            reference = closure["reference"]
            if any(received.get(key) != reference[key] for key in
                   ("run_id", "artifact_id", "handoff_id", "content_sha256", "size_bytes")):
                return {"status": "ALERT", "code": "CLOSED_REFERENCE_MISMATCH"}
            return {"status": "VERIFIED", "code": "CLOSED_BOUNDARY_REFERENCE_MATCH",
                    "grant_id": closure["grant_id"], "reference": reference}

