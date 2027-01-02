"""Transport integration boundaries for independently operated participants.

Bind the existing application's transport functions once per participant.
No transport protocol, private key exchange or automatic retry is introduced.
"""
import base64
from copy import deepcopy
import errno
import hashlib
import sqlite3
import json
import math
import os
import stat
from pathlib import Path
from types import MappingProxyType
from uuid import uuid4

from .sender_adapter import observe_dispatch, validate_egress_measurement
from .receiver_adapter import observe_arrival, observe_rejection
from .receiver_evidence import (IDENTIFIER, MAX_BYTES, _observe, instruction_commitment,
                                validate_instruction_commitment)
from .validation import _validators


_UNOBSERVED_INSTRUCTIONS = object()


def _new_id(prefix):
    return prefix + "-" + uuid4().hex


def _snapshot_instructions(value):
    """Preserve the native instruction value without interpreting its meaning.

    Bytes/text retain their exact content. Structured native values retain
    their types, nesting, keys and order; no JSON reserialization is used.
    """
    if value is _UNOBSERVED_INSTRUCTIONS:
        return {"status": "NOT_OBSERVED"}
    if value is None:
        return {"status": "ABSENT"}
    return {"status": "OBSERVED", "content": deepcopy(value)}


def _context(plan, sent, artifact_id, *, transfer=None):
    validators = _validators()
    if not validators["run_plan"].is_valid(plan) or not validators["event"].is_valid(sent):
        raise ValueError("Invalid transfer context")
    artifacts = [a for a in sent["artifacts"] if a["artifact_id"] == artifact_id]
    if len(artifacts) != 1:
        raise ValueError("No unique artifact")
    context = {k: sent[k] for k in (
        "run_id", "handoff_id", "contract_id", "contract_version",
        "from_step", "to_step")}
    context.update(sent_event_id=sent["event_id"], artifact_id=artifact_id,
                   artifact_version_id=artifacts[0]["artifact_version_id"],
                   attempt_number=sent.get("attempt_number", 1),
                   retry_of_handoff_id=sent.get("retry_of_handoff_id"))
    if transfer is not None:
        # Immutable internal transport metadata, not a user-supplied plan file.
        context["transfer"] = transfer
    return MappingProxyType(context)


class TransferRun:
    """Run-scoped context constructed from the connected workflow's metadata.

    The integration binds native workflow metadata at run start. Contract
    declarations must come from that workflow; we never infer permissions
    from a file or from an observed action. No plan file is read.
    """

    def __init__(self, *, steps, contracts=None, critical_rule_ids=(), run_id=None,
                 plan_version=None, participant_ids=None, routes=None,
                 direct_observation=False, **metadata):
        steps = list(steps)
        run_id = _new_id("RUN") if run_id is None else run_id
        generated_routes = contracts is None
        if generated_routes:
            # Route context is a technical reference, not permission to modify X.
            if routes is None:
                if metadata.get("journey_mode", "linear") != "linear":
                    raise ValueError("Native DAG routes must come from workflow metadata")
                routes = zip(steps, steps[1:])
            contracts = [dict(contract_id="EDGE-" + hashlib.sha256(json.dumps(
                                  [run_id, source, destination], ensure_ascii=True,
                                  separators=(",", ":")).encode("ascii")).hexdigest()[:32],
                              version="1",
                              from_step=source, to_step=destination,
                              required_artifact_ids=[], accepted_versions={},
                              version_policy="observed_identity", required_rule_ids=[],
                              allowed_transforms=[], allowed_lifecycle_events=[])
                         for source, destination in routes]
        else:
            contracts = deepcopy(list(contracts))
            for contract in contracts:
                if "accepted_versions" not in contract:
                    contract["accepted_versions"] = {}
                    contract.setdefault("version_policy", "observed_identity")
        plan = dict(metadata, steps=steps, contracts=contracts,
                    critical_rule_ids=list(critical_rule_ids),
                    run_id=run_id,
                    plan_version=_new_id("PLAN") if plan_version is None else plan_version)
        if not _validators()["run_plan"].is_valid(plan):
            raise ValueError("Invalid native workflow metadata")
        if type(direct_observation) is not bool:
            raise ValueError("Invalid observation trust configuration")
        if direct_observation and (not isinstance(participant_ids, dict)
                or set(participant_ids) != set(steps)
                or any(not isinstance(value, str) or not IDENTIFIER.fullmatch(value)
                       for value in participant_ids.values())):
            raise ValueError("Direct observation requires verifier-owned participant bindings")
        self._direct_observation = direct_observation
        self._plan = deepcopy(plan)
        self._technical_contract_ids = frozenset(c["contract_id"] for c in contracts) if generated_routes else frozenset()
        self._participant_ids = deepcopy(participant_ids)
        self._instruction_observations = []

    @property
    def direct_observation(self):
        """Opt-in by the trusted host for callbacks in the same monitor process.

        No external report, transport metadata or participant can opt in.
        Separate processes must use the authenticated evidence collector.
        """
        return self._direct_observation

    def _capture_mode(self, step, identity):
        if self.direct_observation:
            participant = identity.get("sender_id", identity.get("receiver_id"))
            if self._participant_ids.get(step) != participant:
                raise ValueError("Direct observation participant binding mismatch")
            if identity["key_id"] is not None or identity["private_key"] is not None:
                raise ValueError("Direct observation and signed capture cannot be mixed")
            return True
        if identity["key_id"] is None or identity["private_key"] is None:
            raise ValueError("Signed observation requires a signing key")
        return False

    def _read_direct_observation(self, stage, expected):
        """Retrieve only evidence captured by this run, never imported reports."""
        if not self.direct_observation:
            return {"status": "UNKNOWN", "reason": "direct_observation_unavailable"}
        direction = {"dispatch": "sent", "arrival": "received",
                     "rejection": "received"}[stage]
        field = "rejection" if stage == "rejection" else "evidence"
        candidates = [r[field] for r in self._instruction_observations
                      if field in r and r["direction"] == direction
                      and all(r.get(k) == expected[k] for k in (
                          "run_id", "handoff_id", "artifact_id", "attempt_number"))]
        if not candidates:
            return {"status": "UNKNOWN", "reason": stage + "_observation_missing"}
        if any(report != candidates[0] for report in candidates):
            return {"status": "ALERT", "reason": "conflicting_direct_observations"}
        report = candidates[0]
        body = report["body"]
        if any(body.get(k) != value for k, value in expected.items()):
            return {"status": "ALERT", "reason": "direct_observation_context_mismatch"}
        return {"status": "VERIFIED_DIRECT_OBSERVATION", "code": body["code"],
                stage: deepcopy(report)}

    @property
    def run_id(self):
        return self._plan["run_id"]

    @property
    def plan_version(self):
        return self._plan["plan_version"]

    @property
    def instruction_observations(self):
        """Detached snapshots; verifier trust is established at capture."""
        return tuple(deepcopy({k: v for k, v in record.items() if k != "_payload"})
                     for record in self._instruction_observations)

    def _record_instructions(self, report, direction, snapshot, *, manifest, file_path=None, rejection=None, payload=None):
        body = report["body"]
        # Associate with the exact native transfer observed by the existing
        # capture, not merely the participant or artifact name.
        record = {key: body[key] for key in (
            "run_id", "handoff_id", "contract_id", "contract_version",
            "from_step", "to_step", "sent_event_id", "artifact_id",
            "artifact_version_id", "attempt_number", "retry_of_handoff_id")}
        record.update(direction=direction, transfer_outcome=body["code"],
                      evidence_id=body["dispatch_id" if direction == "sent"
                                       else "arrival_id"])
        record.update(snapshot)
        record["commitment"] = deepcopy(body["instructions"])
        record["evidence"] = deepcopy(report)
        record["manifest"] = deepcopy(manifest)
        if rejection is not None:
            record["rejection"] = deepcopy(rejection)
        if file_path is not None:
            record["file_path"] = os.fspath(file_path)
        if isinstance(payload, bytes) and len(payload) <= MAX_BYTES:
            record["_payload"] = payload
        self._instruction_observations.append(record)

    def _received_manifest(self, sent, body, *, artifact=None, rule_ids=(),
                           lifecycle_events=None, event_id=None):
        """Build a receiver manifest from actual local signed observation."""
        expected = next(a for a in sent["artifacts"]
                        if a["artifact_id"] == body["artifact_id"])
        local = {key: deepcopy(expected[key]) for key in (
            "artifact_id", "artifact_version_id", "kind", "required", "checks",
            "parent_version_ids", "derived_from_artifact_ids", "replaces_artifact_id")
            if key in expected}
        if artifact is not None:
            supplied = deepcopy(dict(artifact))
            for key in ("artifact_id", "artifact_version_id", "required"):
                if key in supplied and supplied[key] != local[key]:
                    raise ValueError("Native receiver artifact identity mismatch")
            local.update(supplied)
        for key in ("content_sha256", "size_bytes"):
            local.pop(key, None)
        observed = body["code"] == "ARRIVAL_OBSERVED"
        local["observation"] = {"source": "receiver",
                                "access": "verified" if observed else "unavailable",
                                "hash_computed_from_bytes": observed}
        if observed:
            local.update(content_sha256=body["content_sha256"], size_bytes=body["size_bytes"])
        received = {k: sent[k] for k in (
            "run_id", "handoff_id", "contract_id", "contract_version", "from_step", "to_step")}
        # Local manifest ID is generated from actual arrival evidence.
        received.update(event_id=body["arrival_id"] if event_id is None else event_id,
                        manifest_role="received", artifacts=[local], rule_ids=list(rule_ids),
                        attempt_number=body["attempt_number"])
        if body["retry_of_handoff_id"] is not None:
            received["retry_of_handoff_id"] = body["retry_of_handoff_id"]
        if lifecycle_events is not None:
            received["lifecycle_events"] = deepcopy(list(lifecycle_events))
        if not _validators()["event"].is_valid(received):
            raise ValueError("Invalid native receiver manifest")
        return received

    def verification_inputs(self, *, related_runs=(), participant_ids=None, _include_payloads=False):
        """Assemble verifier inputs directly from connected native observations.

        Expected participant identities come from verifier-side workflow bindings,
        not the signed reports. The sender manifest comes from sender observation,
        never from a receiver's copy of the transfer packet.
        """
        related_runs = tuple(related_runs)
        if self.direct_observation and (related_runs or participant_ids is not None):
            raise ValueError("Direct observations must use the same verifier-owned run")
        participants = self._participant_ids if participant_ids is None else participant_ids
        if not isinstance(participants, dict):
            raise ValueError("Native participant identity binding is required")
        grouped = {}
        for run in (self, *related_runs):
            if (not isinstance(run, TransferRun) or run._plan != self._plan
                    or run.direct_observation != self.direct_observation
                    or run._technical_contract_ids != self._technical_contract_ids):
                raise ValueError("Native run metadata mismatch")
            for record in run._instruction_observations:
                manifest = record["manifest"]
                hid, side = manifest["handoff_id"], record["direction"]
                entry = grouped.setdefault(hid, {})
                key = (side, record["artifact_id"])
                if key in entry:
                    if entry[key] != record:
                        raise ValueError("Conflicting native transfer observations")
                    continue
                entry[key] = record

        if not grouped:
            raise LookupError("No native transfer observations available")
        handoffs, sender_ids, receiver_ids, files, snapshots = [], {}, {}, {}, {}
        for hid, records in grouped.items():
            item = {}
            evidence = {}
            for side in ("sent", "received"):
                matching = [r for (direction, _), r in records.items() if direction == side]
                if not matching:
                    raise LookupError("Native " + side + " observation missing for " + hid)
                manifest = deepcopy(matching[0]["manifest"])
                for record in matching[1:]:
                    other = record["manifest"]
                    if ({k: v for k, v in manifest.items() if k != "artifacts"}
                            != {k: v for k, v in other.items() if k != "artifacts"}):
                        raise ValueError("Conflicting native manifest identity for " + hid)
                    manifest["artifacts"].extend(deepcopy(other["artifacts"]))
                item[side] = manifest
                paths = {r["artifact_id"]: r["file_path"] for r in matching
                         if r.get("file_path") is not None}
                if paths:
                    evidence["sender_files" if side == "sent" else "receiver_files"] = paths
            snapshots[hid] = {}
            for (side, aid), record in records.items():
                snapshot = {k: deepcopy(record[k]) for k in ("status", "content") if k in record}
                snapshots[hid].setdefault(aid, {})[side] = snapshot
            handoffs.append(item)
            if (item["sent"]["from_step"] not in participants
                    or item["sent"]["to_step"] not in participants):
                raise ValueError("Native participant identity missing")
            sender_ids[hid] = participants[item["sent"]["from_step"]]
            receiver_ids[hid] = participants[item["sent"]["to_step"]]
            files[hid] = evidence
        if self._plan.get("journey_mode", "linear") == "linear":
            order = {step: i for i, step in enumerate(self._plan["steps"])}
            handoffs.sort(key=lambda hop: order[hop["sent"]["from_step"]])
        result = dict(plan=deepcopy(self._plan), handoffs=handoffs,
                    sender_ids_by_handoff=sender_ids, receiver_ids_by_handoff=receiver_ids,
                    file_evidence=files, instruction_snapshots=snapshots)
        if _include_payloads:
            result["native_payloads"] = {hid: {
                aid: {side: record["_payload"] for (side, key), record in records.items()
                      if key == aid and "_payload" in record}
                for _, aid in records} for hid, records in grouped.items()}
            result["native_technical_contract_ids"] = self._technical_contract_ids
        return result

    def _prepare(self, *, from_step, to_step, artifact, file_path,
                 contract_id=None, contract_version=None, rule_ids=(),
                 handoff_id=None, event_id=None, attempt_number=1,
                 retry_of_handoff_id=None, prior_transfer=None, lifecycle_events=None):
        plan = deepcopy(self._plan)
        matches = [c for c in plan["contracts"]
                   if (c["from_step"], c["to_step"]) == (from_step, to_step)
                   and (contract_id is None or c["contract_id"] == contract_id)
                   and (contract_version is None or c["version"] == contract_version)]
        if len(matches) != 1:
            raise ValueError("No unique native transfer contract")
        contract = matches[0]
        artifact = deepcopy(dict(artifact))
        if prior_transfer is not None:
            previous, previous_id = self._open(prior_transfer)
            if previous["to_step"] != from_step:
                raise ValueError("Previous transfer does not end at this sender")
            previous_artifact = next(a for a in previous["artifacts"]
                                     if a["artifact_id"] == previous_id)
            # A native link explicitly identifies the previously received
            # artifact. Preserve its identity unless a new ID is declared.
            artifact.setdefault("artifact_id", previous_id)
        else:
            previous_artifact = None
        artifact.setdefault("artifact_id", _new_id("ART"))
        artifact.setdefault("required", artifact["artifact_id"] in
                            contract["required_artifact_ids"])
        # The native observer always measures transfer integrity. Do not
        # overwrite explicit structure, quality or exact-byte declarations.
        if contract.get("version_policy") == "observed_identity":
            artifact.setdefault("checks", {"exact_bytes": True})
        path = Path(file_path)
        if path.is_symlink() or not path.is_file():
            raise ValueError("Sender evidence path is not a regular file")
        sha, size = _observe(path)
        if (previous_artifact is not None
                and artifact["artifact_id"] == previous_artifact["artifact_id"]):
            if (sha, size) == (previous_artifact.get("content_sha256"),
                               previous_artifact.get("size_bytes")):
                artifact.setdefault("artifact_version_id",
                                    previous_artifact["artifact_version_id"])
                for field in ("parent_version_ids", "derived_from_artifact_ids", "replaces_artifact_id"):
                    if field in previous_artifact:
                        artifact.setdefault(field, deepcopy(previous_artifact[field]))
            else:
                artifact.setdefault("parent_version_ids",
                                    [previous_artifact["artifact_version_id"]])
        artifact.setdefault("artifact_version_id", _new_id("VER"))
        # Preserve any native declarations so the existing capture can detect
        # discrepancies instead of silently replacing them.
        artifact.setdefault("content_sha256", sha)
        artifact.setdefault("size_bytes", size)
        artifact["observation"] = {"source": "sender", "access": "verified",
                                   "hash_computed_from_bytes": True}
        sent = dict(run_id=plan["run_id"],
                    handoff_id=_new_id("HO") if handoff_id is None else handoff_id,
                    event_id=_new_id("EVT") if event_id is None else event_id,
                    from_step=from_step, to_step=to_step,
                    contract_id=contract["contract_id"],
                    contract_version=contract["version"], manifest_role="sent",
                    artifacts=[artifact], rule_ids=list(rule_ids),
                    attempt_number=attempt_number)
        if retry_of_handoff_id is not None:
            sent["retry_of_handoff_id"] = retry_of_handoff_id
        if lifecycle_events is not None:
            sent["lifecycle_events"] = deepcopy(list(lifecycle_events))
        aid = artifact["artifact_id"]
        transfer = json.dumps({"run_id": plan["run_id"],
                               "plan_version": plan["plan_version"],
                               "sent": sent, "artifact_id": aid},
                              sort_keys=True, separators=(",", ":"), allow_nan=False)
        context = _context(plan, sent, aid, transfer=transfer)
        return plan, sent, aid, file_path, context

    def _open(self, transfer):
        # Transport metadata is correlated here, not authenticated here.
        # Existing receiver signatures remain independent; envelope
        # authentication is performed by the evidence layer.
        packet = json.loads(transfer)
        if (not isinstance(packet, dict)
                or set(packet) != {"run_id", "plan_version", "sent", "artifact_id"}
                or packet["run_id"] != self.run_id
                or packet["plan_version"] != self.plan_version):
            raise ValueError("Transfer does not belong to the native run")
        sent, aid = packet["sent"], packet["artifact_id"]
        _context(self._plan, sent, aid)
        if sent["run_id"] != self.run_id or sent["manifest_role"] != "sent":
            raise ValueError("Transfer identity mismatch")
        return sent, aid


class ObservedSender:
    """Bind the native sender once; capture the actual transfer and instructions."""

    def __init__(self, *, send, sender_id, resolve, key_id=None, private_key=None,
                 observe_egress=None):
        if not callable(send) or not callable(resolve):
            raise TypeError("Send operation and native resolver must be callable")
        if observe_egress is not None and (not callable(observe_egress) or observe_egress is send):
            raise TypeError("Bind a separate verifier-owned transport observer")
        # Bound once by the trusted host, not obtained from native declarations.
        # The observer reads emitted bytes from the transport for this transfer.
        self._observe_egress = observe_egress
        self._send = send
        self._resolve = resolve
        self._identity = dict(sender_id=sender_id, key_id=key_id,
                              private_key=private_key)

    def send(self, *args, **kwargs):
        native = dict(self._resolve(*args, **kwargs))
        run = native.pop("run")
        instructions = _snapshot_instructions(
            native.pop("instructions", _UNOBSERVED_INSTRUCTIONS))
        if not isinstance(run, TransferRun):
            raise TypeError("Native sender requires a TransferRun")
        direct = run._capture_mode(native["from_step"], self._identity)
        plan, sent, artifact_id, file_path, context = run._prepare(**native)

        payload = None

        def dispatch(data, destination):
            nonlocal payload
            payload = data
            if destination != context["to_step"]:
                raise ValueError("Destination mismatch")
            return self._send(data, context, *args, **kwargs)

        result = observe_dispatch(plan=plan, sent=sent, artifact_id=artifact_id,
                                  file_path=file_path, dispatch=dispatch,
                                  instructions=instruction_commitment(instructions),
                                  observe_egress=(lambda: self._observe_egress(context))
                                  if self._observe_egress is not None else None,
                                  _direct=direct, **self._identity)
        run._record_instructions(result["dispatch"], "sent", instructions,
                                 manifest=sent, file_path=file_path, payload=payload)
        return result


class ObservedReceiver:
    """Bind the native receiver once; capture independently observed instructions."""

    def __init__(self, *, receive, receiver_id, resolve, key_id=None, private_key=None, reject=None):
        if not callable(receive) or not callable(resolve):
            raise TypeError("Receive operation and native resolver must be callable")
        if reject is not None and not callable(reject):
            raise TypeError("Reject operation must be callable")
        self._receive = receive
        self._reject = reject
        self._resolve = resolve
        self._identity = dict(receiver_id=receiver_id, key_id=key_id,
                              private_key=private_key)

    def receive(self, *args, **kwargs):
        native = dict(self._resolve(*args, **kwargs))
        instructions = _snapshot_instructions(
            native.pop("instructions", _UNOBSERVED_INSTRUCTIONS))
        receipt = dict(native.pop("received_metadata", {}))
        receiver_file = receipt.pop("file_path", None)
        if set(native) != {"run", "transfer"}:
            raise ValueError("Expected native run and transfer metadata")
        run, transfer = native["run"], native["transfer"]
        if not isinstance(run, TransferRun):
            raise TypeError("Native receiver requires a TransferRun")
        plan = deepcopy(run._plan)
        sent, artifact_id = run._open(transfer)
        direct = run._capture_mode(sent["to_step"], self._identity)
        context = _context(plan, sent, artifact_id, transfer=transfer)
        data = None

        def receive(handoff_id, aid):
            nonlocal data
            if (handoff_id, aid) != (context["handoff_id"], context["artifact_id"]):
                raise ValueError("Transfer context mismatch")
            data = self._receive(context, *args, **kwargs)
            return data

        capture = dict(plan=plan, sent=sent, artifact_id=artifact_id,
                       receive=receive, instructions=instruction_commitment(instructions),
                       _direct=direct, **self._identity)
        rejection = None
        if self._reject is None:
            report = observe_arrival(**capture)
        else:
            report, rejection = observe_rejection(
                **capture, reject=lambda data: self._reject(data, context, *args, **kwargs))
        manifest = run._received_manifest(sent, report["body"], **receipt)
        run._record_instructions(report, "received", instructions,
                                 manifest=manifest, file_path=receiver_file,
                                 rejection=rejection, payload=data)
        return data, report


def discover_transfer_logs(sources):
    """Inspect explicitly authorized log paths without reading their contents.

    Sources map stable source identifiers to local log paths. Discovery only
    establishes availability, not the format, authenticity or transfer outcome.
    No directory scanning, network requests or writes are performed.
    """
    from collections.abc import Mapping

    if not isinstance(sources, Mapping):
        raise TypeError("Sources must map identifiers to authorized log paths")
    results = {}
    for source_id, location in sources.items():
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("Invalid transfer source identifier")
        try:
            path = Path(location)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                result = {"status": "UNSUPPORTED_PATH", "retryable": False}
            else:
                result = check_transfer_log_access(sources, source_id)
        except (OSError, TypeError, ValueError) as exc:
            result = _log_access_failure(exc)
        results[source_id] = result
    return results


def recognize_transfer_log_format(location):
    """Recognize declared local log formats by filename.

    Recognition is provisional: actual content validation belongs to the
    reader. An extension alone is never evidence of a transfer.
    """
    try:
        suffix = Path(location).suffix.lower()
    except (TypeError, ValueError):
        return {"status": "INVALID_PATH", "format": None}
    formats = {".json": "JSON", ".jsonl": "JSON_LINES", ".ndjson": "JSON_LINES"}
    log_format = formats.get(suffix)
    return {"status": "FORMAT_RECOGNIZED" if log_format else "FORMAT_UNSUPPORTED",
            "format": log_format}


def open_transfer_log(sources, source_id):
    """Open an authorized local log in binary read-only mode.

    The caller owns the returned stream and must close it. Refuse nonregular
    files and final-component symbolic links; never create or truncate a log.
    """
    from collections.abc import Mapping

    if not isinstance(sources, Mapping) or source_id not in sources:
        raise ValueError("Unknown authorized transfer source")
    path = Path(sources[source_id])
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Transfer source must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        after = os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode)
                or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)):
            raise ValueError("Transfer source changed during opening")
        stream = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    return stream


def check_transfer_log_access(sources, source_id):
    """Check effective read access using the same safe opener as the reader.

    No log contents are consumed. A later open must still enforce permissions.
    """
    try:
        with open_transfer_log(sources, source_id):
            return {"status": "AVAILABLE", "retryable": False}
    except (OSError, TypeError, ValueError) as exc:
        return _log_access_failure(exc)


def _log_access_failure(exc):
    """Classify source failures without inferring a transfer outcome."""
    if isinstance(exc, PermissionError):
        status, retryable = "ACCESS_DENIED", False
    elif isinstance(exc, FileNotFoundError):
        status, retryable = "NOT_FOUND", True
    elif isinstance(exc, (TypeError, ValueError)):
        status, retryable = "INVALID_SOURCE", False
    elif isinstance(exc, InterruptedError):
        status, retryable = "SOURCE_INTERRUPTED", True
    elif isinstance(exc, (TimeoutError, BlockingIOError)):
        status, retryable = "SOURCE_TEMPORARILY_UNAVAILABLE", True
    elif exc.errno in {errno.EAGAIN, errno.EBUSY, errno.EIO,
                       getattr(errno, "ESTALE", -1),
                       getattr(errno, "ETIMEDOUT", -1)}:
        status, retryable = "SOURCE_TEMPORARILY_UNAVAILABLE", True
    else:
        status, retryable = "SOURCE_UNAVAILABLE", False
    return {"status": status, "retryable": retryable}


def inspect_transfer_sources(sources):
    """Combine discovery, format recognition and effective read access.

    Results describe source readiness only; they never assert delivery.
    The existing comparison APIs remain independent of source inspection.
    """
    from collections.abc import Mapping

    if not isinstance(sources, Mapping):
        raise TypeError("Sources must map identifiers to authorized log paths")
    configured = dict(sources)
    results = discover_transfer_logs(configured)
    for source_id, result in results.items():
        result["format"] = None
        if result["status"] != "AVAILABLE":
            continue
        recognized = recognize_transfer_log_format(configured[source_id])
        result["format"] = recognized["format"]
        if recognized["status"] != "FORMAT_RECOGNIZED":
            result["status"] = recognized["status"]
            result["retryable"] = False
        else:
            result["status"] = "READY"
            result["retryable"] = False
    return results


def read_transfer_log(sources, source_id, *, max_bytes=32 * 1024 * 1024):
    """Read a bounded JSON or JSON Lines snapshot without modifying its source.

    Return raw records only; no record is yet considered transfer evidence.
    Invalid or incomplete snapshots never return partial records.
    """
    from collections.abc import Mapping

    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if not isinstance(sources, Mapping) or source_id not in sources:
        return {"status": "INVALID_SOURCE", "records": [], "retryable": False}
    configured = dict(sources)
    recognized = recognize_transfer_log_format(configured[source_id])
    if recognized["status"] != "FORMAT_RECOGNIZED":
        return {"status": recognized["status"], "records": [], "retryable": False}
    try:
        with open_transfer_log(configured, source_id) as stream:
            before = os.fstat(stream.fileno())
            raw = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        current = Path(configured[source_id]).lstat()
        if (_snapshot_identity(before) != _snapshot_identity(after)
                or _snapshot_identity(after) != _snapshot_identity(current)):
            return {"status": "LOG_CHANGED_DURING_READ", "records": [],
                    "retryable": True}
    except (OSError, TypeError, ValueError) as exc:
        return {**_log_access_failure(exc), "records": []}
    if len(raw) > max_bytes:
        return {"status": "LOG_SIZE_LIMIT", "records": [], "retryable": False}

    if (recognized["format"] == "JSON_LINES" and raw
            and not raw.endswith(b"\n")):
        return {"status": "LOG_INCOMPLETE", "records": [], "retryable": True}

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("Nonstandard JSON constant")

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("Nonfinite JSON number")
        return number

    def parse(value):
        return json.loads(value, object_pairs_hook=unique_object,
                          parse_constant=reject_constant, parse_float=finite_float)

    try:
        decoded = raw.decode("utf-8")
        if recognized["format"] == "JSON_LINES":
            records = [parse(line) for line in decoded.split("\n") if line.strip()]
        else:
            value = parse(decoded)
            records = value if isinstance(value, list) else [value]
        if any(not isinstance(record, dict) for record in records):
            raise ValueError("Log records must be JSON objects")
    except json.JSONDecodeError:
        return {"status": "LOG_CONTENT_INVALID", "records": [], "retryable": True}
    except (ValueError, RecursionError):
        return {"status": "LOG_CONTENT_INVALID", "records": [], "retryable": False}
    return {"status": "READ", "records": records, "retryable": False,
            "file_identity": (after.st_dev, after.st_ino)}


def _snapshot_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns)


def extract_transfer_events(records):
    """Extract candidate transfer events using the existing engine vocabulary.

    Preserve original records and their positions. Native signed reports and
    flat records are accepted as candidates, not authenticated evidence.
    Unrecognized records are counted rather than interpreted heuristically.
    """
    if not isinstance(records, list):
        raise TypeError("Log records must be a list")
    stages = {
        "sender_dispatch": {
            "TRANSPORT_ACCEPTED", "TRANSPORT_REJECTED",
            "DISPATCH_OUTCOME_UNKNOWN"},
        "receiver_arrival": {
            "ARRIVAL_OBSERVED", "ARRIVAL_REJECTED",
            "ARRIVAL_SIZE_UNSUPPORTED", "ARRIVAL_OUTCOME_UNKNOWN"},
        "receiver_rejection": {"ARTIFACT_REJECTED"},
    }
    events = []
    ignored = []
    invalid = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            invalid.append(index)
            continue
        body = record.get("body", record)
        if not isinstance(body, dict):
            invalid.append(index)
            continue
        stage = body.get("stage")
        if not isinstance(stage, str) or stage not in stages:
            ignored.append(index)
            continue
        code = body.get("code")
        if (not isinstance(code, str) or code not in stages[stage]
                or any(not isinstance(body.get(key), str)
                       or not body[key].strip()
                       for key in ("run_id", "handoff_id", "artifact_id"))):
            invalid.append(index)
            continue
        events.append({"record_index": index, "stage": stage,
                       "code": code, "record": record})
    return {"events": events, "ignored_indices": ignored,
            "invalid_indices": invalid}


class TransferLogCollector:
    """Poll authorized sources and return newly observed candidate records.

    Checkpoints are durable with a registry, otherwise in memory. They describe collection,
    not authentication or replay protection. Call poll on each collection
    cycle; no background thread or external service is required.
    """

    def __init__(self, sources, *, max_bytes=32 * 1024 * 1024,
                 registry=None, expected_context=None):
        from collections.abc import Mapping

        if not isinstance(sources, Mapping):
            raise TypeError("Sources must map identifiers to authorized log paths")
        if type(max_bytes) is not int or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        if (registry is None) != (expected_context is None):
            raise ValueError("Registry and verifier context must be configured together")
        if expected_context is not None and not callable(expected_context):
            raise TypeError("Expected context must be a verifier-controlled callable")
        self._registry = registry
        self._expected_context = expected_context
        self._sources = dict(sources)
        if any(not isinstance(key, str) or not key.strip()
               for key in self._sources):
            raise ValueError("Invalid transfer source identifier")
        self._max_bytes = max_bytes
        self._checkpoints = {}
        self._file_identities = {}
        self._generations = {}

    def poll(self):
        results = {}
        readiness = inspect_transfer_sources(self._sources)
        for source_id in self._sources:
            source = readiness[source_id]
            if source["status"] != "READY":
                results[source_id] = {**source, "events": []}
                continue
            snapshot = read_transfer_log(
                self._sources, source_id, max_bytes=self._max_bytes)
            if snapshot["status"] != "READ":
                results[source_id] = {**snapshot, "format": source["format"],
                                      "events": []}
                continue
            records = snapshot["records"]
            fingerprints = tuple(
                hashlib.sha256(json.dumps(
                    record, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=True).encode("ascii")).hexdigest()
                for record in records)
            revision = None
            if self._registry is not None:
                try:
                    cursor = self._registry.load_transfer_checkpoint(
                        source_id=source_id, location=self._sources[source_id])
                    if cursor is not None:
                        self._checkpoints[source_id] = cursor["fingerprints"]
                        self._file_identities[source_id] = cursor["file_identity"]
                        self._generations[source_id] = cursor["generation"]
                        revision = cursor["revision"]
                    else:
                        self._checkpoints.pop(source_id, None)
                        self._file_identities.pop(source_id, None)
                        self._generations.pop(source_id, None)
                except (ValueError, TypeError, OSError, sqlite3.DatabaseError):
                    results[source_id] = {"status": "CHECKPOINT_UNAVAILABLE",
                                          "retryable": True, "events": []}
                    continue
            previous = self._checkpoints.get(source_id, ())
            identity = snapshot["file_identity"]
            rotated = (source_id in self._file_identities
                       and self._file_identities[source_id] != identity)
            generation = self._generations.get(source_id, 0)
            if rotated:
                previous = ()
                generation += 1
            if fingerprints[:len(previous)] != previous:
                results[source_id] = {
                    "status": "LOG_CHANGED", "retryable": False,
                    "format": source["format"], "events": []}
                continue
            extracted = extract_transfer_events(records[len(previous):])
            for event in extracted["events"]:
                event["record_index"] += len(previous)
                event["source_id"] = source_id
                event["source_generation"] = generation
            normalized = []
            normalization_errors = []
            for event in extracted["events"]:
                try:
                    normalize = {
                        "sender_dispatch": normalize_dispatch_event,
                        "receiver_arrival": normalize_arrival_event,
                        "receiver_rejection": normalize_rejection_event,
                    }[event["stage"]]
                    normalized.append(normalize(event))
                except (ValueError, TypeError) as exc:
                    normalization_errors.append({
                        "record_index": event["record_index"],
                        "reason": str(exc),
                    })
            authentication_results = []
            for event in normalized:
                if self._registry is None:
                    outcome = {"status": "UNKNOWN", "reason": "authentication_not_configured"}
                else:
                    try:
                        expected = self._expected_context(
                            deepcopy(event["context"]), event["stage"])
                        outcome = self._registry.authenticate_collected_event(
                            event, observed_location=self._sources[source_id],
                            expected=expected, retain_pending=True)
                    except (ValueError, TypeError, KeyError, OSError):
                        outcome = {"status": "UNKNOWN", "reason": "verifier_context_unavailable"}
                authentication_results.append({
                    "record_index": event["record_index"],
                    "event_id": event["event_id"],
                    "result": outcome,
                })
            results[source_id] = {
                "status": "COLLECTED", "retryable": False,
                "format": source["format"],
                "source_generation": generation, "rotation_detected": rotated,
                "events": extracted["events"],
                "normalized_events": normalized,
                "authentication_results": authentication_results,
                "normalization_errors": normalization_errors,
                "ignored_indices": [i + len(previous)
                                    for i in extracted["ignored_indices"]],
                "invalid_indices": [i + len(previous)
                                    for i in extracted["invalid_indices"]],
            }
            if self._registry is not None:
                # Never advance beyond evidence whose authentication is unresolved.
                # Already retained reports are safe to reprocess idempotently.
                unresolved = any(item["result"]["status"] == "UNKNOWN"
                                 and item["result"].get("reason") != "late_transfer_evidence"
                                 for item in authentication_results)
                if unresolved:
                    results[source_id].update(status="AUTHENTICATION_PENDING", retryable=True)
                    continue
                try:
                    saved = self._registry.save_transfer_checkpoint(
                        source_id=source_id, location=self._sources[source_id],
                        generation=generation, file_identity=identity,
                        fingerprints=fingerprints, expected_revision=revision)
                except (ValueError, TypeError, OSError, sqlite3.DatabaseError):
                    saved = False
                if not saved:
                    results[source_id].update(status="CHECKPOINT_NOT_COMMITTED", retryable=True)
                    continue
            self._checkpoints[source_id] = fingerprints
            self._file_identities[source_id] = identity
            self._generations[source_id] = generation
        return results


# Shared normalized candidate contract. Keep the original signed envelope
# untouched: normalization must never rewrite the bytes covered by a signature.
TRANSFER_EVENT_CONTEXT_FIELDS = (
    "run_id", "handoff_id", "contract_id", "contract_version",
    "from_step", "to_step", "sent_event_id", "artifact_id",
    "artifact_version_id", "attempt_number", "retry_of_handoff_id",
)
TRANSFER_EVENT_STAGE_FIELDS = MappingProxyType({
    "sender_dispatch": ("sender_id", "dispatch_id", "observation_id"),
    "receiver_arrival": ("receiver_id", "arrival_id"),
    "receiver_rejection": ("receiver_id", "rejection_id", "arrival_id"),
})
TRANSFER_EVENT_MEASUREMENT_FIELDS = ("content_sha256", "size_bytes")
TRANSFER_EVENT_NORMALIZED_VERSION = "tdp-collected-transfer-event-v1"
TRANSFER_EVENT_NORMALIZED_FIELDS = (
    "version", "source_id", "source_generation", "record_index",
    "stage", "code", "context", "participant_id", "event_id",
    "observation_id", "key_id", "measurement", "original_record",
    "authentication_status",
)


def transfer_event_candidate_fields(stage):
    """Return the native body fields required for a collected transfer stage.

    This contract describes candidate shape only. Missing values must not
    be fabricated and source trust must be established separately.
    """
    if not isinstance(stage, str) or stage not in TRANSFER_EVENT_STAGE_FIELDS:
        raise ValueError("Unsupported transfer stage")
    return frozenset(
        TRANSFER_EVENT_CONTEXT_FIELDS + TRANSFER_EVENT_STAGE_FIELDS[stage]
        + TRANSFER_EVENT_MEASUREMENT_FIELDS
        + ("version", "stage", "code", "key_id"))


def _normalize_transfer_candidate(candidate, stage):
    """Project native fields into the common candidate contract."""
    if not isinstance(candidate, dict) or candidate.get("stage") != stage:
        raise ValueError("Unexpected transfer candidate stage")
    record = candidate.get("record")
    if not isinstance(record, dict):
        raise ValueError("Missing original transfer record")
    body = record.get("body", record)
    if not isinstance(body, dict) or body.get("stage") != stage:
        raise ValueError("Original record stage mismatch")
    if body.get("code") != candidate.get("code"):
        raise ValueError("Original record outcome mismatch")
    missing = transfer_event_candidate_fields(stage) - body.keys()
    if missing:
        raise ValueError("Missing native transfer fields: " + ", ".join(sorted(missing)))
    _validate_transfer_candidate(candidate, record, body, stage)
    participant_field, event_field, *_ = TRANSFER_EVENT_STAGE_FIELDS[stage]
    return {
        "version": TRANSFER_EVENT_NORMALIZED_VERSION,
        "source_id": candidate.get("source_id"),
        "source_generation": candidate.get("source_generation"),
        "record_index": candidate.get("record_index"),
        "stage": stage,
        "code": body["code"],
        "context": {field: deepcopy(body[field])
                    for field in TRANSFER_EVENT_CONTEXT_FIELDS},
        "participant_id": deepcopy(body[participant_field]),
        "event_id": deepcopy(body[event_field]),
        "observation_id": (deepcopy(body["observation_id"])
                           if stage == "sender_dispatch" else None),
        "key_id": deepcopy(body["key_id"]),
        "measurement": {field: deepcopy(body[field])
                        for field in TRANSFER_EVENT_MEASUREMENT_FIELDS},
        "original_record": deepcopy(record),
        "authentication_status": "NOT_AUTHENTICATED",
    }


def normalize_dispatch_event(candidate):
    """Normalize a collected sender dispatch without asserting its authenticity."""
    return _normalize_transfer_candidate(candidate, "sender_dispatch")


def normalize_arrival_event(candidate):
    """Normalize a collected receiver arrival without asserting its authenticity.

    Preserve the receiver's actual measurement, including explicit nulls
    for negative or indeterminate outcomes. Never substitute sender bytes.
    """
    return _normalize_transfer_candidate(candidate, "receiver_arrival")


def normalize_rejection_event(candidate):
    """Normalize a post-arrival rejection without authenticating it."""
    return _normalize_transfer_candidate(candidate, "receiver_rejection")


def _validate_transfer_candidate(candidate, record, body, stage):
    """Check native shape and measurements, without authenticating the source."""
    from .receiver_evidence import IDENTIFIER, DIGEST, MAX_BYTES

    versions = {
        "sender_dispatch": "tdp-sender-dispatch-v1",
        "receiver_arrival": "tdp-receiver-arrival-v1",
        "receiver_rejection": "tdp-receiver-rejection-v1",
    }
    codes = {
        "sender_dispatch": ("TRANSPORT_ACCEPTED", "TRANSPORT_REJECTED",
                            "DISPATCH_OUTCOME_UNKNOWN"),
        "receiver_arrival": ("ARRIVAL_OBSERVED", "ARRIVAL_REJECTED",
                             "ARRIVAL_SIZE_UNSUPPORTED", "ARRIVAL_OUTCOME_UNKNOWN"),
        "receiver_rejection": ("ARTIFACT_REJECTED",),
    }
    fields = transfer_event_candidate_fields(stage)
    if stage == "receiver_rejection" and "reason" in body:
        fields = set(fields) | {"reason"}
        if not isinstance(body["reason"], str) or not body["reason"].strip():
            raise ValueError("Invalid rejection reason")
    if stage in ("sender_dispatch", "receiver_arrival") and "instructions" in body:
        validate_instruction_commitment(body["instructions"])
        fields = set(fields) | {"instructions"}
    if stage == "sender_dispatch" and "egress" in body:
        validate_egress_measurement(body["egress"])
        fields = set(fields) | {"egress"}
    if set(body) != fields or body["version"] != versions[stage]:
        raise ValueError("Invalid native transfer fields or version")
    if body["code"] not in codes[stage]:
        raise ValueError("Invalid transfer outcome")
    excluded = {"version", "stage", "code", "attempt_number",
                "retry_of_handoff_id", "content_sha256", "size_bytes", "reason", "instructions", "egress"}
    for field in fields - excluded:
        if not isinstance(body[field], str) or not IDENTIFIER.fullmatch(body[field]):
            raise ValueError("Invalid transfer identifier: " + field)
    retry = body["retry_of_handoff_id"]
    if retry is not None and (not isinstance(retry, str)
                              or not IDENTIFIER.fullmatch(retry)):
        raise ValueError("Invalid retry identifier")
    attempt = body["attempt_number"]
    if type(attempt) is not int or not 1 <= attempt <= 5:
        raise ValueError("Invalid transfer attempt")
    sha, size = body["content_sha256"], body["size_bytes"]
    if stage == "receiver_arrival" and body["code"] != "ARRIVAL_OBSERVED":
        if sha is not None or size is not None:
            raise ValueError("Unexpected arrival measurement")
    elif (not isinstance(sha, str) or not DIGEST.fullmatch(sha)
          or type(size) is not int or not 0 <= size <= MAX_BYTES):
        raise ValueError("Invalid transfer measurement")
    if "body" in record:
        if set(record) != {"body", "signature"} or not isinstance(record["signature"], str):
            raise ValueError("Invalid signed envelope")
        if len(base64.b64decode(record["signature"], validate=True)) != 64:
            raise ValueError("Invalid signature length")
    for field in ("record_index", "source_generation"):
        value = candidate.get(field)
        if type(value) is not int or value < 0:
            raise ValueError("Invalid collection position: " + field)
    source = candidate.get("source_id")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("Missing collection source")

