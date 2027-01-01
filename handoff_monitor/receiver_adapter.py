"""Receiver-domain adapter creating a contextual receipt from actual local bytes.

The receiver, not the sender, invokes this adapter with its privately held
signing key. Manifest assertions and paths alone do not authenticate identity.
"""
import base64
import hashlib
import json
import secrets
from pathlib import Path

from .receiver_evidence import create_receiver_receipt, _observe, _crypto, IDENTIFIER, MAX_BYTES
from .validation import validate_handoff_records


def receive_and_sign(*, plan, sent, received, artifact_id, file_path,
                     receiver_id, key_id, private_key):
    """Fail closed if the observed bytes contradict recipient declarations.

    The caller must run this inside the recipient's separately controlled
    process/host, with a private key never shared with the sender.
    """
    errors = validate_handoff_records(plan, sent, received)
    if errors:
        raise ValueError("Invalid plan or handoff manifest")
    if (sent["manifest_role"] != "sent" or received["manifest_role"] != "received"
            or sent["run_id"] != received["run_id"]
            or sent["run_id"] != plan["run_id"]
            or any(sent[key] != received[key] for key in (
                "handoff_id", "contract_id", "contract_version",
                "from_step", "to_step"))):
        raise ValueError("Handoff identity mismatch")
    matches = [c for c in plan["contracts"] if (
        c["contract_id"] == sent["contract_id"]
        and c["version"] == sent["contract_version"]
        and c["from_step"] == sent["from_step"]
        and c["to_step"] == sent["to_step"])]
    if len(matches) != 1:
        raise ValueError("No unique matching contract")
    if (sent.get("attempt_number", 1) != received.get("attempt_number", 1)
            or sent.get("retry_of_handoff_id") != received.get("retry_of_handoff_id")):
        raise ValueError("Inconsistent attempt metadata")
    attempt = received.get("attempt_number", 1)
    if attempt > matches[0].get("max_attempts", 1):
        raise ValueError("Retry exceeds declared contract")
    artifacts = [a for a in received["artifacts"] if a["artifact_id"] == artifact_id]
    if len(artifacts) != 1:
        raise ValueError("Recipient artifact missing or duplicated")
    artifact = artifacts[0]
    if artifact.get("observation", {}).get("access") != "verified":
        raise ValueError("Recipient did not declare available local observation")
    path = Path(file_path)
    if not path.is_file():
        raise ValueError("Receiver evidence path is not a regular file")
    observed_sha, size = _observe(path)
    if (artifact.get("content_sha256") != observed_sha
            or (artifact.get("size_bytes") is not None
                and artifact["size_bytes"] != size)):
        raise ValueError("Receiver-declared evidence differs from observed bytes")
    # Receipt identity is newly generated inside receiver domain.
    receipt_id = "RCPT-" + secrets.token_hex(16)
    return create_receiver_receipt(
        file_path=path, private_key=private_key,
        receiver_id=receiver_id, key_id=key_id, receipt_id=receipt_id,
        run_id=received["run_id"], handoff_id=received["handoff_id"],
        contract_id=received["contract_id"],
        contract_version=received["contract_version"],
        from_step=received["from_step"], to_step=received["to_step"],
        sent_event_id=sent["event_id"], received_event_id=received["event_id"],
        artifact_id=artifact_id,
        artifact_version_id=artifact["artifact_version_id"],
        attempt_number=attempt,
    )


ARRIVAL_DOMAIN = b"TDP-AI-HANDOFF-RECEIVER-ARRIVAL-V1\x00"


def observe_arrival(*, plan, sent, artifact_id, receiver_id, key_id,
                    private_key, receive, instructions=None, _direct=False):
    """Observe immutable bytes returned by a trusted receiving adapter.

    The adapter receives the expected handoff and artifact identifiers.
    Bytes indicate an observed arrival, False an explicit negative result,
    and None an indeterminate result. Exceptions do not establish absence.
    """
    from .validation import _validators
    from .receiver_evidence import validate_instruction_commitment

    if instructions is not None:
        validate_instruction_commitment(instructions)
        instructions = dict(instructions)
    validators = _validators()
    if (not validators["run_plan"].is_valid(plan)
            or not validators["event"].is_valid(sent)):
        raise ValueError("Invalid plan or sender manifest")
    if sent["manifest_role"] != "sent" or sent["run_id"] != plan["run_id"]:
        raise ValueError("Handoff identity mismatch")
    matches = [c for c in plan["contracts"] if (
        c["contract_id"] == sent["contract_id"]
        and c["version"] == sent["contract_version"]
        and c["from_step"] == sent["from_step"]
        and c["to_step"] == sent["to_step"])]
    if len(matches) != 1:
        raise ValueError("No unique matching contract")
    attempt = sent.get("attempt_number", 1)
    if attempt > matches[0].get("max_attempts", 1):
        raise ValueError("Retry exceeds declared contract")
    artifacts = [a for a in sent["artifacts"] if a["artifact_id"] == artifact_id]
    if len(artifacts) != 1:
        raise ValueError("Sender artifact missing or duplicated")
    for identity in ((receiver_id,) if _direct else (receiver_id, key_id)):
        if not isinstance(identity, str) or not IDENTIFIER.fullmatch(identity):
            raise ValueError("Invalid signing identity")
    if not _direct:
        _, PrivateKey, _ = _crypto()
        if not isinstance(private_key, PrivateKey):
            raise TypeError("Receiver Ed25519 private key required")
    if not callable(receive):
        raise TypeError("Receive adapter must be callable")
    sha = size = None
    try:
        data = receive(sent["handoff_id"], artifact_id)
    except Exception:
        code = "ARRIVAL_OUTCOME_UNKNOWN"
    else:
        if isinstance(data, bytes) and len(data) <= MAX_BYTES:
            sha, size = hashlib.sha256(data).hexdigest(), len(data)
            code = "ARRIVAL_OBSERVED"
        elif data is False:
            code = "ARRIVAL_REJECTED"
        elif isinstance(data, bytes):
            code = "ARRIVAL_SIZE_UNSUPPORTED"
        else:
            code = "ARRIVAL_OUTCOME_UNKNOWN"
    body = {
        "version": "tdp-receiver-arrival-v1",
        "arrival_id": "ARR-" + secrets.token_hex(16),
        "receiver_id": receiver_id,
        "key_id": key_id,
        "run_id": sent["run_id"],
        "handoff_id": sent["handoff_id"],
        "contract_id": sent["contract_id"],
        "contract_version": sent["contract_version"],
        "from_step": sent["from_step"],
        "to_step": sent["to_step"],
        "sent_event_id": sent["event_id"],
        "artifact_id": artifact_id,
        "artifact_version_id": artifacts[0]["artifact_version_id"],
        "attempt_number": attempt,
        "retry_of_handoff_id": sent.get("retry_of_handoff_id"),
        "content_sha256": sha,
        "size_bytes": size,
        "stage": "receiver_arrival",
        "code": code,
    }
    if instructions is not None:
        body["instructions"] = dict(instructions)
    if _direct:
        return {"body": body}
    payload = ARRIVAL_DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    return {"body": body,
            "signature": base64.b64encode(private_key.sign(payload)).decode("ascii")}



REJECTION_DOMAIN = b"TDP-AI-HANDOFF-RECEIVER-REJECTION-V1\x00"


def observe_rejection(*, plan, sent, artifact_id, receiver_id, key_id,
                      private_key, receive, reject, instructions=None, _direct=False):
    """Observe arrival and a subsequent application rejection separately.

    The receiver-controlled reject callback receives the exact arrived bytes.
    An explicit True or {"rejected": True, "reason": "..."} result reports
    rejection. The reason is optional and attributed to the receiver. Exceptions
    and other outcomes do not establish rejection. The signed report requires independent
    verification before it can be used as evidence.
    """
    if not callable(receive) or not callable(reject):
        raise TypeError("Receive and reject adapters must be callable")
    data = None

    def capture(handoff_id, aid):
        nonlocal data
        data = receive(handoff_id, aid)
        return data

    arrival = observe_arrival(
        plan=plan, sent=sent, artifact_id=artifact_id, receiver_id=receiver_id,
        key_id=key_id, private_key=private_key, receive=capture,
        instructions=instructions, _direct=_direct)
    if arrival["body"]["code"] != "ARRIVAL_OBSERVED":
        return arrival, None
    try:
        rejected = reject(data)
    except Exception:
        return arrival, None
    reason = None
    if isinstance(rejected, dict):
        if set(rejected) - {"rejected", "reason"} or rejected.get("rejected") is not True:
            return arrival, None
        reason = rejected.get("reason")
        if reason is not None and (not isinstance(reason, str) or not reason.strip()):
            raise ValueError("Invalid rejection reason")
    elif rejected is not True:
        return arrival, None
    body = dict(arrival["body"])
    body.pop("instructions", None)
    body.update(version="tdp-receiver-rejection-v1",
                rejection_id="REJ-" + secrets.token_hex(16),
                stage="receiver_rejection", code="ARTIFACT_REJECTED")
    if reason is not None:
        body["reason"] = reason
    if _direct:
        return arrival, {"body": body}
    payload = REJECTION_DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    return arrival, {"body": body,
                     "signature": base64.b64encode(
                         private_key.sign(payload)).decode("ascii")}


def read_collected_arrival(*, registry, expected):
    """Read authenticated arrival evidence without invoking the receiver."""
    from .transport_adapter import TransferRun
    if isinstance(registry, TransferRun) and registry.direct_observation:
        return registry._read_direct_observation("arrival", expected)
    getter = getattr(registry, "get_pending_arrival", None)
    if not callable(getter):
        return {"status": "UNKNOWN", "reason": "arrival_registry_unavailable"}
    check = getter(expected=expected)
    if isinstance(check, dict) and check.get("status") == "VERIFIED_DIRECT_OBSERVATION":
        return {"status": "ALERT", "reason": "external_direct_observation_not_trusted"}
    return check


def _check_collected_arrival(*, plan, sent, artifact_id, receiver_id, registry):
    """Bind authenticated arrival evidence to the expected transfer and bytes."""
    from .validation import _validators
    from .receiver_evidence import DIGEST

    validators = _validators()
    if (not validators["run_plan"].is_valid(plan)
            or not validators["event"].is_valid(sent)
            or sent["manifest_role"] != "sent"
            or sent["run_id"] != plan["run_id"]):
        return {"status": "ALERT", "reason": "invalid_sender_manifest"}
    contracts = [c for c in plan["contracts"] if (
        c["contract_id"], c["version"], c["from_step"], c["to_step"]) == (
        sent["contract_id"], sent["contract_version"], sent["from_step"], sent["to_step"])]
    attempt = sent.get("attempt_number", 1)
    if len(contracts) != 1 or attempt > contracts[0].get("max_attempts", 1):
        return {"status": "ALERT", "reason": "receiver_contract_mismatch"}
    artifacts = [a for a in sent["artifacts"] if a["artifact_id"] == artifact_id]
    if len(artifacts) != 1:
        return {"status": "ALERT", "reason": "sender_artifact_missing_or_duplicated"}
    if not isinstance(receiver_id, str) or not IDENTIFIER.fullmatch(receiver_id):
        return {"status": "UNKNOWN", "reason": "expected_receiver_identity_unavailable"}
    artifact = artifacts[0]
    expected = {k: sent[k] for k in (
        "run_id", "handoff_id", "contract_id", "contract_version", "from_step", "to_step")}
    expected.update(sent_event_id=sent["event_id"], artifact_id=artifact_id,
                    artifact_version_id=artifact["artifact_version_id"],
                    attempt_number=attempt,
                    retry_of_handoff_id=sent.get("retry_of_handoff_id"),
                    receiver_id=receiver_id)
    check = read_collected_arrival(registry=registry, expected=expected)
    if not isinstance(check, dict) or check.get("status") not in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION"):
        return check
    report = check.get("arrival")
    body = report.get("body") if isinstance(report, dict) else None
    if not isinstance(body, dict) or body.get("code") != check.get("code"):
        return {**check, "status": "ALERT", "reason": "invalid_arrival_registry_result"}
    if body["code"] != "ARRIVAL_OBSERVED":
        return check
    sha, size = artifact.get("content_sha256"), artifact.get("size_bytes")
    if sha is None or size is None:
        return {**check, "status": "UNKNOWN", "reason": "expected_sender_measurement_missing",
                "authentication_status": check["status"]}
    if (not isinstance(sha, str) or not DIGEST.fullmatch(sha)
            or type(size) is not int or size < 0):
        return {**check, "status": "ALERT", "reason": "invalid_expected_sender_measurement"}
    if size > MAX_BYTES:
        return {**check, "status": "UNKNOWN", "reason": "sender_measurement_size_unsupported"}
    if (body["content_sha256"], body["size_bytes"]) != (sha, size):
        return {**check, "status": "ALERT", "reason": "arrival_bytes_mismatch",
                "authentication_status": check["status"]}
    return {**check, "measurement_status": "MATCHES_EXPECTED"}


def classify_collected_arrival(check):
    """Classify scoped arrival evidence without asserting global delivery."""
    if not isinstance(check, dict):
        return {"status": "UNKNOWN", "reason": "arrival_verification_unavailable"}
    status = check.get("status")
    if status == "ALERT":
        return {**check, "arrival_status": (
            "ARRIVAL_BYTES_MISMATCH" if check.get("reason") == "arrival_bytes_mismatch"
            else "INVALID_EVIDENCE")}
    if status == "UNKNOWN":
        return {**check, "arrival_status": "UNCONFIRMED"}
    if status not in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION"):
        return {"status": "UNKNOWN", "reason": "unexpected_arrival_verification_status",
                "arrival_status": "UNCONFIRMED"}
    code = check.get("code")
    outcomes = {
        "ARRIVAL_OBSERVED": "VERIFIED",
        "ARRIVAL_REJECTED": "ALERT",
        "ARRIVAL_SIZE_UNSUPPORTED": "UNKNOWN",
        "ARRIVAL_OUTCOME_UNKNOWN": "UNKNOWN",
    }
    if not isinstance(code, str) or code not in outcomes:
        return {"status": "ALERT", "reason": "invalid_authenticated_arrival_outcome",
                "arrival_status": "INVALID_EVIDENCE"}
    if code == "ARRIVAL_OBSERVED" and check.get("measurement_status") != "MATCHES_EXPECTED":
        return {**check, "status": "UNKNOWN", "authentication_status": status,
                "reason": "arrival_measurement_not_confirmed", "arrival_status": "UNCONFIRMED"}
    return {**check, "status": outcomes[code], "authentication_status": status,
            "arrival_status": code, "reason": code,
            "scope": "authenticated_receiver_arrival_only"}


def verify_collected_arrival(*, plan, sent, artifact_id, receiver_id, registry):
    """Verify and classify passive arrival evidence against expected bytes."""
    return classify_collected_arrival(_check_collected_arrival(
        plan=plan, sent=sent, artifact_id=artifact_id,
        receiver_id=receiver_id, registry=registry))

