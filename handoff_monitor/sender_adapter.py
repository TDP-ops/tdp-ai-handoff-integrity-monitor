"""Sender-local signing, transport observation and passive dispatch verification."""
import base64
import json
import secrets
from pathlib import Path

from .receiver_evidence import IDENTIFIER, _crypto, _observe, validate_instruction_commitment
from .validation import _validators

DOMAIN = b"TDP-AI-HANDOFF-SENDER-OBSERVATION-V1\x00"


def observe_and_sign(*, plan, sent, artifact_id, file_path,
                     sender_id, key_id, private_key, _direct=False):
    """Sign measured sender bytes, not a claim of dispatch or delivery."""
    validators = _validators()
    if (not validators["run_plan"].is_valid(plan)
            or not validators["event"].is_valid(sent)):
        raise ValueError("Invalid plan or sender manifest")
    if sent["manifest_role"] != "sent" or sent["run_id"] != plan["run_id"]:
        raise ValueError("Sender handoff identity mismatch")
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
    artifact = artifacts[0]
    observation = artifact["observation"]
    if observation.get("access") != "verified" or observation.get("source") == "receiver":
        raise ValueError("Invalid sender observation")
    for identity in ((sender_id,) if _direct else (sender_id, key_id)):
        if not isinstance(identity, str) or not IDENTIFIER.fullmatch(identity):
            raise ValueError("Invalid signing identity")
    if not _direct:
        _, PrivateKey, _ = _crypto()
        if not isinstance(private_key, PrivateKey):
            raise TypeError("Sender Ed25519 private key required")
    path = Path(file_path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Sender evidence path is not a regular file")
    sha, size = _observe(path)
    if (artifact.get("content_sha256") != sha
            or (artifact.get("size_bytes") is not None
                and artifact["size_bytes"] != size)):
        raise ValueError("Sender-declared evidence differs from observed bytes")
    body = {
        "version": "tdp-sender-observation-v1",
        "observation_id": "SOBS-" + secrets.token_hex(16),
        "sender_id": sender_id,
        "key_id": key_id,
        "run_id": sent["run_id"],
        "handoff_id": sent["handoff_id"],
        "contract_id": sent["contract_id"],
        "contract_version": sent["contract_version"],
        "from_step": sent["from_step"],
        "to_step": sent["to_step"],
        "sent_event_id": sent["event_id"],
        "artifact_id": artifact_id,
        "artifact_version_id": artifact["artifact_version_id"],
        "attempt_number": attempt,
        "retry_of_handoff_id": sent.get("retry_of_handoff_id"),
        "content_sha256": sha,
        "size_bytes": size,
        "stage": "sender_local_observation",
    }
    if _direct:
        return {"body": body}
    payload = DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    return {"body": body,
            "signature": base64.b64encode(private_key.sign(payload)).decode("ascii")}


DISPATCH_DOMAIN = b"TDP-AI-HANDOFF-SENDER-DISPATCH-V1\x00"


def observe_dispatch(*, plan, sent, artifact_id, file_path,
                     sender_id, key_id, private_key, dispatch, instructions=None, _direct=False, observe_egress=None):
    """Observe a transport operation on the exact measured artifact bytes.

    The trusted transport adapter receives immutable bytes and the intended
    destination. It returns True only on confirmed transport acceptance,
    False on explicit rejection, or None when acceptance is indeterminate.
    Acceptance is not evidence of egress or receipt. The verifier-owned
    observer reads the actual outgoing transport record, independently of
    the dispatch callback, and never receives the prepared payload.
    """
    import hashlib

    if instructions is not None:
        validate_instruction_commitment(instructions)
        instructions = dict(instructions)
    if not callable(dispatch):
        raise TypeError("Dispatch adapter must be callable")
    if observe_egress is not None and not callable(observe_egress):
        raise TypeError("Egress observer must be callable")
    observation = observe_and_sign(
        plan=plan, sent=sent, artifact_id=artifact_id, file_path=file_path,
        sender_id=sender_id, key_id=key_id, private_key=private_key, _direct=_direct)
    source = observation["body"]
    # Read at most the previously measured size plus one byte. Never dispatch
    # bytes that differ from the signed source observation.
    with Path(file_path).open("rb") as stream:
        data = stream.read(source["size_bytes"] + 1)
    if (len(data) != source["size_bytes"]
            or hashlib.sha256(data).hexdigest() != source["content_sha256"]):
        raise ValueError("Artifact changed before dispatch")
    try:
        outcome = dispatch(data, source["to_step"])
    except Exception:
        # A transport exception may occur after acceptance. Do not retry
        # automatically or claim that nothing was sent.
        code = "DISPATCH_OUTCOME_UNKNOWN"
    else:
        if outcome is True:
            code = "TRANSPORT_ACCEPTED"
        elif outcome is False:
            code = "TRANSPORT_REJECTED"
        else:
            code = "DISPATCH_OUTCOME_UNKNOWN"
    # A report can be wrong, including when a transport raises after writing.
    # Measure the actual transport record separately, even on an exception.
    egress = None
    if observe_egress is not None:
        try:
            emitted = observe_egress()
            from .receiver_evidence import MAX_BYTES
            if isinstance(emitted, bytes) and len(emitted) <= MAX_BYTES:
                egress = {"content_sha256": hashlib.sha256(emitted).hexdigest(),
                          "size_bytes": len(emitted)}
        except Exception:
            pass
    body = dict(source)
    body.update(
        version="tdp-sender-dispatch-v1",
        stage="sender_dispatch",
        dispatch_id="DSP-" + secrets.token_hex(16),
        code=code,
    )
    if egress is not None:
        body["egress"] = egress
    if instructions is not None:
        body["instructions"] = dict(instructions)
    if _direct:
        return {"observation": observation, "dispatch": {"body": body}}
    payload = DISPATCH_DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    return {"observation": observation,
            "dispatch": {"body": body,
                         "signature": base64.b64encode(
                             private_key.sign(payload)).decode("ascii")}}


def read_collected_dispatch(*, registry, expected):
    """Read authenticated dispatch evidence without invoking transport.

    The expected context and measurements must be supplied independently by
    the verifier. Never create a sender observation from a dispatch report.
    """
    from .transport_adapter import TransferRun
    if isinstance(registry, TransferRun) and registry.direct_observation:
        return registry._read_direct_observation("dispatch", expected)
    getter = getattr(registry, "get_pending_dispatch", None)
    if not callable(getter):
        return {"status": "UNKNOWN", "reason": "dispatch_registry_unavailable"}
    check = getter(expected=expected)
    if isinstance(check, dict) and check.get("status") == "VERIFIED_DIRECT_OBSERVATION":
        return {"status": "ALERT", "reason": "external_direct_observation_not_trusted"}
    return check


def verify_collected_dispatch(*, plan, sent, artifact_id, sender_id, registry):
    """Bind passive dispatch evidence to the verifier's expected artifact."""
    from .receiver_evidence import DIGEST, MAX_BYTES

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
        return {"status": "ALERT", "reason": "sender_contract_mismatch"}
    artifacts = [a for a in sent["artifacts"] if a["artifact_id"] == artifact_id]
    if len(artifacts) != 1:
        return {"status": "ALERT", "reason": "sender_artifact_missing_or_duplicated"}
    if not isinstance(sender_id, str) or not IDENTIFIER.fullmatch(sender_id):
        return {"status": "UNKNOWN", "reason": "expected_sender_identity_unavailable"}
    artifact = artifacts[0]
    sha, size = artifact.get("content_sha256"), artifact.get("size_bytes")
    if sha is None or size is None:
        return {"status": "UNKNOWN", "reason": "expected_sender_measurement_missing"}
    if (not isinstance(sha, str) or not DIGEST.fullmatch(sha)
            or type(size) is not int or size < 0):
        return {"status": "ALERT", "reason": "invalid_expected_sender_measurement"}
    if size > MAX_BYTES:
        return {"status": "UNKNOWN", "reason": "sender_measurement_size_unsupported"}
    expected = {k: sent[k] for k in (
        "run_id", "handoff_id", "contract_id", "contract_version", "from_step", "to_step")}
    expected.update(sent_event_id=sent["event_id"], artifact_id=artifact_id,
                    artifact_version_id=artifact["artifact_version_id"],
                    attempt_number=attempt,
                    retry_of_handoff_id=sent.get("retry_of_handoff_id"),
                    sender_id=sender_id, content_sha256=sha, size_bytes=size)
    return classify_collected_dispatch(
        read_collected_dispatch(registry=registry, expected=expected))


def classify_collected_dispatch(check):
    """Translate authenticated dispatch outcomes into scoped sender results.

    Transport reports are diagnostics, not proof of egress or arrival.
    Preserve the original verification result and signed evidence.
    """
    if not isinstance(check, dict):
        return {"status": "UNKNOWN", "reason": "dispatch_verification_unavailable"}
    status = check.get("status")
    if status == "ALERT":
        return {**check, "dispatch_status": "INVALID_EVIDENCE"}
    if status == "UNKNOWN":
        return {**check, "dispatch_status": "UNCONFIRMED"}
    if status not in ("VERIFIED_SIGNATURE", "VERIFIED_DIRECT_OBSERVATION"):
        return {"status": "UNKNOWN", "reason": "unexpected_dispatch_verification_status",
                "dispatch_status": "UNCONFIRMED"}
    code = check.get("code")
    if code not in ("TRANSPORT_ACCEPTED", "TRANSPORT_REJECTED",
                    "DISPATCH_OUTCOME_UNKNOWN"):
        return {"status": "ALERT", "reason": "invalid_authenticated_dispatch_outcome",
                "dispatch_status": "INVALID_EVIDENCE"}
    result = {**check, "authentication_status": status,
              "transport_report": code, "scope": "authenticated_sender_dispatch_only"}
    report = check.get("dispatch", {})
    body = report.get("body", {}) if isinstance(report, dict) else None
    if not isinstance(body, dict):
        return {**result, "status": "ALERT", "dispatch_status": "INVALID_EVIDENCE",
                "reason": "invalid_dispatch_egress_measurement"}
    if "egress" in body:
        egress = body["egress"]
        source = {key: body.get(key) for key in ("content_sha256", "size_bytes")}
        try:
            validate_egress_measurement(egress)
            validate_egress_measurement(source)
        except ValueError:
            return {**result, "status": "ALERT", "dispatch_status": "INVALID_EVIDENCE",
                    "reason": "invalid_dispatch_egress_measurement"}
        if egress != source:
            return {**result, "status": "ALERT", "dispatch_status": "EGRESS_MISMATCH",
                    "reason": "dispatch_bytes_mismatch"}
        return {**result, "status": "VERIFIED", "dispatch_status": "EGRESS_OBSERVED",
                "reason": "EGRESS_OBSERVED"}
    return {**result, "status": "UNKNOWN", "dispatch_status": "UNCONFIRMED",
            "reason": "dispatch_egress_unobserved"}


def validate_egress_measurement(value):
    """Validate the measurement embedded in an authenticated dispatch."""
    from .receiver_evidence import DIGEST, MAX_BYTES
    if (not isinstance(value, dict) or set(value) != {"content_sha256", "size_bytes"}
            or not isinstance(value["content_sha256"], str)
            or not DIGEST.fullmatch(value["content_sha256"])
            or type(value["size_bytes"]) is not int
            or not 0 <= value["size_bytes"] <= MAX_BYTES):
        raise ValueError("Invalid egress measurement")
