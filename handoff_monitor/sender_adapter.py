"""Signed sender-local artifact observation, independent of transport."""
import base64
import json
import secrets
from pathlib import Path

from .receiver_evidence import IDENTIFIER, _crypto, _observe
from .validation import _validators

DOMAIN = b"TDP-AI-HANDOFF-SENDER-OBSERVATION-V1\x00"


def observe_and_sign(*, plan, sent, artifact_id, file_path,
                     sender_id, key_id, private_key):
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
    for identity in (sender_id, key_id):
        if not isinstance(identity, str) or not IDENTIFIER.fullmatch(identity):
            raise ValueError("Invalid signing identity")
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
    payload = DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    return {"body": body,
            "signature": base64.b64encode(private_key.sign(payload)).decode("ascii")}
