"""Signed receiver-side observation outcomes, including explicit failures.

Evidence describes only the file inspected by B; it is not a transport receipt,
remote identity attestation or proof of global delivery. A verifier must pin
the receiver's public key and expected handoff context independently.
"""
import base64
import hashlib
import json
import re
import secrets
from pathlib import Path

from .receiver_check import check_receiver_file

DOMAIN = b"TDP-RECEIVER-OUTCOME-V1\x00"
SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
CODES = {
    "RECEIVED_VERIFIED_LOCALLY": "PASS_LOCAL",
    "NOT_RECEIVED": "ALERT",
    "INCOMPLETE": "ALERT",
    "INTEGRITY_MISMATCH": "ALERT",
    "UNREADABLE": "ALERT",
    "RECEIVER_CHECK_FAILED": "UNKNOWN",
}
FIELDS = frozenset((
    "version", "report_id", "receiver_id", "key_id", "run_id", "handoff_id",
    "artifact_id", "expected_sha256", "expected_size", "status", "code",
    "observed_sha256", "observed_size", "stage",
))


def _serialized(body):
    if not isinstance(body, dict) or set(body) != FIELDS:
        raise ValueError("Invalid outcome fields")
    if body["version"] != "tdp-receiver-outcome-v1":
        raise ValueError("Invalid outcome version")
    if body["code"] not in CODES or body["status"] != CODES[body["code"]]:
        raise ValueError("Inconsistent outcome")
    if body["stage"] != "receiver_observation":
        raise ValueError("Invalid stage")
    for key in ("report_id", "receiver_id", "key_id", "run_id", "handoff_id", "artifact_id"):
        value = body[key]
        if (not isinstance(value, str) or not 1 <= len(value) <= 256
                or not re.fullmatch(r"[A-Za-z0-9_.:-]+", value, re.ASCII)):
            raise ValueError("Invalid identifier")
    for key in ("expected_sha256", "observed_sha256"):
        value = body[key]
        if value is not None and (not isinstance(value, str) or not SHA256.fullmatch(value)):
            raise ValueError("Invalid digest")
    if body["expected_sha256"] is None:
        raise ValueError("Expected digest missing")
    for key in ("expected_size", "observed_size"):
        value = body[key]
        if value is not None and (type(value) is not int or value < 0 or value > 32 * 1024 * 1024):
            raise ValueError("Invalid size")
    if body["code"] == "RECEIVED_VERIFIED_LOCALLY":
        if (body["observed_sha256"] != body["expected_sha256"]
                or body["observed_size"] is None
                or (body["expected_size"] is not None
                    and body["observed_size"] != body["expected_size"])):
            raise ValueError("Positive outcome lacks matching observed bytes")
    return DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign_receiver_outcome(*, file_path, expected_sha256, expected_size,
                          private_key, receiver_id, key_id, run_id,
                          handoff_id, artifact_id):
    """Run on receiver B with B-owned signing key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("Receiver private key required")
    observation = check_receiver_file(
        file_path=file_path, expected_sha256=expected_sha256,
        expected_size=expected_size)
    body = {
        "version": "tdp-receiver-outcome-v1",
        "report_id": "OUT-" + secrets.token_hex(16),
        "receiver_id": receiver_id, "key_id": key_id,
        "run_id": run_id, "handoff_id": handoff_id,
        "artifact_id": artifact_id,
        "expected_sha256": expected_sha256, "expected_size": expected_size,
        "status": observation["status"], "code": observation["code"],
        "observed_sha256": observation.get("observed_sha256"),
        "observed_size": observation.get("observed_size"),
        "stage": "receiver_observation",
    }
    signature = private_key.sign(_serialized(body))
    return {"body": body, "signature": base64.b64encode(signature).decode("ascii")}


def verify_receiver_outcome(report, *, trusted_public_keys, expected,
                            seen_report_ids=None):
    """Check signature and verifier-owned expectation; never grant global PASS.

    expected must bind receiver_id, run_id, handoff_id, artifact_id,
    expected_sha256, and expected_size (which may be None).
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(report, dict) or set(report) != {"body", "signature"}:
        return {"status": "ALERT", "reason": "malformed_report"}
    try:
        payload = _serialized(report["body"])
        sig = base64.b64decode(report["signature"], validate=True)
        if len(sig) != 64:
            raise ValueError("Bad signature length")
    except (KeyError, ValueError, TypeError):
        return {"status": "ALERT", "reason": "malformed_report"}
    body = report["body"]
    required = {"receiver_id", "run_id", "handoff_id", "artifact_id",
                "expected_sha256", "expected_size"}
    if not isinstance(expected, dict) or not required.issubset(expected):
        return {"status": "UNKNOWN", "reason": "expected_context_unavailable"}
    if any(body.get(key) != value for key, value in expected.items()):
        return {"status": "ALERT", "reason": "context_mismatch"}
    if not isinstance(trusted_public_keys, dict):
        return {"status": "UNKNOWN", "reason": "trust_registry_unavailable"}
    key = trusted_public_keys.get((body["receiver_id"], body["key_id"]))
    if not isinstance(key, bytes) or len(key) != 32:
        return {"status": "UNKNOWN", "reason": "untrusted_receiver_key"}
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, payload)
    except (InvalidSignature, ValueError, TypeError):
        return {"status": "ALERT", "reason": "invalid_signature"}
    if seen_report_ids is not None:
        if not isinstance(seen_report_ids, set):
            return {"status": "UNKNOWN", "reason": "replay_store_unavailable"}
        if body["report_id"] in seen_report_ids:
            return {"status": "ALERT", "reason": "report_replay"}
        seen_report_ids.add(body["report_id"])
    if body["status"] == "PASS_LOCAL":
        return {"status": "VERIFIED_LOCAL_RECEIPT", "code": body["code"],
                "reason": "Receiver signed locally matching observed bytes"}
    if body["status"] == "ALERT":
        return {"status": "ALERT", "code": body["code"],
                "reason": "Receiver signed local observation failure"}
    return {"status": "UNKNOWN", "code": body["code"],
            "reason": "Receiver signed inability to inspect local file"}
