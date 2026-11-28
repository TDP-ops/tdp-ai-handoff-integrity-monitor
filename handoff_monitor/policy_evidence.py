"""Signed, scope-bound policy authorization evidence.

An authorization is trusted only if the verifier independently pins the
issuer key AND the issuer is preapproved for that policy reference.
The caller's grant is never its own source of authority.
"""
import base64
import json
import re
import secrets

DOMAIN = b"TDP-POLICY-GRANT-V1\x00"
IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}\Z", re.ASCII)
ACTIONS = frozenset(("rejected", "retired", "replaced", "modified"))
FIELDS = frozenset((
    "version", "grant_id", "issuer_id", "key_id", "policy_ref",
    "run_id", "handoff_id", "contract_id", "contract_version",
    "step_id", "artifact_id", "event_type", "event_id",
))


def _payload(body):
    if not isinstance(body, dict) or set(body) != FIELDS:
        raise ValueError("Policy grant fields are invalid")
    if body["version"] != "tdp-policy-grant-v1":
        raise ValueError("Unsupported policy grant version")
    for name in FIELDS - {"version", "event_type"}:
        value = body[name]
        if not isinstance(value, str) or not IDENTITY.fullmatch(value):
            raise ValueError("Invalid policy grant identifier: " + name)
    if body["event_type"] not in ACTIONS:
        raise ValueError("Unsupported policy grant action")
    return DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("ascii")


def sign_policy_grant(*, private_key, issuer_id, key_id, policy_ref,
                      run_id, handoff_id, contract_id, contract_version,
                      step_id, artifact_id, event_type, event_id):
    """Run only within the authorized policy issuer's trust domain."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("Issuer private key must be Ed25519")
    body = dict(
        version="tdp-policy-grant-v1",
        grant_id="GRANT-" + secrets.token_hex(16),
        issuer_id=issuer_id, key_id=key_id, policy_ref=policy_ref,
        run_id=run_id, handoff_id=handoff_id, contract_id=contract_id,
        contract_version=contract_version, step_id=step_id,
        artifact_id=artifact_id, event_type=event_type, event_id=event_id,
    )
    signature = private_key.sign(_payload(body))
    return {"body": body, "signature": base64.b64encode(signature).decode("ascii")}


def verify_policy_grant(grant, *, trusted_issuer_keys, issuer_policy_scope,
                        expected, seen_grant_ids=None):
    """Verify against independently configured issuer identity, scope and event.

    trusted_issuer_keys maps (issuer_id, key_id) to raw 32-byte Ed25519 keys.
    issuer_policy_scope maps issuer_id to allowed policy_ref identifiers.
    expected must supply every event scope field (including event_id).
    A verified signature permits only the stated action; it is not proof
    of executing that action or of receiver custody.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(grant, dict) or set(grant) != {"body", "signature"}:
        return {"status": "ALERT", "code": "MALFORMED_GRANT"}
    try:
        body = grant["body"]
        serialized = _payload(body)
        signature = base64.b64decode(grant["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError("Wrong Ed25519 signature length")
    except (ValueError, TypeError, KeyError):
        return {"status": "ALERT", "code": "MALFORMED_GRANT"}

    needed = FIELDS - {"version", "grant_id", "issuer_id", "key_id"}
    if (not isinstance(expected, dict) or set(expected) != needed):
        return {"status": "UNKNOWN", "code": "EXPECTED_POLICY_CONTEXT_MISSING"}
    if (not isinstance(trusted_issuer_keys, dict)
            or not isinstance(issuer_policy_scope, dict)):
        return {"status": "UNKNOWN", "code": "POLICY_TRUST_UNAVAILABLE"}

    key = trusted_issuer_keys.get((body["issuer_id"], body["key_id"]))
    if not isinstance(key, bytes) or len(key) != 32:
        return {"status": "ALERT", "code": "UNTRUSTED_POLICY_ISSUER"}
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, serialized)
    except (InvalidSignature, ValueError, TypeError):
        return {"status": "ALERT", "code": "INVALID_POLICY_SIGNATURE"}

    if (body["policy_ref"] not in issuer_policy_scope.get(body["issuer_id"], ())):
        return {"status": "ALERT", "code": "POLICY_ISSUER_NOT_AUTHORIZED"}
    if any(body[name] != value for name, value in expected.items()):
        return {"status": "ALERT", "code": "POLICY_GRANT_SCOPE_MISMATCH"}

    if seen_grant_ids is not None:
        if not isinstance(seen_grant_ids, set):
            return {"status": "UNKNOWN", "code": "POLICY_REPLAY_STORE_UNAVAILABLE"}
        if body["grant_id"] in seen_grant_ids:
            return {"status": "ALERT", "code": "POLICY_GRANT_REPLAY"}
        seen_grant_ids.add(body["grant_id"])

    return {"status": "VERIFIED_POLICY_GRANT",
            "code": "POLICY_AUTHORIZATION_VERIFIED",
            "grant_id": body["grant_id"],
            "policy_ref": body["policy_ref"],
            "event_type": body["event_type"],
            "artifact_id": body["artifact_id"]}
