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
SCOPE_TYPES = frozenset(("removed_items", "docx_cells"))
MAX_SIGNED_ITEMS = 1000


def _valid_change_scope(value):
    """Strict, canonical v2 item-level authorization; no implicit wildcards."""
    if not isinstance(value, dict) or value.get("type") not in SCOPE_TYPES:
        return False
    if value["type"] == "removed_items":
        if set(value) != {"type", "items"} or not isinstance(value["items"], list):
            return False
        items = value["items"]
        return (0 < len(items) <= MAX_SIGNED_ITEMS
                and all(isinstance(x, str) and 0 < len(x) <= 256 for x in items)
                and items == sorted(set(items)))
    if set(value) != {"type", "changes"} or not isinstance(value["changes"], list):
        return False
    changes = value["changes"]
    if not (0 < len(changes) <= MAX_SIGNED_ITEMS):
        return False
    identities = []
    for change in changes:
        if (not isinstance(change, dict)
                or set(change) != {"cell", "before", "after"}):
            return False
        key = change["cell"]
        if not isinstance(key, str) or not 0 < len(key) <= 256:
            return False
        if any(x is not None and (not isinstance(x, str) or len(x) > 50000)
               for x in (change["before"], change["after"])):
            return False
        if change["before"] == change["after"]:
            return False
        identities.append(key)
    return identities == sorted(set(identities))


def _valid_instruction(value):
    """Validate the signed instruction envelope without interpreting its operation."""
    if not isinstance(value, dict) or set(value) != {
            "agent_id", "operation", "parameters", "limits",
            "required", "permitted", "protected"}:
        return False
    if (not isinstance(value["agent_id"], str)
            or not IDENTITY.fullmatch(value["agent_id"])
            or value["operation"] not in ("add", "remove", "replace", "transform")):
        return False
    def valid_json(item, depth=0):
        if depth > 12:
            return False
        if item is None or isinstance(item, (bool, int, str)):
            return not isinstance(item, str) or len(item) <= 50000
        if isinstance(item, list):
            return len(item) <= MAX_SIGNED_ITEMS and all(
                valid_json(v, depth + 1) for v in item)
        if isinstance(item, dict):
            return len(item) <= MAX_SIGNED_ITEMS and all(
                isinstance(k, str) and 0 < len(k) <= 256
                and valid_json(v, depth + 1) for k, v in item.items())
        return False
    if not all(isinstance(value[k], dict) and valid_json(value[k])
               for k in ("parameters", "limits")):
        return False
    # Selectors are format-specific exact identifiers. No implicit wildcard
    # or overlap between the three categories is authorized here.
    groups = []
    for name in ("required", "permitted", "protected"):
        selectors = value[name]
        if (not isinstance(selectors, list)
                or len(selectors) > MAX_SIGNED_ITEMS
                or not all(isinstance(v, str) and 0 < len(v) <= 256
                           for v in selectors)
                or selectors != sorted(set(selectors))):
            return False
        groups.append(set(selectors))
    required, permitted, protected = groups
    if (not required and not permitted
            or required & permitted or required & protected
            or permitted & protected):
        return False
    try:
        return len(json.dumps(value, ensure_ascii=True, allow_nan=False)) <= 1000000
    except (ValueError, TypeError, OverflowError):
        return False


def _payload(body):
    if not isinstance(body, dict):
        raise ValueError("Policy grant body invalid")
    version = body.get("version")
    if version == "tdp-policy-grant-v1":
        if set(body) != FIELDS:
            raise ValueError("Policy grant fields are invalid")
        domain = DOMAIN
    elif version == "tdp-policy-grant-v2":
        if (set(body) != FIELDS | {"change_scope"}
                or body.get("event_type") != "modified"
                or not _valid_change_scope(body["change_scope"])):
            raise ValueError("Invalid signed change scope")
        domain = b"TDP-POLICY-GRANT-V2\x00"
    elif version == "tdp-policy-grant-v3":
        if (set(body) != FIELDS | {"instruction"}
                or body.get("event_type") != "modified"
                or not _valid_instruction(body["instruction"])):
            raise ValueError("Invalid signed instruction")
        domain = b"TDP-POLICY-GRANT-V3\x00"
    else:
        raise ValueError("Unsupported policy grant version")
    for name in FIELDS - {"version", "event_type"}:
        value = body[name]
        if not isinstance(value, str) or not IDENTITY.fullmatch(value):
            raise ValueError("Invalid policy grant identifier: " + name)
    if body["event_type"] not in ACTIONS:
        raise ValueError("Unsupported policy grant action")
    return domain + json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("ascii")


def sign_policy_grant(*, private_key, issuer_id, key_id, policy_ref,
                      run_id, handoff_id, contract_id, contract_version,
                      step_id, artifact_id, event_type, event_id,
                      change_scope=None, instruction=None):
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
    if change_scope is not None:
        body["version"] = "tdp-policy-grant-v2"
        body["change_scope"] = change_scope
    if instruction is not None:
        if change_scope is not None:
            raise ValueError("Instruction and legacy change scope are mutually exclusive")
        body["version"] = "tdp-policy-grant-v3"
        body["instruction"] = instruction
    signature = private_key.sign(_payload(body))
    return {"body": body, "signature": base64.b64encode(signature).decode("ascii")}


def verify_policy_grant(grant, *, trusted_issuer_keys, issuer_policy_scope,
                        expected, seen_grant_ids=None, revoked_policy_refs=None,
                        revoked_issuer_keys=None):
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

    # Revocation comes from verifier-owned active policy state, not the grant.
    if revoked_policy_refs is None or revoked_issuer_keys is None:
        return {"status": "UNKNOWN", "code": "POLICY_REVOCATION_STATE_UNAVAILABLE"}
    if not isinstance(revoked_policy_refs, (set, frozenset)) or not isinstance(
            revoked_issuer_keys, (set, frozenset)):
        return {"status": "UNKNOWN", "code": "POLICY_REVOCATION_STATE_UNAVAILABLE"}
    if body["policy_ref"] in revoked_policy_refs or (
            body["issuer_id"], body["key_id"]) in revoked_issuer_keys:
        return {"status": "ALERT", "code": "POLICY_REVOKED"}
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
            "artifact_id": body["artifact_id"],
            "change_scope": body.get("change_scope"),
            **({"instruction": body["instruction"]} if "instruction" in body else {})}


def verify_event_policy_authorization(
        plan, manifest, event, grant, *,
        trusted_issuer_keys, issuer_policy_scope, seen_grant_ids=None,
        revoked_policy_refs=None, revoked_issuer_keys=None,
        expected_agent_id=None):
    """Bind signed policy grant to an actual declared handoff lifecycle event.

    This is a policy-specific verified outcome, not global handoff PASS.
    No plan, event or grant alone can authenticate the policy issuer.
    """
    if not all(isinstance(value, dict) for value in (plan, manifest, event)):
        return {"status": "ALERT", "code": "INVALID_POLICY_CONTEXT"}
    if manifest.get("run_id") != plan.get("run_id"):
        return {"status": "ALERT", "code": "POLICY_RUN_MISMATCH"}
    role = manifest.get("manifest_role")
    owner = manifest.get("from_step") if role == "sent" else (
        manifest.get("to_step") if role == "received" else None)
    if owner is None or event.get("step_id") != owner:
        return {"status": "ALERT", "code": "POLICY_EVENT_OWNER_MISMATCH"}
    if event.get("authorized_by_policy") is False:
        return {"status": "ALERT", "code": "POLICY_EVENT_EXPLICITLY_DENIED"}
    if event not in manifest.get("lifecycle_events", []):
        return {"status": "ALERT", "code": "POLICY_EVENT_NOT_IN_MANIFEST"}
    contracts = [
        contract for contract in plan.get("contracts", [])
        if (contract.get("contract_id"), contract.get("version"),
            contract.get("from_step"), contract.get("to_step")) == (
            manifest.get("contract_id"), manifest.get("contract_version"),
            manifest.get("from_step"), manifest.get("to_step"))]
    if len(contracts) != 1:
        return {"status": "ALERT", "code": "POLICY_CONTRACT_MISMATCH"}
    if event.get("event_type") not in contracts[0].get("allowed_lifecycle_events", []):
        return {"status": "ALERT", "code": "POLICY_EVENT_NOT_ALLOWED"}
    if event.get("event_type") == "modified":
        transform = event.get("transform_id")
        if transform is None:
            return {"status": "UNKNOWN", "code": "TRANSFORM_EVIDENCE_MISSING"}
        if transform not in contracts[0].get("allowed_transforms", []):
            return {"status": "ALERT", "code": "TRANSFORM_NOT_ALLOWED"}
    expected = {
        "policy_ref": event.get("policy_ref"),
        "run_id": plan.get("run_id"),
        "handoff_id": manifest.get("handoff_id"),
        "contract_id": manifest.get("contract_id"),
        "contract_version": manifest.get("contract_version"),
        "step_id": event.get("step_id"),
        "artifact_id": event.get("artifact_id"),
        "event_type": event.get("event_type"),
        "event_id": event.get("event_id"),
    }
    if any(not isinstance(value, str) or not value for value in expected.values()):
        return {"status": "ALERT", "code": "INVALID_POLICY_CONTEXT"}
    outcome = verify_policy_grant(
        grant, trusted_issuer_keys=trusted_issuer_keys,
        issuer_policy_scope=issuer_policy_scope,
        expected=expected, seen_grant_ids=seen_grant_ids,
        revoked_policy_refs=revoked_policy_refs,
        revoked_issuer_keys=revoked_issuer_keys)
    if outcome["status"] == "VERIFIED_POLICY_GRANT" and "instruction" in outcome:
        signed = outcome["instruction"]
        if not isinstance(expected_agent_id, str) or not IDENTITY.fullmatch(expected_agent_id):
            return {"status": "UNKNOWN", "code": "EXECUTION_AGENT_IDENTITY_UNVERIFIED"}
        if signed["agent_id"] != expected_agent_id:
            return {"status": "ALERT", "code": "SIGNED_INSTRUCTION_AGENT_MISMATCH"}
        if signed["parameters"].get("transform_id") != event.get("transform_id"):
            return {"status": "ALERT", "code": "SIGNED_TRANSFORM_IDENTIFIER_MISMATCH"}
    return outcome



def authorize_action_before_execution(
        plan, handoff, action, grant, *,
        trusted_issuer_keys, issuer_policy_scope,
        revoked_policy_refs=None, revoked_issuer_keys=None,
        expected_agent_id=None):
    """Deterministic pre-execution gate: ALLOW or BLOCK, never global PASS.

    The grant can be issued automatically by a separately authorized policy
    service; the agent must never sign its own permission. Both issuer trust
    and live revocation state must come from the verifier's control domain.
    A BLOCK carries a precise cause even where evidence is unavailable.
    """
    if not all(isinstance(item, dict) for item in (plan, handoff, action)):
        return {"decision": "BLOCK", "status": "ALERT", "code": "INVALID_POLICY_CONTEXT"}
    if plan.get("run_id") != handoff.get("run_id"):
        return {"decision": "BLOCK", "status": "ALERT", "code": "POLICY_RUN_MISMATCH"}
    owner = handoff.get("to_step")
    if owner is None or action.get("step_id") != owner:
        return {"decision": "BLOCK", "status": "ALERT", "code": "POLICY_EVENT_OWNER_MISMATCH"}
    if action.get("authorized_by_policy") is False:
        return {"decision": "BLOCK", "status": "ALERT", "code": "POLICY_EVENT_EXPLICITLY_DENIED"}
    matches = [contract for contract in plan.get("contracts", [])
               if (contract.get("contract_id"), contract.get("version"),
                   contract.get("from_step"), contract.get("to_step")) == (
                   handoff.get("contract_id"), handoff.get("contract_version"),
                   handoff.get("from_step"), handoff.get("to_step"))]
    if len(matches) != 1:
        return {"decision": "BLOCK", "status": "ALERT", "code": "POLICY_CONTRACT_MISMATCH"}
    contract = matches[0]
    operation = action.get("event_type")
    if operation not in contract.get("allowed_lifecycle_events", []):
        return {"decision": "BLOCK", "status": "ALERT", "code": "POLICY_EVENT_NOT_ALLOWED"}
    if operation == "modified":
        transform = action.get("transform_id")
        if transform is None:
            return {"decision": "BLOCK", "status": "UNKNOWN", "code": "TRANSFORM_EVIDENCE_MISSING"}
        if transform not in contract.get("allowed_transforms", []):
            return {"decision": "BLOCK", "status": "ALERT", "code": "TRANSFORM_NOT_ALLOWED"}
    if operation in ("rejected", "retired") and not action.get("reason"):
        return {"decision": "BLOCK", "status": "ALERT", "code": "POLICY_REASON_MISSING"}
    expected = {
        "policy_ref": action.get("policy_ref"),
        "run_id": plan.get("run_id"),
        "handoff_id": handoff.get("handoff_id"),
        "contract_id": handoff.get("contract_id"),
        "contract_version": handoff.get("contract_version"),
        "step_id": owner,
        "artifact_id": action.get("artifact_id"),
        "event_type": operation,
        "event_id": action.get("event_id"),
    }
    if any(not isinstance(value, str) or not value for value in expected.values()):
        return {"decision": "BLOCK", "status": "ALERT", "code": "INVALID_POLICY_CONTEXT"}
    outcome = verify_policy_grant(
        grant, trusted_issuer_keys=trusted_issuer_keys,
        issuer_policy_scope=issuer_policy_scope,
        expected=expected, revoked_policy_refs=revoked_policy_refs,
        revoked_issuer_keys=revoked_issuer_keys)
    if outcome["status"] == "VERIFIED_POLICY_GRANT" and "instruction" in outcome:
        signed = outcome["instruction"]
        # The agent identity must be supplied by the trusted execution
        # boundary, not inferred from the action's self-declared identity.
        if not isinstance(expected_agent_id, str) or not IDENTITY.fullmatch(expected_agent_id):
            return {"decision": "BLOCK", "status": "UNKNOWN",
                    "code": "EXECUTION_AGENT_IDENTITY_UNVERIFIED"}
        if signed["agent_id"] != expected_agent_id:
            return {"decision": "BLOCK", "status": "ALERT",
                    "code": "SIGNED_INSTRUCTION_AGENT_MISMATCH"}
        proposed = action.get("instruction")
        if not _valid_instruction(proposed):
            return {"decision": "BLOCK", "status": "ALERT",
                    "code": "INVALID_EXECUTION_INSTRUCTION"}
        # Canonical JSON comparison also distinguishes booleans from integers.
        if json.dumps(proposed, sort_keys=True, separators=(",", ":")) != json.dumps(
                signed, sort_keys=True, separators=(",", ":")):
            return {"decision": "BLOCK", "status": "ALERT",
                    "code": "SIGNED_EXECUTION_INSTRUCTION_MISMATCH"}
        if signed["parameters"].get("transform_id") != action.get("transform_id"):
            return {"decision": "BLOCK", "status": "ALERT",
                    "code": "SIGNED_TRANSFORM_IDENTIFIER_MISMATCH"}
    return dict(outcome, decision=(
        "ALLOW" if outcome["status"] == "VERIFIED_POLICY_GRANT" else "BLOCK"))
