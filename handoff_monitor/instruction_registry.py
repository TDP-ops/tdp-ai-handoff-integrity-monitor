"""Run-scoped signed instruction registry owned by the verifier."""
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
        self._lock = RLock()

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
