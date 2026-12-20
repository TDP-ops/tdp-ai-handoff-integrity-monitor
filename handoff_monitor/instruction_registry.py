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
