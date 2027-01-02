"""Lot 5 local durable trust/replay store, not a remote identity provider.

A separately administered verifier enrolls pinned Ed25519 public keys and
expected contexts. Acceptance is an atomic SQLite transaction; the receipt
producer never enrolls keys or writes this registry. The SQLite file itself
must be protected by the verifier's host and access controls.
"""
import base64
import json
import os
import hashlib
import hmac
import sqlite3
from pathlib import Path

from .receiver_evidence import verify_receiver_receipt
from .receiver_outcome import verify_receiver_outcome

SCHEMA = """
CREATE TABLE IF NOT EXISTS trusted_keys (
 receiver_id TEXT NOT NULL,
 key_id TEXT NOT NULL,
 public_key BLOB NOT NULL CHECK(length(public_key) = 32),
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 PRIMARY KEY (receiver_id, key_id)
);
CREATE TABLE IF NOT EXISTS trusted_sender_keys (
 sender_id TEXT NOT NULL,
 key_id TEXT NOT NULL,
 public_key BLOB NOT NULL CHECK(length(public_key) = 32),
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 PRIMARY KEY (sender_id, key_id)
);
CREATE TABLE IF NOT EXISTS trusted_transfer_sources (
 source_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('sender_dispatch','receiver_arrival')),
 participant_id TEXT NOT NULL,
 key_id TEXT NOT NULL,
 location TEXT NOT NULL,
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 PRIMARY KEY (source_id, stage, participant_id, key_id)
);
CREATE TABLE IF NOT EXISTS accepted_transfer_events (
 event_id TEXT PRIMARY KEY,
 stage TEXT NOT NULL,
 participant_id TEXT NOT NULL,
 run_id TEXT NOT NULL,
 handoff_id TEXT NOT NULL,
 artifact_id TEXT NOT NULL,
 attempt_number INTEGER NOT NULL,
 UNIQUE(stage, participant_id, run_id, handoff_id, artifact_id, attempt_number)
);
CREATE TABLE IF NOT EXISTS transfer_collection_checkpoints (
 source_id TEXT PRIMARY KEY,
 location TEXT NOT NULL,
 generation INTEGER NOT NULL,
 file_identity_json TEXT NOT NULL,
 fingerprints_json TEXT NOT NULL,
 revision INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS closed_pending_transfers (
 run_id TEXT NOT NULL,
 handoff_id TEXT NOT NULL,
 artifact_id TEXT NOT NULL,
 attempt_number INTEGER NOT NULL,
 reason TEXT NOT NULL,
 PRIMARY KEY (run_id,handoff_id,artifact_id,attempt_number)
);
CREATE TABLE IF NOT EXISTS pending_transfer_evidence (
 event_id TEXT PRIMARY KEY,
 stage TEXT NOT NULL,
 participant_id TEXT NOT NULL,
 run_id TEXT NOT NULL,
 handoff_id TEXT NOT NULL,
 artifact_id TEXT NOT NULL,
 attempt_number INTEGER NOT NULL,
 report_sha256 TEXT NOT NULL CHECK(length(report_sha256)=64),
 report_json TEXT NOT NULL,
 source_id TEXT NOT NULL,
 source_location TEXT NOT NULL,
 UNIQUE(stage, participant_id, run_id, handoff_id, artifact_id, attempt_number)
);
CREATE TABLE IF NOT EXISTS accepted_transfer_fingerprints (
 event_id TEXT PRIMARY KEY,
 report_sha256 TEXT NOT NULL CHECK(length(report_sha256)=64)
);
CREATE TABLE IF NOT EXISTS accepted_receipts (
 receipt_id TEXT PRIMARY KEY,
 receiver_id TEXT NOT NULL,
 key_id TEXT NOT NULL,
 run_id TEXT NOT NULL,
 handoff_id TEXT NOT NULL,
 artifact_id TEXT NOT NULL,
 attempt_number INTEGER NOT NULL,
 content_sha256 TEXT NOT NULL,
 UNIQUE(receiver_id, run_id, handoff_id, artifact_id, attempt_number)
);
CREATE TABLE IF NOT EXISTS accepted_outcomes (
 report_id TEXT PRIMARY KEY,
 receiver_id TEXT NOT NULL,
 run_id TEXT NOT NULL,
 handoff_id TEXT NOT NULL,
 artifact_id TEXT NOT NULL
);
"""


class ReceiverTrustRegistry:
    """Single-host verifier-controlled SQLite registry.

    Administration is explicit. Never enroll a key from an untrusted receipt.
    All read+verify+insert receipt operations use BEGIN IMMEDIATE so concurrent
    checkers sharing one registry cannot both accept the same receipt.
    """

    def __init__(self, path):
        path = Path(path)
        if path.is_symlink():
            raise ValueError("Registry path must not be a symlink")
        path.parent.mkdir(parents=True, exist_ok=True)
        # Create new registries with private file permissions on POSIX.
        if not path.exists():
            try:
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(descriptor)
            except FileExistsError:
                pass
        self.path = path
        with self._connection() as conn:
            conn.executescript(SCHEMA)

    def _connection(self):
        connection = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    @staticmethod
    def _key_identity(receiver_id, key_id, public_key):
        from .receiver_evidence import IDENTIFIER
        if (not isinstance(receiver_id, str) or not IDENTIFIER.fullmatch(receiver_id)
                or not isinstance(key_id, str) or not IDENTIFIER.fullmatch(key_id)
                or not isinstance(public_key, bytes) or len(public_key) != 32):
            raise ValueError("Invalid independently provisioned public key")

    def enroll_pinned_key(self, *, receiver_id, key_id, public_key,
                          independently_expected_sha256):
        """Verifier-side out-of-band fingerprint check before enrollment.

        independently_expected_sha256 MUST come from a separately controlled
        verifier policy or manually verified channel, never from the receipt
        or an untrusted enrollment request. This is not a CA or remote proof.
        """
        self._key_identity(receiver_id, key_id, public_key)
        if (not isinstance(independently_expected_sha256, str)
                or len(independently_expected_sha256) != 64
                or any(c not in "0123456789abcdef"
                       for c in independently_expected_sha256)):
            raise ValueError("Invalid independently pinned key digest")
        observed = hashlib.sha256(public_key).hexdigest()
        if not hmac.compare_digest(observed, independently_expected_sha256):
            raise ValueError("Public key does not match verifier-side pin")
        self.enroll_key(receiver_id=receiver_id, key_id=key_id,
                        public_key=public_key)

    def enroll_key(self, *, receiver_id, key_id, public_key):
        """Privileged administration only: explicit immutable key enrollment."""
        self._key_identity(receiver_id, key_id, public_key)
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO trusted_keys(receiver_id,key_id,public_key) "
                    "VALUES(?,?,?)", (receiver_id, key_id, public_key))
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def revoke_key(self, *, receiver_id, key_id):
        """Revoke a pinned key; never accept new receipts from it."""
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "UPDATE trusted_keys SET revoked=1 WHERE receiver_id=? AND key_id=?",
                    (receiver_id, key_id))
                if cursor.rowcount != 1:
                    raise ValueError("Unknown key identity")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def rotate_key(self, *, receiver_id, old_key_id, new_key_id, new_public_key):
        """Atomically enroll a replacement key and revoke its predecessor."""
        self._key_identity(receiver_id, new_key_id, new_public_key)
        if old_key_id == new_key_id:
            raise ValueError("Key rotation requires a new key identifier")
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "UPDATE trusted_keys SET revoked=1 "
                    "WHERE receiver_id=? AND key_id=? AND revoked=0",
                    (receiver_id, old_key_id))
                if cursor.rowcount != 1:
                    raise ValueError("Old key unknown or revoked")
                conn.execute(
                    "INSERT INTO trusted_keys(receiver_id,key_id,public_key) "
                    "VALUES(?,?,?)", (receiver_id, new_key_id, new_public_key))
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def verify_and_record(self, receipt, *, expected, observed_file=None):
        """Accept one new verified receipt, or return ALERT/UNKNOWN without insertion.

        A VERIFIED_SIGNATURE result says only that a pinned key signed the
        declared content, not that an external receiver was authenticated.
        """
        if not isinstance(receipt, dict) or not isinstance(receipt.get("body"), dict):
            return {"status": "ALERT", "reason": "malformed_receipt"}
        body = receipt["body"]
        # A registry-level custody claim requires independently pinned
        # recipient identity and expected sender digest, never inferred from
        # the signed receipt. Partial context remains UNKNOWN.
        if (not isinstance(expected, dict)
                or not {"receiver_id", "content_sha256"}.issubset(expected)):
            return {"status": "UNKNOWN", "reason": "unbound_receiver_or_digest"}
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        "SELECT public_key,revoked FROM trusted_keys "
                        "WHERE receiver_id=? AND key_id=?",
                        (body.get("receiver_id"), body.get("key_id"))).fetchone()
                    if row is None:
                        conn.rollback()
                        return {"status": "UNKNOWN", "reason": "untrusted_receiver_key"}
                    if row[1]:
                        conn.rollback()
                        return {"status": "ALERT", "reason": "revoked_receiver_key"}
                    result = verify_receiver_receipt(
                        receipt, expected=expected,
                        trusted_public_keys={(body["receiver_id"], body["key_id"]): row[0]},
                        observed_file=observed_file,
                    )
                    if result["status"] != "VERIFIED_SIGNATURE":
                        conn.rollback()
                        return result
                    try:
                        conn.execute(
                            "INSERT INTO accepted_receipts "
                            "(receipt_id,receiver_id,key_id,run_id,handoff_id,"
                            "artifact_id,attempt_number,content_sha256) "
                            "VALUES(?,?,?,?,?,?,?,?)",
                            (body["receipt_id"], body["receiver_id"], body["key_id"],
                             body["run_id"], body["handoff_id"], body["artifact_id"],
                             body["attempt_number"], body["content_sha256"]))
                    except sqlite3.IntegrityError:
                        conn.rollback()
                        return {"status": "ALERT", "reason": "receipt_replay_or_fork"}
                    conn.commit()
                    return result
                except BaseException:
                    conn.rollback()
                    raise
        except (sqlite3.DatabaseError, OSError, ValueError, TypeError):
            return {"status": "UNKNOWN", "reason": "registry_unavailable"}

    def verify_outcome_and_record(self, report, *, expected):
        """Verify and atomically record signed receiver result, including failures.

        Requires a trusted, verifier-enrolled key and independently established
        expected context. A replay cannot pass after verifier restart.
        """
        if not isinstance(report, dict) or not isinstance(report.get("body"), dict):
            return {"status": "ALERT", "reason": "malformed_report"}
        body = report["body"]
        if not isinstance(expected, dict) or not {
                "receiver_id", "run_id", "handoff_id", "artifact_id",
                "expected_sha256", "expected_size"}.issubset(expected):
            return {"status": "UNKNOWN", "reason": "expected_context_unavailable"}
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    key = conn.execute(
                        "SELECT public_key, revoked FROM trusted_keys "
                        "WHERE receiver_id=? AND key_id=?",
                        (body.get("receiver_id"), body.get("key_id"))).fetchone()
                    if key is None:
                        conn.rollback()
                        return {"status": "UNKNOWN", "reason": "untrusted_receiver_key"}
                    if key[1]:
                        conn.rollback()
                        return {"status": "ALERT", "reason": "revoked_receiver_key"}
                    outcome = verify_receiver_outcome(
                        report, trusted_public_keys={
                            (body["receiver_id"], body["key_id"]): key[0]},
                        expected=expected)
                    # Only an authenticated report can enter replay history.
                    if outcome.get("reason") in (
                            "invalid_signature", "malformed_report",
                            "context_mismatch", "expected_context_unavailable"):
                        conn.rollback()
                        return outcome
                    if outcome["status"] not in (
                            "VERIFIED_LOCAL_RECEIPT", "ALERT", "UNKNOWN"):
                        conn.rollback()
                        return {"status": "UNKNOWN", "reason": "unsupported_outcome"}
                    if outcome.get("code") is None:
                        conn.rollback()
                        return outcome
                    try:
                        conn.execute(
                            "INSERT INTO accepted_outcomes "
                            "(report_id,receiver_id,run_id,handoff_id,artifact_id) "
                            "VALUES(?,?,?,?,?)",
                            (body["report_id"], body["receiver_id"], body["run_id"],
                             body["handoff_id"], body["artifact_id"]))
                    except sqlite3.IntegrityError:
                        conn.rollback()
                        return {"status": "ALERT", "reason": "report_replay"}
                    conn.commit()
                    return outcome
                except BaseException:
                    conn.rollback()
                    raise
        except (sqlite3.DatabaseError, OSError, ValueError, TypeError):
            return {"status": "UNKNOWN", "reason": "registry_unavailable"}


    def enroll_sender_key(self, *, sender_id, key_id, public_key,
                          independently_expected_sha256):
        """Pin a sender key independently of the receiver trust namespace."""
        self._key_identity(sender_id, key_id, public_key)
        if (not isinstance(independently_expected_sha256, str)
                or not hmac.compare_digest(hashlib.sha256(public_key).hexdigest(),
                                           independently_expected_sha256)):
            raise ValueError("Public key does not match verifier-side pin")
        with self._connection() as conn:
            conn.execute("INSERT INTO trusted_sender_keys(sender_id,key_id,public_key) "
                         "VALUES(?,?,?)", (sender_id, key_id, public_key))

    def revoke_sender_key(self, *, sender_id, key_id):
        with self._connection() as conn:
            cursor = conn.execute(
                "UPDATE trusted_sender_keys SET revoked=1 WHERE sender_id=? AND key_id=?",
                (sender_id, key_id))
            if cursor.rowcount != 1:
                raise ValueError("Unknown sender key identity")

    def verify_transfer_event(self, report, *, stage, expected, source_policy=None, record_event=True, allow_identical_duplicate=False, retain_pending=False):
        """Authenticate and atomically record a contextual transfer observation."""
        from .receiver_evidence import (IDENTIFIER, DIGEST, MAX_BYTES, _crypto,
                                        validate_instruction_commitment)
        from .sender_adapter import DOMAIN, DISPATCH_DOMAIN, validate_egress_measurement
        from .receiver_adapter import ARRIVAL_DOMAIN, REJECTION_DOMAIN

        configs = {
            "sender_local_observation": (
                DOMAIN, "tdp-sender-observation-v1", "sender_id",
                "observation_id", "trusted_sender_keys", set()),
            "sender_dispatch": (
                DISPATCH_DOMAIN, "tdp-sender-dispatch-v1", "sender_id",
                "dispatch_id", "trusted_sender_keys",
                {"TRANSPORT_ACCEPTED", "TRANSPORT_REJECTED", "DISPATCH_OUTCOME_UNKNOWN"}),
            "receiver_arrival": (
                ARRIVAL_DOMAIN, "tdp-receiver-arrival-v1", "receiver_id",
                "arrival_id", "trusted_keys",
                {"ARRIVAL_OBSERVED", "ARRIVAL_REJECTED", "ARRIVAL_SIZE_UNSUPPORTED",
                 "ARRIVAL_OUTCOME_UNKNOWN"}),
            "receiver_rejection": (
                REJECTION_DOMAIN, "tdp-receiver-rejection-v1", "receiver_id",
                "rejection_id", "trusted_keys", {"ARTIFACT_REJECTED"}),
        }
        if stage not in configs:
            raise ValueError("Unsupported transfer stage")
        domain, version, role, event_id, table, codes = configs[stage]
        context = {"run_id", "handoff_id", "contract_id", "contract_version",
                   "from_step", "to_step", "sent_event_id", "artifact_id",
                   "artifact_version_id", "attempt_number", "retry_of_handoff_id"}
        required = context | {role}
        if role == "sender_id":
            required |= {"content_sha256", "size_bytes"}
        if not isinstance(expected, dict) or not required.issubset(expected):
            return {"status": "UNKNOWN", "reason": "expected_context_unavailable"}
        fields = context | {role, event_id, "key_id", "version", "stage",
                            "content_sha256", "size_bytes"}
        if codes:
            fields.add("code")
        if stage == "sender_dispatch":
            fields.add("observation_id")
        elif stage == "receiver_rejection":
            fields.add("arrival_id")
        try:
            if not isinstance(report, dict) or set(report) != {"body", "signature"}:
                raise ValueError("Invalid report")
            body = report["body"]
            if stage == "receiver_rejection" and isinstance(body, dict) and "reason" in body:
                fields.add("reason")
                if not isinstance(body["reason"], str) or not body["reason"].strip():
                    raise ValueError("Invalid rejection reason")
            if (stage in ("sender_dispatch", "receiver_arrival")
                    and isinstance(body, dict) and "instructions" in body):
                validate_instruction_commitment(body["instructions"])
                fields.add("instructions")
            if stage == "sender_dispatch" and isinstance(body, dict) and "egress" in body:
                validate_egress_measurement(body["egress"])
                fields.add("egress")
            if not isinstance(body, dict) or set(body) != fields:
                raise ValueError("Invalid fields")
            if body["stage"] != stage or body["version"] != version:
                raise ValueError("Invalid stage or version")
            if codes and body["code"] not in codes:
                raise ValueError("Invalid outcome")
            for name in fields - {"version", "stage", "code", "attempt_number",
                                  "retry_of_handoff_id", "content_sha256", "size_bytes", "reason", "instructions", "egress"}:
                if not isinstance(body[name], str) or not IDENTIFIER.fullmatch(body[name]):
                    raise ValueError("Invalid identifier")
            retry = body["retry_of_handoff_id"]
            if retry is not None and (not isinstance(retry, str) or not IDENTIFIER.fullmatch(retry)):
                raise ValueError("Invalid retry identifier")
            if type(body["attempt_number"]) is not int or not 1 <= body["attempt_number"] <= 5:
                raise ValueError("Invalid attempt")
            sha, size = body["content_sha256"], body["size_bytes"]
            if stage == "receiver_arrival" and body["code"] != "ARRIVAL_OBSERVED":
                if sha is not None or size is not None:
                    raise ValueError("Unexpected measurement")
            elif (not isinstance(sha, str) or not DIGEST.fullmatch(sha)
                  or type(size) is not int or not 0 <= size <= MAX_BYTES):
                raise ValueError("Invalid measurement")
            signature = base64.b64decode(report["signature"], validate=True)
            if len(signature) != 64:
                raise ValueError("Invalid signature length")
            payload = domain + json.dumps(body, sort_keys=True, separators=(",", ":"),
                                          ensure_ascii=True, allow_nan=False).encode("ascii")
        except (ValueError, TypeError, KeyError):
            return {"status": "ALERT", "reason": "malformed_transfer_event"}
        if any(k not in fields or body[k] != v for k, v in expected.items()):
            return {"status": "ALERT", "reason": "context_mismatch"}
        try:
            InvalidSignature, _, PublicKey = _crypto()
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                if source_policy is not None:
                    source_id, location = source_policy
                    authorized = conn.execute(
                        "SELECT location,revoked FROM trusted_transfer_sources "
                        "WHERE source_id=? AND stage=? AND participant_id=? AND key_id=?",
                        (source_id, "receiver_arrival" if stage == "receiver_rejection" else stage,
                         body[role], body["key_id"])).fetchone()
                    if authorized is None or authorized[0] != location or authorized[1]:
                        conn.rollback()
                        return {"status": "ALERT", "reason": "source_policy_mismatch"}
                key = conn.execute(
                    f"SELECT public_key,revoked FROM {table} WHERE {role}=? AND key_id=?",
                    (body[role], body["key_id"])).fetchone()
                if key is None or key[1]:
                    conn.rollback()
                    return {"status": "UNKNOWN" if key is None else "ALERT",
                            "reason": "untrusted_transfer_key" if key is None else "revoked_transfer_key"}
                try:
                    PublicKey.from_public_bytes(key[0]).verify(signature, payload)
                except (InvalidSignature, ValueError, TypeError):
                    conn.rollback()
                    return {"status": "ALERT", "reason": "invalid_signature"}
                if retain_pending:
                    if source_policy is None or record_event:
                        conn.rollback()
                        return {"status": "ALERT", "reason": "invalid_pending_policy"}
                    fingerprint = hashlib.sha256(payload + signature).hexdigest()
                    identity = (body[event_id], stage, body[role], body["run_id"],
                                body["handoff_id"], body["artifact_id"], body["attempt_number"])
                    closed = conn.execute(
                        "SELECT reason FROM closed_pending_transfers WHERE run_id=? "
                        "AND handoff_id=? AND artifact_id=? AND attempt_number=?",
                        identity[3:]).fetchone()
                    if closed is not None:
                        conn.rollback()
                        return {"status": "UNKNOWN", "reason": "late_transfer_evidence",
                                "closure_reason": closed[0]}
                    existing = conn.execute(
                        "SELECT report_sha256 FROM pending_transfer_evidence WHERE event_id=?",
                        (body[event_id],)).fetchone()
                    if existing is not None:
                        conn.rollback()
                        if hmac.compare_digest(existing[0], fingerprint):
                            return {"status": "VERIFIED_SIGNATURE", "code": body.get("code"),
                                    "stage": stage, "pending": True, "duplicate": True}
                        return {"status": "ALERT", "reason": "pending_transfer_conflict"}
                    accepted = conn.execute(
                        "SELECT e.event_id,f.report_sha256 FROM accepted_transfer_events e "
                        "LEFT JOIN accepted_transfer_fingerprints f ON f.event_id=e.event_id "
                        "WHERE e.event_id=? OR (e.stage=? AND e.participant_id=? "
                        "AND e.run_id=? AND e.handoff_id=? AND e.artifact_id=? AND e.attempt_number=?)",
                        identity).fetchall()
                    if accepted:
                        conn.rollback()
                        if len(accepted) == 1 and accepted[0] == (body[event_id], fingerprint):
                            return {"status": "VERIFIED_SIGNATURE", "code": body.get("code"),
                                    "stage": stage, "pending": False, "duplicate": True}
                        return {"status": "ALERT", "reason": "transfer_event_replay_or_fork"}
                    try:
                        conn.execute(
                            "INSERT INTO pending_transfer_evidence VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                            identity + (fingerprint, json.dumps(report, sort_keys=True,
                                separators=(",", ":"), ensure_ascii=True, allow_nan=False),
                                source_policy[0], source_policy[1]))
                    except sqlite3.IntegrityError:
                        conn.rollback()
                        return {"status": "ALERT", "reason": "pending_transfer_conflict"}
                    conn.commit()
                    return {"status": "VERIFIED_SIGNATURE", "code": body.get("code"),
                            "stage": stage, "pending": True}
                if not record_event:
                    conn.rollback()
                    return {"status": "VERIFIED_SIGNATURE", "code": body.get("code"),
                            "stage": stage}
                fingerprint = hashlib.sha256(payload + signature).hexdigest()
                try:
                    conn.execute(
                        "INSERT INTO accepted_transfer_events VALUES(?,?,?,?,?,?,?)",
                        (body[event_id], stage, body[role], body["run_id"],
                         body["handoff_id"], body["artifact_id"], body["attempt_number"]))
                    conn.execute(
                        "INSERT INTO accepted_transfer_fingerprints VALUES(?,?)",
                        (body[event_id], fingerprint))
                except sqlite3.IntegrityError:
                    conn.rollback()
                    if allow_identical_duplicate:
                        existing = conn.execute(
                            "SELECT f.report_sha256 FROM accepted_transfer_fingerprints f "
                            "JOIN accepted_transfer_events e ON e.event_id=f.event_id "
                            "WHERE e.event_id=? AND e.stage=? AND e.participant_id=? "
                            "AND e.run_id=? AND e.handoff_id=? AND e.artifact_id=? "
                            "AND e.attempt_number=?",
                            (body[event_id], stage, body[role], body["run_id"],
                             body["handoff_id"], body["artifact_id"],
                             body["attempt_number"])).fetchone()
                        if existing is not None and hmac.compare_digest(existing[0], fingerprint):
                            return {"status": "VERIFIED_SIGNATURE", "code": body.get("code"),
                                    "stage": stage, "duplicate": True}
                    return {"status": "ALERT", "reason": "transfer_event_replay_or_fork"}
                conn.commit()
                return {"status": "VERIFIED_SIGNATURE", "code": body.get("code"),
                        "stage": stage}
        except (sqlite3.DatabaseError, OSError, RuntimeError, ValueError, TypeError):
            return {"status": "UNKNOWN", "reason": "registry_or_crypto_unavailable"}


    def compare_instruction_evidence(self, dispatch, arrival, *, expected_sender,
                                     expected_receiver):
        """Verify both existing envelopes against independent transfer expectations."""
        from .receiver_evidence import _compare_instruction_commitments
        from .transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS

        if (not isinstance(expected_sender, dict)
                or not isinstance(expected_receiver, dict)
                or any(k not in expected_sender or k not in expected_receiver
                       for k in TRANSFER_EVENT_CONTEXT_FIELDS)):
            return {"status": "UNKNOWN", "reason": "expected_context_unavailable"}
        if any(expected_sender[k] != expected_receiver[k]
               for k in TRANSFER_EVENT_CONTEXT_FIELDS):
            return {"status": "ALERT", "reason": "instruction_transfer_context_mismatch"}
        for report, stage, expected in (
                (dispatch, "sender_dispatch", expected_sender),
                (arrival, "receiver_arrival", expected_receiver)):
            if report is None:
                return {"status": "UNKNOWN", "reason": "instruction_evidence_missing"}
            check = self.verify_transfer_event(
                report, stage=stage, expected=expected, record_event=False)
            if check["status"] != "VERIFIED_SIGNATURE":
                return {"status": check["status"], "reason": check["reason"],
                        "stage": stage}
        return _compare_instruction_commitments(
            dispatch["body"].get("instructions"), arrival["body"].get("instructions"))

    def enroll_transfer_source(self, *, source_id, location, stage,
                               participant_id, key_id):
        """Privileged verifier policy: bind a local source to an enrolled key.

        Enrollment authorizes a location and signer, not the contents of a log.
        Never derive this policy from a collected record.
        """
        from .receiver_evidence import IDENTIFIER
        for value in (source_id, participant_id, key_id):
            if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
                raise ValueError("Invalid source or participant identity")
        tables = {
            "sender_dispatch": ("trusted_sender_keys", "sender_id"),
            "receiver_arrival": ("trusted_keys", "receiver_id"),
        }
        if not isinstance(stage, str) or stage not in tables:
            raise ValueError("Unsupported source stage")
        path = Path(location)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("Source location must be an absolute policy path")
        location = str(path)
        table, role = tables[stage]
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                key = conn.execute(
                    f"SELECT revoked FROM {table} WHERE {role}=? AND key_id=?",
                    (participant_id, key_id)).fetchone()
                if key is None or key[0]:
                    raise ValueError("Source signer key is unknown or revoked")
                existing = conn.execute(
                    "SELECT DISTINCT location,revoked FROM trusted_transfer_sources WHERE source_id=?",
                    (source_id,)).fetchall()
                if any(row[1] for row in existing):
                    raise ValueError("Revoked source identity cannot be re-enrolled")
                if any(row[0] != location for row in existing):
                    raise ValueError("Source identity already bound to another location")
                conn.execute(
                    "INSERT INTO trusted_transfer_sources "
                    "(source_id,stage,participant_id,key_id,location) VALUES(?,?,?,?,?)",
                    (source_id, stage, participant_id, key_id, location))
                conn.commit()
            except BaseException:
                conn.rollback()
                raise


    def verify_transfer_source(self, *, source_id, observed_location, stage,
                               participant_id, key_id):
        """Check collector-side location and signer against verifier policy.

        observed_location must come from the collector configuration, not
        the log body. This checks authorization, not cryptographic provenance.
        """
        from .receiver_evidence import IDENTIFIER
        for value in (source_id, participant_id, key_id):
            if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
                return {"status": "ALERT", "reason": "invalid_source_identity"}
        tables = {
            "sender_dispatch": ("trusted_sender_keys", "sender_id"),
            "receiver_arrival": ("trusted_keys", "receiver_id"),
        }
        if not isinstance(stage, str) or stage not in tables:
            return {"status": "ALERT", "reason": "invalid_source_stage"}
        try:
            path = Path(observed_location)
            if not path.is_absolute() or ".." in path.parts:
                return {"status": "ALERT", "reason": "invalid_source_location"}
            table, role = tables[stage]
            with self._connection() as conn:
                conn.execute("BEGIN")
                rows = conn.execute(
                    "SELECT stage,participant_id,key_id,location,revoked "
                    "FROM trusted_transfer_sources WHERE source_id=?",
                    (source_id,)).fetchall()
                if not rows:
                    return {"status": "UNKNOWN", "reason": "source_not_enrolled"}
                matching = next((row for row in rows
                                 if row[:3] == (stage, participant_id, key_id)), None)
                if matching is None:
                    return {"status": "ALERT", "reason": "source_signer_not_authorized"}
                if matching[3] != str(path):
                    return {"status": "ALERT", "reason": "source_location_mismatch"}
                if matching[4]:
                    return {"status": "ALERT", "reason": "source_revoked"}
                key = conn.execute(
                    f"SELECT revoked FROM {table} WHERE {role}=? AND key_id=?",
                    (participant_id, key_id)).fetchone()
                if key is None:
                    return {"status": "UNKNOWN", "reason": "source_key_unavailable"}
                if key[0]:
                    return {"status": "ALERT", "reason": "source_key_revoked"}
                return {"status": "AUTHORIZED_SOURCE", "reason": "source_policy_match"}
        except (sqlite3.DatabaseError, OSError, TypeError, ValueError):
            return {"status": "UNKNOWN", "reason": "source_registry_unavailable"}


    def authenticate_collected_event(self, candidate, *, observed_location, expected,
                                     retain_pending=False):
        """Authenticate original evidence against source policy and expected context.

        Do not consume replay history here: acceptance belongs to the subsequent
        correlation/recording step. Expected context is verifier-supplied.
        """
        from .transport_adapter import (normalize_dispatch_event, normalize_arrival_event,
                                        normalize_rejection_event)
        if not isinstance(candidate, dict):
            return {"status": "ALERT", "reason": "malformed_collected_event"}
        try:
            stage = candidate["stage"]
            normalize = {"sender_dispatch": normalize_dispatch_event,
                         "receiver_arrival": normalize_arrival_event,
                         "receiver_rejection": normalize_rejection_event}[stage]
            original = candidate["original_record"]
            rebuilt = normalize({
                "stage": stage, "code": candidate["code"],
                "source_id": candidate["source_id"],
                "source_generation": candidate["source_generation"],
                "record_index": candidate["record_index"], "record": original,
            })
            if rebuilt != candidate:
                return {"status": "ALERT", "reason": "normalized_event_mismatch"}
            source = self.verify_transfer_source(
                source_id=rebuilt["source_id"], observed_location=observed_location,
                stage="receiver_arrival" if stage == "receiver_rejection" else stage,
                participant_id=rebuilt["participant_id"],
                key_id=rebuilt["key_id"])
            if source["status"] != "AUTHORIZED_SOURCE":
                return source
            if "body" not in original or "signature" not in original:
                return {"status": "UNKNOWN", "reason": "unsigned_collected_event"}
            return self.verify_transfer_event(
                original, stage=stage, expected=expected,
                source_policy=(rebuilt["source_id"], str(Path(observed_location))),
                record_event=False, retain_pending=retain_pending)
        except (KeyError, TypeError, ValueError):
            return {"status": "ALERT", "reason": "malformed_collected_event"}


    def revoke_transfer_source(self, *, source_id):
        """Privileged, persistent revocation of every binding for a source."""
        from .receiver_evidence import IDENTIFIER
        if not isinstance(source_id, str) or not IDENTIFIER.fullmatch(source_id):
            raise ValueError("Invalid source identity")
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "UPDATE trusted_transfer_sources SET revoked=1 WHERE source_id=?",
                    (source_id,))
                if cursor.rowcount == 0:
                    raise ValueError("Unknown source identity")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise


    def match_pending_transfer(self, *, context, expected_sender_id,
                               expected_receiver_id):
        """Retrieve a context-bound dispatch/arrival pair in either arrival order.

        Recheck source authorization and signatures before returning evidence.
        Do not consume or finalize the pair here; custody owns the verdict.
        """
        from .transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS
        from .receiver_evidence import IDENTIFIER
        if not isinstance(context, dict) or set(context) != set(TRANSFER_EVENT_CONTEXT_FIELDS):
            return {"status": "UNKNOWN", "reason": "expected_context_unavailable"}
        for identity in (expected_sender_id, expected_receiver_id):
            if not isinstance(identity, str) or not IDENTIFIER.fullmatch(identity):
                return {"status": "UNKNOWN", "reason": "expected_participant_unavailable"}
        try:
            with self._connection() as conn:
                rows = conn.execute(
                    "SELECT stage,participant_id,report_json,source_id,source_location "
                    "FROM pending_transfer_evidence WHERE run_id=? AND handoff_id=? "
                    "AND artifact_id=? AND attempt_number=?",
                    (context["run_id"], context["handoff_id"], context["artifact_id"],
                     context["attempt_number"])).fetchall()
            evidence = {}
            checks = {}
            roles = {"sender_dispatch": ("dispatch", "sender_id", expected_sender_id),
                     "receiver_arrival": ("arrival", "receiver_id", expected_receiver_id),
                     "receiver_rejection": ("rejection", "receiver_id", expected_receiver_id)}
            for stage, participant, raw, source_id, location in rows:
                if stage not in roles:
                    return {"status": "ALERT", "reason": "unexpected_pending_stage"}
                name, role, expected_id = roles[stage]
                if participant != expected_id or name in evidence:
                    return {"status": "ALERT", "reason": "pending_participant_conflict"}
                report = json.loads(raw)
                body = report["body"]
                expected = dict(context, **{role: expected_id})
                if stage == "sender_dispatch":
                    # Sender measurement must be bound by custody to the
                    # independently supplied sender manifest before finalization.
                    expected.update(content_sha256=body["content_sha256"],
                                    size_bytes=body["size_bytes"])
                check = self.verify_transfer_event(
                    report, stage=stage, expected=expected,
                    source_policy=(source_id, location), record_event=False)
                checks[name] = check
                if check["status"] != "VERIFIED_SIGNATURE":
                    return {"status": check["status"], "reason": "pending_evidence_not_verified",
                            "checks": checks}
                evidence[name] = report
            missing = [name for name in ("dispatch", "arrival") if name not in evidence]
            if "rejection" in evidence and "arrival" in evidence:
                rejection = evidence["rejection"]["body"]
                arrival = evidence["arrival"]["body"]
                if (arrival["code"] != "ARRIVAL_OBSERVED"
                        or any(rejection[field] != arrival[field] for field in (
                            "arrival_id", "content_sha256", "size_bytes"))):
                    return {"status": "ALERT", "reason": "rejection_arrival_conflict",
                            "evidence": evidence, "checks": checks}
            if not missing:
                dispatch = evidence["dispatch"]["body"]
                arrival = evidence["arrival"]["body"]
                if dispatch["code"] == "TRANSPORT_REJECTED" and arrival["code"] == "ARRIVAL_OBSERVED":
                    return {"status": "ALERT", "reason": "transfer_outcome_conflict",
                            "evidence": evidence, "checks": checks}
                if arrival["code"] == "ARRIVAL_OBSERVED" and (
                        dispatch["content_sha256"], dispatch["size_bytes"]) != (
                        arrival["content_sha256"], arrival["size_bytes"]):
                    return {"status": "ALERT", "reason": "transfer_bytes_mismatch",
                            "evidence": evidence, "checks": checks}
            result = {"status": "UNKNOWN" if missing else "PAIR_AVAILABLE",
                      "reason": "pending_evidence_incomplete" if missing else "pending_pair_available",
                      "missing": missing, "evidence": evidence, "checks": checks}
            if not missing and ("instructions" in dispatch or "instructions" in arrival):
                from .receiver_evidence import _compare_instruction_commitments
                result["instruction_integrity"] = _compare_instruction_commitments(
                    dispatch.get("instructions"), arrival.get("instructions"))
            return result
        except (sqlite3.DatabaseError, OSError, ValueError, TypeError, KeyError):
            return {"status": "UNKNOWN", "reason": "pending_registry_unavailable"}


    def expire_pending_transfer(self, *, run_id, handoff_id, artifact_id,
                                attempt_number):
        """Close an incomplete attempt on an explicit verifier deadline.

        No arbitrary timeout is inferred. Keep only a closure marker so late
        evidence cannot silently reopen an expired attempt.
        """
        from .receiver_evidence import IDENTIFIER
        for value in (run_id, handoff_id, artifact_id):
            if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
                raise ValueError("Invalid transfer identity")
        if type(attempt_number) is not int or not 1 <= attempt_number <= 5:
            raise ValueError("Invalid transfer attempt")
        identity = (run_id, handoff_id, artifact_id, attempt_number)
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows = conn.execute(
                    "SELECT DISTINCT stage FROM pending_transfer_evidence WHERE "
                    "run_id=? AND handoff_id=? AND artifact_id=? AND attempt_number=?",
                    identity).fetchall()
                if {row[0] for row in rows} >= {"sender_dispatch", "receiver_arrival"}:
                    conn.rollback()
                    return {"status": "PAIR_AVAILABLE", "reason": "complete_pair_not_expired"}
                conn.execute(
                    "INSERT OR IGNORE INTO closed_pending_transfers VALUES(?,?,?,?,?)",
                    identity + ("verifier_deadline_elapsed",))
                conn.execute(
                    "DELETE FROM pending_transfer_evidence WHERE run_id=? AND handoff_id=? "
                    "AND artifact_id=? AND attempt_number=?", identity)
                conn.commit()
                return {"status": "UNKNOWN", "reason": "transfer_evidence_expired"}
            except BaseException:
                conn.rollback()
                raise


    def load_transfer_checkpoint(self, *, source_id, location):
        """Read a durable collection cursor bound to the configured source."""
        with self._connection() as conn:
            row = conn.execute(
                "SELECT location,generation,file_identity_json,fingerprints_json,revision "
                "FROM transfer_collection_checkpoints WHERE source_id=?",
                (source_id,)).fetchone()
        if row is None:
            return None
        if row[0] != str(Path(location)):
            raise ValueError("Checkpoint source location mismatch")
        return {"generation": row[1], "file_identity": tuple(json.loads(row[2])),
                "fingerprints": tuple(json.loads(row[3])), "revision": row[4]}

    def save_transfer_checkpoint(self, *, source_id, location, generation,
                                 file_identity, fingerprints, expected_revision):
        """Compare-and-swap a cursor after durable evidence processing.

        A stale concurrent collector cannot overwrite a newer checkpoint.
        """
        from .receiver_evidence import IDENTIFIER, DIGEST
        if not isinstance(source_id, str) or not IDENTIFIER.fullmatch(source_id):
            raise ValueError("Invalid checkpoint source")
        path = Path(location)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("Invalid checkpoint location")
        if type(generation) is not int or generation < 0:
            raise ValueError("Invalid checkpoint generation")
        if (not isinstance(file_identity, (tuple, list)) or len(file_identity) != 2
                or any(type(value) is not int or value < 0 for value in file_identity)):
            raise ValueError("Invalid checkpoint file identity")
        if (not isinstance(fingerprints, (tuple, list))
                or any(not isinstance(value, str) or not DIGEST.fullmatch(value)
                       for value in fingerprints)):
            raise ValueError("Invalid checkpoint fingerprints")
        if expected_revision is not None and (type(expected_revision) is not int
                                              or expected_revision < 1):
            raise ValueError("Invalid checkpoint revision")
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT location,generation,file_identity_json,fingerprints_json,revision "
                    "FROM transfer_collection_checkpoints WHERE source_id=?",
                    (source_id,)).fetchone()
                if row is None:
                    if expected_revision is not None or generation != 0:
                        conn.rollback()
                        return False
                    conn.execute(
                        "INSERT INTO transfer_collection_checkpoints VALUES(?,?,?,?,?,?)",
                        (source_id, str(path), generation, json.dumps(file_identity),
                         json.dumps(fingerprints), 1))
                else:
                    if row[0] != str(path) or row[4] != expected_revision:
                        conn.rollback()
                        return False
                    old_identity = tuple(json.loads(row[2]))
                    old_fingerprints = tuple(json.loads(row[3]))
                    same_file = tuple(file_identity) == old_identity
                    if (same_file and (generation != row[1] or
                            tuple(fingerprints[:len(old_fingerprints)]) != old_fingerprints)
                            or not same_file and generation != row[1] + 1):
                        conn.rollback()
                        return False
                    conn.execute(
                        "UPDATE transfer_collection_checkpoints SET generation=?,"
                        "file_identity_json=?,fingerprints_json=?,revision=? WHERE source_id=?",
                        (generation, json.dumps(file_identity), json.dumps(fingerprints),
                         row[4] + 1, source_id))
                conn.commit()
                return True
            except BaseException:
                conn.rollback()
                raise


    def get_pending_dispatch(self, *, expected):
        """Retrieve and reauthenticate a retained dispatch, without consuming it."""
        from .transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS
        required = set(TRANSFER_EVENT_CONTEXT_FIELDS) | {
            "sender_id", "content_sha256", "size_bytes"}
        if not isinstance(expected, dict) or set(expected) != required:
            return {"status": "UNKNOWN", "reason": "expected_context_unavailable"}
        try:
            identity = tuple(expected[k] for k in (
                "run_id", "handoff_id", "artifact_id", "attempt_number"))
            with self._connection() as conn:
                rows = conn.execute(
                    "SELECT participant_id,report_json,source_id,source_location "
                    "FROM pending_transfer_evidence WHERE stage='sender_dispatch' "
                    "AND run_id=? AND handoff_id=? AND artifact_id=? AND attempt_number=?",
                    identity).fetchall()
                closed = conn.execute(
                    "SELECT reason FROM closed_pending_transfers WHERE run_id=? "
                    "AND handoff_id=? AND artifact_id=? AND attempt_number=?",
                    identity).fetchone()
            if closed is not None:
                return {"status": "UNKNOWN", "reason": "transfer_evidence_expired"}
            if not rows:
                return {"status": "UNKNOWN", "reason": "dispatch_evidence_missing"}
            if len(rows) != 1 or rows[0][0] != expected["sender_id"]:
                return {"status": "ALERT", "reason": "pending_sender_conflict"}
            _, raw, source_id, location = rows[0]
            report = json.loads(raw)
            check = self.verify_transfer_event(
                report, stage="sender_dispatch", expected=expected,
                source_policy=(source_id, location), record_event=False)
            if check["status"] != "VERIFIED_SIGNATURE":
                return check
            return {**check, "dispatch": report, "source_id": source_id}
        except (sqlite3.DatabaseError, OSError, ValueError, TypeError, KeyError):
            return {"status": "UNKNOWN", "reason": "pending_registry_unavailable"}


    def get_pending_arrival(self, *, expected):
        """Retrieve and reauthenticate a retained arrival, without consuming it."""
        from .transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS
        required = set(TRANSFER_EVENT_CONTEXT_FIELDS) | {"receiver_id"}
        if not isinstance(expected, dict) or set(expected) != required:
            return {"status": "UNKNOWN", "reason": "expected_context_unavailable"}
        try:
            identity = tuple(expected[k] for k in (
                "run_id", "handoff_id", "artifact_id", "attempt_number"))
            with self._connection() as conn:
                rows = conn.execute(
                    "SELECT participant_id,report_json,source_id,source_location "
                    "FROM pending_transfer_evidence WHERE stage='receiver_arrival' "
                    "AND run_id=? AND handoff_id=? AND artifact_id=? AND attempt_number=?",
                    identity).fetchall()
                closed = conn.execute(
                    "SELECT reason FROM closed_pending_transfers WHERE run_id=? "
                    "AND handoff_id=? AND artifact_id=? AND attempt_number=?",
                    identity).fetchone()
            if closed is not None:
                return {"status": "UNKNOWN", "reason": "transfer_evidence_expired"}
            if not rows:
                return {"status": "UNKNOWN", "reason": "arrival_evidence_missing"}
            if len(rows) != 1 or rows[0][0] != expected["receiver_id"]:
                return {"status": "ALERT", "reason": "pending_receiver_conflict"}
            _, raw, source_id, location = rows[0]
            report = json.loads(raw)
            check = self.verify_transfer_event(
                report, stage="receiver_arrival", expected=expected,
                source_policy=(source_id, location), record_event=False)
            if check["status"] != "VERIFIED_SIGNATURE":
                return check
            return {**check, "arrival": report, "source_id": source_id}
        except (sqlite3.DatabaseError, OSError, ValueError, TypeError, KeyError):
            return {"status": "UNKNOWN", "reason": "pending_registry_unavailable"}

