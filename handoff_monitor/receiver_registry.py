"""Lot 5 local durable trust/replay store, not a remote identity provider.

A separately administered verifier enrolls pinned Ed25519 public keys and
expected contexts. Acceptance is an atomic SQLite transaction; the receipt
producer never enrolls keys or writes this registry. The SQLite file itself
must be protected by the verifier's host and access controls.
"""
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
