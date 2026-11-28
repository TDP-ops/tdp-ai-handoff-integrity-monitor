"""Receiver-local artifact check with actionable, narrowly scoped outcomes.

This does not authenticate delivery, receiver identity, or sender policy.
Use the receiver's own inbound storage path and independently approved
expected hash/size. A missing path is an observed local absence only.
"""
import hashlib
import re
from pathlib import Path

_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


def check_receiver_file(*, file_path, expected_sha256, expected_size=None):
    """Check actual receiver-local bytes; never assert global delivery PASS."""
    if not isinstance(expected_sha256, str) or not _SHA256.fullmatch(expected_sha256):
        raise ValueError("Expected SHA-256 must be a 64-character lowercase hex digest")
    if expected_size is not None and (
            type(expected_size) is not int or expected_size < 0):
        raise ValueError("Expected size must be a nonnegative integer")

    path = Path(file_path)
    try:
        if path.is_symlink():
            return {"status": "ALERT", "code": "UNREADABLE",
                    "stage": "receiver_observation",
                    "reason": "Receiver path is a symbolic link"}
        if not path.exists():
            return {"status": "ALERT", "code": "NOT_RECEIVED",
                    "stage": "receiver_observation",
                    "reason": "Expected artifact is absent from the checked receiver path"}
        if not path.is_file():
            return {"status": "ALERT", "code": "UNREADABLE",
                    "stage": "receiver_observation",
                    "reason": "Receiver path is not a regular file"}
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(block)
                digest.update(block)
    except (OSError, ValueError):
        return {"status": "UNKNOWN", "code": "RECEIVER_CHECK_FAILED",
                "stage": "receiver_observation",
                "reason": "Unable to inspect receiver file"}

    observed_sha256 = digest.hexdigest()
    details = {"stage": "receiver_observation",
               "observed_sha256": observed_sha256, "observed_size": size}
    if expected_size is not None and size < expected_size:
        return dict(details, status="ALERT", code="INCOMPLETE",
                    reason="Observed receiver file is shorter than expected")
    if expected_size is not None and size != expected_size:
        return dict(details, status="ALERT", code="INTEGRITY_MISMATCH",
                    reason="Observed receiver file size differs from expected")
    if observed_sha256 != expected_sha256:
        return dict(details, status="ALERT", code="INTEGRITY_MISMATCH",
                    reason="Observed receiver file SHA-256 differs from expected")
    return dict(details, status="PASS_LOCAL", code="RECEIVED_VERIFIED_LOCALLY",
                reason="Receiver-local file size and SHA-256 agree with expectations")
