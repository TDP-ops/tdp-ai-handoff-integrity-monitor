"""Minimal two-role command-line adapter for signed handoff evidence.

Receiver operations keep the Ed25519 private key on the receiver filesystem.
Verifier operations require an independently approved key fingerprint and an
independently assembled expected-context JSON file. A receipt must never be
used as the source of either trust input. This CLI does not provide transport.
"""
import argparse
import hashlib
import importlib
import json
import os
import stat
import sys
from pathlib import Path

from .receiver_adapter import receive_and_sign
from .receiver_check import check_receiver_file
from .receiver_outcome import sign_receiver_outcome
from .receiver_registry import ReceiverTrustRegistry


def _json(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    return data


def _raw_public(private):
    from cryptography.hazmat.primitives import serialization
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)


def _init_receiver(key_path, public_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    private_path = Path(key_path)
    public = Path(public_path)
    if private_path.resolve(strict=False) == public.resolve(strict=False):
        raise ValueError("Private and public key paths must differ")
    if private_path.is_symlink() or public.is_symlink():
        raise ValueError("Key paths cannot be symbolic links")
    key = Ed25519PrivateKey.generate()
    secret = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption())
    # O_EXCL prevents replacing a key; 0600 prevents accidental group access.
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(secret)
    except BaseException:
        private_path.unlink(missing_ok=True)
        raise
    public_bytes = _raw_public(key)
    try:
        with public.open("xb") as handle:
            handle.write(public_bytes)
    except BaseException:
        # Do not leave a newly generated orphaned private key.
        private_path.unlink(missing_ok=True)
        raise
    return {"status": "RECEIVER_KEY_CREATED",
            "public_key_sha256": hashlib.sha256(public_bytes).hexdigest(),
            "public_key_path": str(public),
            "private_key_path": str(private_path)}


def _load_private(path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key_path = Path(path)
    info = key_path.lstat()
    if not stat.S_ISREG(info.st_mode) or key_path.is_symlink():
        raise ValueError("Private key must be a regular non-symlink file")
    if os.name == "posix" and info.st_mode & 0o077:
        raise ValueError("Private key permissions must be owner-only")
    secret = key_path.read_bytes()
    if len(secret) != 32:
        raise ValueError("Invalid receiver private key")
    return Ed25519PrivateKey.from_private_bytes(secret)


def _native_sign_inputs(args):
    """Resolve a trusted local integration once, without user manifest files."""
    from .transport_adapter import TransferRun

    module, separator, name = args.native_binding.partition(":")
    if not separator or not module or not name:
        raise ValueError("Native binding must be module:callable")
    resolver = getattr(importlib.import_module(module), name)
    if not callable(resolver):
        raise TypeError("Native binding must be callable")
    native = dict(resolver(args))
    run = native["run"]
    if not isinstance(run, TransferRun):
        raise TypeError("Native binding must return a TransferRun")
    inputs = run.verification_inputs(related_runs=native.get("related_runs", ()))
    handoff_id = native.get("handoff_id")
    matches = [hop for hop in inputs["handoffs"]
               if handoff_id is None or hop["sent"]["handoff_id"] == handoff_id]
    if len(matches) != 1:
        raise ValueError("No unique native handoff for receipt")
    hop = matches[0]
    aid = native.get("artifact_id", args.artifact_id)
    if aid is None and len(hop["received"]["artifacts"]) == 1:
        aid = hop["received"]["artifacts"][0]["artifact_id"]
    if aid is None or (args.artifact_id is not None and args.artifact_id != aid):
        raise ValueError("No unique native artifact for receipt")
    args.artifact_id = aid
    args.file = args.file or inputs["file_evidence"].get(
        hop["sent"]["handoff_id"], {}).get("receiver_files", {}).get(aid)
    if args.file is None:
        raise ValueError("Native receiver file unavailable")
    return inputs["plan"], hop["sent"], hop["received"]


def _receiver_sign(args):
    # Check receiver-observed bytes before creating any positive signed receipt.
    # The expected digest comes from the supplied sender record. It is only a
    # local consistency target, not an independently authenticated sender claim.
    manual = (args.plan, args.sent, args.received)
    if getattr(args, "native_binding", None):
        if any(value is not None for value in manual):
            raise ValueError("Ambiguous manual and native receipt inputs")
        plan, sent, received = _native_sign_inputs(args)
    else:
        if not all(manual) or args.artifact_id is None or args.file is None:
            raise ValueError("Receipt input requires a native binding or legacy manifests")
        plan, sent, received = (_json(path) for path in manual)
    sender_artifacts = [a for a in sent.get("artifacts", [])
                        if isinstance(a, dict) and a.get("artifact_id") == args.artifact_id]
    if len(sender_artifacts) != 1 or not isinstance(
            sender_artifacts[0].get("content_sha256"), str):
        return {"status": "UNKNOWN", "code": "EXPECTED_EVIDENCE_UNAVAILABLE",
                "stage": "receiver_observation",
                "reason": "Sender manifest has no unique expected artifact digest"}
    expected = sender_artifacts[0]
    checked = check_receiver_file(
        file_path=args.file, expected_sha256=expected["content_sha256"],
        expected_size=expected.get("size_bytes"))
    if checked["status"] != "PASS_LOCAL":
        return checked
    key = _load_private(args.private_key)
    signed = receive_and_sign(
        plan=plan, sent=sent, received=received, artifact_id=args.artifact_id,
        file_path=args.file, receiver_id=args.receiver_id,
        key_id=args.key_id, private_key=key)
    destination = Path(args.output)
    if destination.is_symlink():
        raise ValueError("Receipt destination may not be a symbolic link")
    with destination.open("x", encoding="utf-8") as handle:
        json.dump(signed, handle, sort_keys=True, indent=2)
        handle.write("\n")
    return {"status": "RECEIPT_SIGNED", "receipt_path": str(destination),
            "receipt_id": signed["body"]["receipt_id"]}


def _receiver_report(args):
    # Output is signed by B; verification is separately performed by V.
    key = _load_private(args.private_key)
    expected = _json(args.expected)
    required = ("run_id", "handoff_id", "artifact_id",
                "expected_sha256", "expected_size")
    if any(item not in expected for item in required):
        raise ValueError("Missing report context")
    signed = sign_receiver_outcome(
        file_path=args.file,
        expected_sha256=expected["expected_sha256"],
        expected_size=expected["expected_size"],
        private_key=key, receiver_id=args.receiver_id, key_id=args.key_id,
        run_id=expected["run_id"], handoff_id=expected["handoff_id"],
        artifact_id=expected["artifact_id"])
    path = Path(args.output)
    if path.is_symlink():
        raise ValueError("Output cannot be a symlink")
    with path.open("x", encoding="utf-8") as handle:
        json.dump(signed, handle, sort_keys=True, indent=2)
        handle.write("\n")
    return {"status": "REPORT_SIGNED", "report_path": str(path),
            "local_status": signed["body"]["status"], "code": signed["body"]["code"]}


def _verifier_check_report(args):
    # Verifier-owned persisted registry; never trust a key sent with report.
    registry = ReceiverTrustRegistry(args.registry)
    expected = _json(args.expected)
    return registry.verify_outcome_and_record(
        _json(args.report), expected=dict(
            expected, receiver_id=args.receiver_id, key_id=args.key_id))


def _verifier_enroll(args):
    key = Path(args.public_key).read_bytes()
    registry = ReceiverTrustRegistry(args.registry)
    registry.enroll_pinned_key(
        receiver_id=args.receiver_id,
        key_id=args.key_id,
        public_key=key,
        independently_expected_sha256=args.approved_fingerprint)
    return {"status": "PINNED_KEY_ENROLLED", "receiver_id": args.receiver_id,
            "key_id": args.key_id}


def _verifier_verify(args):
    registry = ReceiverTrustRegistry(args.registry)
    expected = _json(args.expected)
    return registry.verify_and_record(
        _json(args.receipt), expected=expected,
        observed_file=args.observed_file)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m handoff_monitor.receiver_cli",
        description="Separate receiver and verifier evidence operations")
    sub = parser.add_subparsers(dest="command", required=True)
    key = sub.add_parser("receiver-init", help="Generate receiver-local private/public key files")
    key.add_argument("--private-key", required=True)
    key.add_argument("--public-key", required=True)

    sign = sub.add_parser("receiver-sign", help="Sign recipient-observed bytes")
    for name in ("private-key", "receiver-id", "key-id", "output"):
        sign.add_argument("--" + name, required=True)
    for name in ("plan", "sent", "received", "artifact-id", "file"):
        sign.add_argument("--" + name)
    sign.add_argument("--native-binding", help="Trusted local workflow binding (module:callable)")

    check = sub.add_parser("receiver-check", help="Check local received artifact and report reason codes")
    check.add_argument("--file", required=True)
    check.add_argument("--expected-sha256", required=True)
    check.add_argument("--expected-size", type=int)

    report = sub.add_parser("receiver-report", help="Sign outcome even when B has no file")
    for name in ("private-key", "expected", "file", "receiver-id", "key-id", "output"):
        report.add_argument("--" + name, required=True)

    inspect = sub.add_parser("verifier-check-report", help="Validate signed receiver outcome")
    for name in ("report", "expected", "registry", "receiver-id", "key-id"):
        inspect.add_argument("--" + name, required=True)

    enroll = sub.add_parser("verifier-enroll", help="Enroll against independently approved pin")
    for name in ("registry", "public-key", "receiver-id", "key-id",
                 "approved-fingerprint"):
        enroll.add_argument("--" + name, required=True)

    verify = sub.add_parser("verifier-verify", help="Verify and atomically register one receipt")
    for name in ("registry", "receipt", "expected"):
        verify.add_argument("--" + name, required=True)
    verify.add_argument("--observed-file")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "receiver-init":
            result = _init_receiver(args.private_key, args.public_key)
        elif args.command == "receiver-sign":
            result = _receiver_sign(args)
        elif args.command == "receiver-check":
            result = check_receiver_file(file_path=args.file,
                                         expected_sha256=args.expected_sha256,
                                         expected_size=args.expected_size)
        elif args.command == "receiver-report":
            result = _receiver_report(args)
        elif args.command == "verifier-check-report":
            result = _verifier_check_report(args)
        elif args.command == "verifier-enroll":
            result = _verifier_enroll(args)
        else:
            result = _verifier_verify(args)
    except (OSError, ValueError, TypeError, RuntimeError, LookupError,
            ImportError, AttributeError, json.JSONDecodeError) as error:
        print(json.dumps({"status": "ERROR", "reason": type(error).__name__}),
              file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("status") in (
        "RECEIVER_KEY_CREATED", "RECEIPT_SIGNED",
        "PINNED_KEY_ENROLLED", "VERIFIED_SIGNATURE", "PASS_LOCAL",
        "REPORT_SIGNED", "VERIFIED_LOCAL_RECEIPT") else 1


if __name__ == "__main__":
    raise SystemExit(main())
