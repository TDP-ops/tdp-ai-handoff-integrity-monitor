"""Manual Lot 5 GitHub Actions transfer across separate hosted runners.

Synthetic-only evaluation. Receiver key lives exclusively in B runner memory/files.
The verifier's test key pin is derived from the transmitted public key: therefore
this does NOT authenticate an independent real-world receiver identity.
"""
import argparse
import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

CASES = ("received", "modified", "missing", "truncated")
RUN_ID = "RUN-LOT5-CI-SYNTHETIC"
ARTIFACT_ID = "ART-LOT5-001"
RECEIVER_ID = "B-CI"
KEY_ID = "K-CI"
SENDER_ID = "A-CI"
SENDER_KEY_ID = "K-A-CI"


def _write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _invoke(*args, expected_rc=0):
    proc = subprocess.run(
        [sys.executable, "-m", "handoff_monitor.receiver_cli", *map(str, args)],
        capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != expected_rc:
        raise AssertionError(
            f"receiver_cli returned {proc.returncode}, expected {expected_rc}: "
            f"{proc.stderr[:300]}")
    return json.loads(proc.stdout if proc.stdout.strip() else proc.stderr)


def sender(root):
    output = root / "sender"
    output.mkdir(parents=True, exist_ok=True)
    raw = b"TDP LOT5 synthetic sender data; no clients, secrets, or production artifacts.\n"
    (output / "observed.bin").write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    for name in CASES:
        _write(output / f"{name}.expected.json", {
            "run_id": RUN_ID, "handoff_id": f"HD-{name.upper()}",
            "artifact_id": ARTIFACT_ID,
            "expected_sha256": sha, "expected_size": len(raw),
        })
    print("A: sender synthetic package prepared and hashed")


def prepare_sender_evidence(root):
    """Prepare synthetic manifests and a private sender key before upload."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PrivateFormat, PublicFormat, NoEncryption)
    from handoff_monitor.validation import _validators

    output = root / "sender"
    private = root / "sender-private"
    private.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    with open(private / "private.key", "xb", opener=_private_opener) as stream:
        stream.write(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    (output / "sender-public.key").write_bytes(
        key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    validators = _validators()
    for name in CASES:
        expected = _read(output / f"{name}.expected.json")
        contract = {"contract_id": "C-AB", "version": "V1",
                    "from_step": "A", "to_step": "B",
                    "required_artifact_ids": [ARTIFACT_ID],
                    "accepted_versions": {ARTIFACT_ID: ["V1"]},
                    "required_rule_ids": [], "allowed_transforms": [],
                    "allowed_lifecycle_events": []}
        plan = {"run_id": RUN_ID, "plan_version": "V1", "steps": ["A", "B"],
                "contracts": [contract], "critical_rule_ids": []}
        sent = {"event_id": "SEND-" + name.upper(), "run_id": RUN_ID,
                "handoff_id": expected["handoff_id"], "from_step": "A",
                "to_step": "B", "contract_id": "C-AB", "contract_version": "V1",
                "manifest_role": "sent", "rule_ids": [], "artifacts": [{
                    "artifact_id": ARTIFACT_ID, "artifact_version_id": "V1",
                    "kind": "other", "required": True,
                    "content_sha256": expected["expected_sha256"],
                    "size_bytes": expected["expected_size"],
                    "observation": {"source": "sender", "access": "verified",
                                    "hash_computed_from_bytes": True},
                    "checks": {"exact_bytes": True}}]}
        validators["run_plan"].validate(plan)
        validators["event"].validate(sent)
        _write(output / f"{name}.plan.json", plan)
        _write(output / f"{name}.sent.json", sent)
    print("A: sender manifests and key prepared; dispatch not yet confirmed")


def _private_opener(path, flags):
    import os
    return os.open(path, flags, 0o600)


def confirm_sender_upload(root, artifact_id, artifact_digest):
    """Record a successful synthetic CI upload, using trusted workflow outputs.

    This is a CI adapter, not independent proof of external transport.
    The workflow must invoke it only after upload-artifact succeeds.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from handoff_monitor.sender_adapter import observe_dispatch

    if (not artifact_id or not artifact_id.isascii() or not artifact_id.isdecimal()
            or int(artifact_id) <= 0 or len(artifact_digest) != 64
            or any(c not in "0123456789abcdef" for c in artifact_digest)):
        raise ValueError("Missing or invalid successful upload outputs")
    source = root / "sender"
    private = root / "sender-private"
    output = root / "published-sender"
    output.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.from_private_bytes((private / "private.key").read_bytes())
    records = []
    for name in CASES:
        plan = _read(source / f"{name}.plan.json")
        sent = _read(source / f"{name}.sent.json")
        expected = _read(source / f"{name}.expected.json")

        def confirmed(data, destination):
            return (destination == "B"
                    and hashlib.sha256(data).hexdigest() == expected["expected_sha256"]
                    and len(data) == expected["expected_size"])

        report = observe_dispatch(
            plan=plan, sent=sent, artifact_id=ARTIFACT_ID,
            file_path=source / "observed.bin", sender_id=SENDER_ID,
            key_id=SENDER_KEY_ID, private_key=key, dispatch=confirmed)
        assert report["dispatch"]["body"]["code"] == "TRANSPORT_ACCEPTED"
        records.append(report["dispatch"])
    _write(output / "dispatch.json", records)
    _write(output / "upload.json", {"artifact_id": artifact_id,
                                    "artifact_digest": artifact_digest})
    # Publish only the sender's public verification material.
    public_key = (source / "sender-public.key").read_bytes()
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    if public_key != key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw):
        raise ValueError("Sender public key differs from signing key")
    (output / "sender-public.key").write_bytes(public_key)
    if sorted(p.name for p in output.iterdir()) != [
            "dispatch.json", "sender-public.key", "upload.json"]:
        raise ValueError("Unexpected file in public sender evidence package")
    if any(p.is_symlink() or not p.is_file() for p in output.iterdir()):
        raise ValueError("Invalid public sender evidence file")
    print("A: successful CI upload recorded with signed dispatch observations")


def receiver(root):
    source = root / "sender"
    output = root / "receiver"
    output.mkdir(parents=True, exist_ok=True)
    raw = (source / "observed.bin").read_bytes()
    key_path, pub_path = output / "private.key", output / "public.key"
    init = _invoke("receiver-init", "--private-key", key_path, "--public-key", pub_path)
    assert init["status"] == "RECEIVER_KEY_CREATED"
    for name in CASES:
        observed = output / (name + ".bin")
        if name == "received":
            observed.write_bytes(raw)
        elif name == "modified":
            observed.write_bytes(bytes([raw[0] ^ 0x01]) + raw[1:])
        elif name == "truncated":
            observed.write_bytes(raw[:-4])
        # Missing case intentionally does not create a receiver-side file.
        result = _invoke("receiver-report", "--private-key", key_path,
                         "--expected", source / f"{name}.expected.json",
                         "--file", observed, "--receiver-id", RECEIVER_ID,
                         "--key-id", KEY_ID,
                         "--output", output / f"{name}.report.json")
        assert result["status"] == "REPORT_SIGNED", result
        print(f"B: {name} => {result['local_status']} / {result['code']}")
    # The private key never belongs in an artifact: copy only safe files.
    public = root / "published-receiver"
    public.mkdir(parents=True, exist_ok=True)
    (public / "public.key").write_bytes(pub_path.read_bytes())
    for name in CASES:
        (public / f"{name}.report.json").write_bytes(
            (output / f"{name}.report.json").read_bytes())
    assert sorted(p.name for p in public.iterdir()) == [
        "missing.report.json", "modified.report.json", "public.key",
        "received.report.json", "truncated.report.json",
    ]
    print("B: only public key and signed outcomes prepared for transfer")


def prepare_receiver_arrivals(root):
    """Sign synthetic receiver observations after download and case preparation."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from handoff_monitor.receiver_adapter import observe_arrival
    from handoff_monitor.receiver_evidence import MAX_BYTES

    source = root / "sender"
    local = root / "receiver"
    public = root / "published-arrivals"
    public.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.from_private_bytes((local / "private.key").read_bytes())
    records = []
    for name in CASES:
        plan = _read(source / f"{name}.plan.json")
        sent = _read(source / f"{name}.sent.json")
        observed = local / f"{name}.bin"

        def receive(handoff_id, artifact_id):
            if handoff_id != sent["handoff_id"] or artifact_id != ARTIFACT_ID:
                raise ValueError("Unexpected arrival context")
            if not observed.is_file():
                return None
            with observed.open("rb") as stream:
                return stream.read(MAX_BYTES + 1)

        records.append(observe_arrival(
            plan=plan, sent=sent, artifact_id=ARTIFACT_ID,
            receiver_id=RECEIVER_ID, key_id=KEY_ID, private_key=key,
            receive=receive))
    _write(public / "arrival.json", records)
    if sorted(p.name for p in public.iterdir()) != ["arrival.json"]:
        raise ValueError("Unexpected file in public arrival evidence package")


def prepare_collected_verifier(root):
    """Enroll synthetic CI keys and verifier-selected log locations.

    Pins derived from the published keys exercise the mechanism only;
    they do not establish independently administered participant identities.
    """
    from handoff_monitor.receiver_registry import ReceiverTrustRegistry

    own = root / "verifier"
    own.mkdir(parents=True, exist_ok=True)
    sender_public = (root / "published-sender" / "sender-public.key").read_bytes()
    receiver_public = (root / "published-receiver" / "public.key").read_bytes()
    if len(sender_public) != 32 or len(receiver_public) != 32:
        raise ValueError("Invalid synthetic public key")
    if sender_public == receiver_public:
        raise ValueError("Sender and receiver must use distinct keys")
    registry = ReceiverTrustRegistry(own / "collected-trust.sqlite")
    registry.enroll_sender_key(
        sender_id=SENDER_ID, key_id=SENDER_KEY_ID, public_key=sender_public,
        independently_expected_sha256=hashlib.sha256(sender_public).hexdigest())
    registry.enroll_key(receiver_id=RECEIVER_ID, key_id=KEY_ID,
                        public_key=receiver_public)
    sources = {
        "CI-DISPATCH": str((root / "published-sender" / "dispatch.json").absolute()),
        "CI-ARRIVAL": str((root / "published-arrivals" / "arrival.json").absolute()),
    }
    registry.enroll_transfer_source(
        source_id="CI-DISPATCH", location=sources["CI-DISPATCH"],
        stage="sender_dispatch", participant_id=SENDER_ID, key_id=SENDER_KEY_ID)
    registry.enroll_transfer_source(
        source_id="CI-ARRIVAL", location=sources["CI-ARRIVAL"],
        stage="receiver_arrival", participant_id=RECEIVER_ID, key_id=KEY_ID)
    return registry, sources


def verify_collected_cases(root):
    """Collect all synthetic case logs once and correlate each handoff."""
    from handoff_monitor import create_authenticated_transfer_collector
    from handoff_monitor.custody import compare_transfer_evidence
    from handoff_monitor.transport_adapter import TRANSFER_EVENT_CONTEXT_FIELDS

    registry, sources = prepare_collected_verifier(root)
    source = root / "sender"
    expected = {}
    cases = {}
    for name in CASES:
        plan = _read(source / f"{name}.plan.json")
        sent = _read(source / f"{name}.sent.json")
        cases[name] = (plan, sent)
        artifact = sent["artifacts"][0]
        context = {k: sent[k] for k in (
            "run_id", "handoff_id", "contract_id", "contract_version",
            "from_step", "to_step")}
        context.update(sent_event_id=sent["event_id"], artifact_id=ARTIFACT_ID,
                       artifact_version_id=artifact["artifact_version_id"],
                       attempt_number=sent.get("attempt_number", 1),
                       retry_of_handoff_id=sent.get("retry_of_handoff_id"))
        index = tuple(context[k] for k in TRANSFER_EVENT_CONTEXT_FIELDS)
        expected[index] = {
            "sender_dispatch": dict(context, sender_id=SENDER_ID,
                                    content_sha256=artifact["content_sha256"],
                                    size_bytes=artifact["size_bytes"]),
            "receiver_arrival": dict(context, receiver_id=RECEIVER_ID),
        }

    def expected_context(context, stage):
        index = tuple(context[k] for k in TRANSFER_EVENT_CONTEXT_FIELDS)
        return dict(expected[index][stage])

    collector = create_authenticated_transfer_collector(
        sources, registry=registry, expected_context=expected_context)
    collection = collector.poll()
    for source_id, result in collection.items():
        if result.get("normalization_errors") or result.get("invalid_indices"):
            raise AssertionError(f"Malformed evidence in {source_id}")
        authenticated = result.get("authentication_results", [])
        if len(authenticated) != len(CASES) or any(
                item["result"]["status"] != "VERIFIED_SIGNATURE"
                for item in authenticated):
            raise AssertionError(f"Collection authentication failed: {source_id}")
    outcomes = {}
    for name, (plan, sent) in cases.items():
        outcomes[name] = compare_transfer_evidence(
            plan, sent, registry=registry, evidence_by_artifact=None,
            expected_sender_id=SENDER_ID, expected_receiver_id=RECEIVER_ID,
            collected=True)
    received = outcomes["received"]
    artifact = received["artifacts"][ARTIFACT_ID]
    assert received["status"] == "VERIFIED", received
    assert (artifact["status"], artifact["code"]) == (
        "VERIFIED", "MATCHING_COLLECTED_TRANSFER_OBSERVATIONS"), artifact
    assert artifact["checks"]["dispatch"]["status"] == "VERIFIED", artifact
    assert artifact["checks"]["arrival"]["status"] == "VERIFIED", artifact
    for name in ("modified", "truncated"):
        outcome = outcomes[name]
        artifact = outcome["artifacts"][ARTIFACT_ID]
        assert outcome["status"] == "ALERT", (name, outcome)
        assert (artifact["status"], artifact["code"]) == (
            "ALERT", "TRANSFER_BYTES_MISMATCH"), (name, artifact)
        dispatch = artifact["checks"]["dispatch"]
        arrival = artifact["checks"]["arrival"]
        assert dispatch["status"] == "VERIFIED", (name, dispatch)
        assert arrival["authentication_status"] == "VERIFIED_SIGNATURE", (name, arrival)
        assert arrival["reason"] == "arrival_bytes_mismatch", (name, arrival)
    missing = outcomes["missing"]
    artifact = missing["artifacts"][ARTIFACT_ID]
    assert missing["status"] == "UNKNOWN", missing
    assert (artifact["status"], artifact["code"]) == (
        "UNKNOWN", "ARRIVAL_UNCONFIRMED"), artifact
    assert artifact["checks"]["dispatch"]["status"] == "VERIFIED", artifact
    arrival = artifact["checks"]["arrival"]
    assert arrival["authentication_status"] == "VERIFIED_SIGNATURE", arrival
    assert arrival["status"] == "UNKNOWN", arrival
    assert arrival["arrival_status"] == "ARRIVAL_OUTCOME_UNKNOWN", arrival
    assert artifact["unconfirmed_stages"] == ["arrival"], artifact
    return {"collection": collection, "outcomes": outcomes}


def prepare_continuity_scenario(root):
    """Prepare a separate synthetic two-hop journey using the existing bytes."""
    from copy import deepcopy
    from handoff_monitor.validation import _validators

    source = root / "sender"
    plan = _read(source / "received.plan.json")
    first = _read(source / "received.sent.json")
    plan["run_id"] = "RUN-LOT5-CI-CONTINUITY"
    plan["steps"] = ["A", "B", "C"]
    second_contract = deepcopy(plan["contracts"][0])
    second_contract.update(contract_id="C-BC", from_step="B", to_step="C")
    plan["contracts"].append(second_contract)
    first.update(run_id=plan["run_id"], handoff_id="HD-CONTINUITY-AB",
                 event_id="SEND-CONTINUITY-AB")
    second = deepcopy(first)
    second.update(handoff_id="HD-CONTINUITY-BC", event_id="SEND-CONTINUITY-BC",
                  from_step="B", to_step="C", contract_id="C-BC")
    validators = _validators()
    validators["run_plan"].validate(plan)
    hops = []
    for sent in (first, second):
        received = deepcopy(sent)
        received.update(event_id=sent["event_id"].replace("SEND-", "RECV-", 1),
                        manifest_role="received")
        for artifact in received["artifacts"]:
            artifact["observation"]["source"] = "receiver"
        validators["event"].validate(sent)
        validators["event"].validate(received)
        hops.append({"sent": sent, "received": received})
    _write(root / "continuity" / "scenario.json", {"plan": plan, "handoffs": hops})


def prepare_continuity_dispatch(root):
    """Sign the first dispatch in the synthetic continuity scenario."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from handoff_monitor.sender_adapter import observe_dispatch

    scenario = _read(root / "continuity" / "scenario.json")
    sent = scenario["handoffs"][0]["sent"]
    key = Ed25519PrivateKey.from_private_bytes(
        (root / "sender-private" / "private.key").read_bytes())
    target = root / "continuity" / "ab-payload.bin"

    def dispatch(data, destination):
        if destination != "B":
            return False
        with target.open("xb") as stream:
            stream.write(data)
        return True

    result = observe_dispatch(
        plan=scenario["plan"], sent=sent, artifact_id=ARTIFACT_ID,
        file_path=root / "sender" / "observed.bin",
        sender_id=SENDER_ID, key_id=SENDER_KEY_ID, private_key=key,
        dispatch=dispatch)
    assert result["dispatch"]["body"]["code"] == "TRANSPORT_ACCEPTED", result
    _write(root / "continuity" / "ab-dispatch.json", [result["dispatch"]])


def prepare_continuity_relay(root):
    """Observe B's synthetic arrival and dispatch the same bytes to C."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from handoff_monitor.receiver_adapter import observe_arrival
    from handoff_monitor.sender_adapter import observe_dispatch
    from handoff_monitor.receiver_evidence import MAX_BYTES

    directory = root / "continuity"
    scenario = _read(directory / "scenario.json")
    first, second = [hop["sent"] for hop in scenario["handoffs"]]
    key = Ed25519PrivateKey.from_private_bytes(
        (root / "receiver" / "private.key").read_bytes())
    incoming = directory / "ab-payload.bin"

    def receive(handoff_id, artifact_id):
        if handoff_id != first["handoff_id"] or artifact_id != ARTIFACT_ID:
            raise ValueError("Unexpected relay context")
        with incoming.open("rb") as stream:
            return stream.read(MAX_BYTES + 1)

    arrival = observe_arrival(
        plan=scenario["plan"], sent=first, artifact_id=ARTIFACT_ID,
        receiver_id=RECEIVER_ID, key_id=KEY_ID, private_key=key,
        receive=receive)
    assert arrival["body"]["code"] == "ARRIVAL_OBSERVED", arrival
    _write(directory / "ab-arrival.json", [arrival])

    def dispatch(data, destination):
        if destination != "C":
            return False
        with (directory / "bc-payload.bin").open("xb") as stream:
            stream.write(data)
        return True

    result = observe_dispatch(
        plan=scenario["plan"], sent=second, artifact_id=ARTIFACT_ID,
        file_path=incoming, sender_id=RECEIVER_ID, key_id=KEY_ID,
        private_key=key, dispatch=dispatch)
    assert result["dispatch"]["body"]["code"] == "TRANSPORT_ACCEPTED", result
    _write(directory / "bc-dispatch.json", [result["dispatch"]])


def prepare_continuity_destination(root):
    """Sign C's synthetic arrival with a distinct destination key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from handoff_monitor.receiver_adapter import observe_arrival
    from handoff_monitor.receiver_evidence import MAX_BYTES

    directory = root / "continuity"
    scenario = _read(directory / "scenario.json")
    sent = scenario["handoffs"][1]["sent"]
    key = Ed25519PrivateKey.generate()

    def receive(handoff_id, artifact_id):
        if handoff_id != sent["handoff_id"] or artifact_id != ARTIFACT_ID:
            raise ValueError("Unexpected destination context")
        with (directory / "bc-payload.bin").open("rb") as stream:
            return stream.read(MAX_BYTES + 1)

    arrival = observe_arrival(
        plan=scenario["plan"], sent=sent, artifact_id=ARTIFACT_ID,
        receiver_id="C-CI", key_id="K-C-CI", private_key=key,
        receive=receive)
    assert arrival["body"]["code"] == "ARRIVAL_OBSERVED", arrival
    _write(directory / "bc-arrival.json", [arrival])
    (directory / "c-public.key").write_bytes(
        key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def verify_continuity_scenario(root):
    """Authenticate and compare both synthetic hops using the public engine."""
    from handoff_monitor import _verify_collected_transfers
    from handoff_monitor.receiver_registry import ReceiverTrustRegistry

    directory = root / "continuity"
    scenario = _read(directory / "scenario.json")
    registry = ReceiverTrustRegistry(directory / "trust.sqlite")
    a = (root / "sender" / "sender-public.key").read_bytes()
    b = (root / "published-receiver" / "public.key").read_bytes()
    c = (directory / "c-public.key").read_bytes()
    if any(len(key) != 32 for key in (a, b, c)) or len({a, b, c}) != 3:
        raise ValueError("Invalid continuity participant keys")
    # Synthetic pins only, not independently administered identities.
    for participant, key_id, public in ((SENDER_ID, SENDER_KEY_ID, a),
                                        (RECEIVER_ID, KEY_ID, b)):
        registry.enroll_sender_key(
            sender_id=participant, key_id=key_id, public_key=public,
            independently_expected_sha256=hashlib.sha256(public).hexdigest())
    for participant, key_id, public in ((RECEIVER_ID, KEY_ID, b),
                                        ("C-CI", "K-C-CI", c)):
        registry.enroll_key(receiver_id=participant, key_id=key_id,
                            public_key=public)
    sources = {}
    for name, stage, participant, key_id in (
            ("ab-dispatch", "sender_dispatch", SENDER_ID, SENDER_KEY_ID),
            ("ab-arrival", "receiver_arrival", RECEIVER_ID, KEY_ID),
            ("bc-dispatch", "sender_dispatch", RECEIVER_ID, KEY_ID),
            ("bc-arrival", "receiver_arrival", "C-CI", "K-C-CI")):
        sources[name] = str((directory / (name + ".json")).absolute())
        registry.enroll_transfer_source(
            source_id=name, location=sources[name], stage=stage,
            participant_id=participant, key_id=key_id)
    result = _verify_collected_transfers(
        scenario["plan"], scenario["handoffs"], sources=sources, registry=registry,
        sender_ids_by_handoff={"HD-CONTINUITY-AB": SENDER_ID,
                               "HD-CONTINUITY-BC": RECEIVER_ID},
        receiver_ids_by_handoff={"HD-CONTINUITY-AB": RECEIVER_ID,
                                 "HD-CONTINUITY-BC": "C-CI"},
        file_evidence={
            "HD-CONTINUITY-AB": {
                "sender_files": {ARTIFACT_ID: root / "sender" / "observed.bin"},
                "receiver_files": {ARTIFACT_ID: directory / "ab-payload.bin"}},
            "HD-CONTINUITY-BC": {
                "sender_files": {ARTIFACT_ID: directory / "ab-payload.bin"},
                "receiver_files": {ARTIFACT_ID: directory / "bc-payload.bin"}}})
    assert result["transfer_journey_status"] == "VERIFIED", result
    assert result["transfer_continuity_status"] == "VERIFIED", result
    _write(directory / "results.json", result)
    return result


def prepare_parallel_scenario(root):
    """Prepare a synthetic diamond DAG with unchanged artifact identity."""
    from copy import deepcopy
    from handoff_monitor.validation import _validators

    source = root / "sender"
    plan = _read(source / "received.plan.json")
    template = _read(source / "received.sent.json")
    contract = plan["contracts"][0]
    plan.update(run_id="RUN-LOT5-CI-PARALLEL", journey_mode="dag",
                steps=["A", "B", "C", "D"], contracts=[])
    hops = []
    validators = _validators()
    for start, end in (("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")):
        edge = start + end
        policy = deepcopy(contract)
        policy.update(contract_id="C-" + edge, from_step=start, to_step=end)
        plan["contracts"].append(policy)
        sent = deepcopy(template)
        sent.update(run_id=plan["run_id"], handoff_id="HD-PARALLEL-" + edge,
                    event_id="SEND-PARALLEL-" + edge, from_step=start,
                    to_step=end, contract_id=policy["contract_id"])
        received = deepcopy(sent)
        received.update(event_id="RECV-PARALLEL-" + edge, manifest_role="received")
        for artifact in received["artifacts"]:
            artifact["observation"]["source"] = "receiver"
        validators["event"].validate(sent)
        validators["event"].validate(received)
        hops.append({"sent": sent, "received": received})
    validators["run_plan"].validate(plan)
    _write(root / "parallel" / "scenario.json", {"plan": plan, "handoffs": hops})


def prepare_parallel_evidence(root):
    """Produce signed observations for each local synthetic DAG edge."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from handoff_monitor.sender_adapter import observe_dispatch
    from handoff_monitor.receiver_adapter import observe_arrival
    from handoff_monitor.receiver_evidence import MAX_BYTES

    directory = root / "parallel"
    scenario = _read(directory / "scenario.json")
    keys = {node: Ed25519PrivateKey.generate() for node in scenario["plan"]["steps"]}
    for node, key in keys.items():
        (directory / f"{node}-public.key").write_bytes(
            key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    inputs = {"A": root / "sender" / "observed.bin"}
    for hop in scenario["handoffs"]:
        sent = hop["sent"]
        start, end = sent["from_step"], sent["to_step"]
        edge = start + end
        target = directory / f"{edge}-payload.bin"

        def dispatch(data, destination):
            if destination != end:
                return False
            with target.open("xb") as stream:
                stream.write(data)
            return True

        def receive(handoff_id, artifact_id):
            if handoff_id != sent["handoff_id"] or artifact_id != ARTIFACT_ID:
                raise ValueError("Unexpected parallel arrival context")
            with target.open("rb") as stream:
                return stream.read(MAX_BYTES + 1)

        report = observe_dispatch(
            plan=scenario["plan"], sent=sent, artifact_id=ARTIFACT_ID,
            file_path=inputs[start], sender_id=start + "-DAG-CI",
            key_id="K-" + start + "-DAG-CI", private_key=keys[start],
            dispatch=dispatch)
        assert report["dispatch"]["body"]["code"] == "TRANSPORT_ACCEPTED", report
        arrival = observe_arrival(
            plan=scenario["plan"], sent=sent, artifact_id=ARTIFACT_ID,
            receiver_id=end + "-DAG-CI", key_id="K-" + end + "-DAG-CI",
            private_key=keys[end], receive=receive)
        assert arrival["body"]["code"] == "ARRIVAL_OBSERVED", arrival
        _write(directory / f"{edge}-dispatch.json", [report["dispatch"]])
        _write(directory / f"{edge}-arrival.json", [arrival])
        inputs[end] = target


def verify_parallel_scenario(root):
    """Verify all signed edges and fork/join continuity of the synthetic DAG."""
    from handoff_monitor import _verify_collected_transfers
    from handoff_monitor.receiver_registry import ReceiverTrustRegistry

    directory = root / "parallel"
    scenario = _read(directory / "scenario.json")
    registry = ReceiverTrustRegistry(directory / "trust.sqlite")
    keys = {node: (directory / f"{node}-public.key").read_bytes()
            for node in scenario["plan"]["steps"]}
    if any(len(key) != 32 for key in keys.values()) or len(set(keys.values())) != len(keys):
        raise ValueError("Invalid synthetic DAG participant keys")
    # Synthetic enrollment exercises signature verification, not external identity.
    for node, public in keys.items():
        participant, key_id = node + "-DAG-CI", "K-" + node + "-DAG-CI"
        registry.enroll_sender_key(sender_id=participant, key_id=key_id,
            public_key=public, independently_expected_sha256=hashlib.sha256(public).hexdigest())
        registry.enroll_key(receiver_id=participant, key_id=key_id, public_key=public)
    sources, senders, receivers, evidence = {}, {}, {}, {}
    inputs = {"A": root / "sender" / "observed.bin"}
    for hop in scenario["handoffs"]:
        sent = hop["sent"]
        start, end = sent["from_step"], sent["to_step"]
        edge, hid = start + end, sent["handoff_id"]
        senders[hid], receivers[hid] = start + "-DAG-CI", end + "-DAG-CI"
        for suffix, stage, node in (("dispatch", "sender_dispatch", start),
                                    ("arrival", "receiver_arrival", end)):
            name = edge + "-" + suffix
            sources[name] = str((directory / (name + ".json")).absolute())
            registry.enroll_transfer_source(source_id=name, location=sources[name],
                stage=stage, participant_id=node + "-DAG-CI", key_id="K-" + node + "-DAG-CI")
        target = directory / f"{edge}-payload.bin"
        evidence[hid] = {"sender_files": {ARTIFACT_ID: inputs[start]},
                         "receiver_files": {ARTIFACT_ID: target}}
        inputs[end] = target
    result = _verify_collected_transfers(
        scenario["plan"], scenario["handoffs"], sources=sources, registry=registry,
        sender_ids_by_handoff=senders, receiver_ids_by_handoff=receivers,
        file_evidence=evidence)
    assert result["transfer_journey_status"] == "VERIFIED", result
    assert result["transfer_continuity_status"] == "VERIFIED", result
    assert len(result["transfer_edge_results"]) == 4, result
    assert len(result["transfer_continuity_results"]) == 2, result
    _write(directory / "results.json", result)
    return result


def verifier(root):
    source = root / "sender"
    received = root / "published-receiver"
    own = root / "verifier"
    own.mkdir(parents=True, exist_ok=True)
    public = received / "public.key"
    assert public.stat().st_size == 32
    # Mechanism-only synthetic pin: not independently authenticated identity.
    pin = hashlib.sha256(public.read_bytes()).hexdigest()
    db = own / "trust.sqlite"
    wrong = _invoke("verifier-enroll", "--registry", db, "--public-key", public,
                    "--receiver-id", RECEIVER_ID, "--key-id", KEY_ID,
                    "--approved-fingerprint", "0" * 64, expected_rc=2)
    assert wrong["status"] == "ERROR", wrong
    enrolled = _invoke("verifier-enroll", "--registry", db, "--public-key", public,
                       "--receiver-id", RECEIVER_ID, "--key-id", KEY_ID,
                       "--approved-fingerprint", pin)
    assert enrolled["status"] == "PINNED_KEY_ENROLLED"
    expected_outcomes = {
        "received": ("VERIFIED_LOCAL_RECEIPT", "RECEIVED_VERIFIED_LOCALLY"),
        "modified": ("ALERT", "INTEGRITY_MISMATCH"),
        "missing": ("ALERT", "NOT_RECEIVED"),
        "truncated": ("ALERT", "INCOMPLETE"),
    }
    for name, target in expected_outcomes.items():
        verified = _invoke("verifier-check-report",
                           "--registry", db,
                           "--report", received / f"{name}.report.json",
                           "--expected", source / f"{name}.expected.json",
                           "--receiver-id", RECEIVER_ID, "--key-id", KEY_ID,
                           expected_rc=0 if target[0] == "VERIFIED_LOCAL_RECEIPT" else 1)
        assert (verified["status"], verified.get("code")) == target, (name, verified)
        print(f"V: {name} => {verified['status']} / {verified['code']}")

    replay = _invoke("verifier-check-report", "--registry", db,
                     "--report", received / "received.report.json",
                     "--expected", source / "received.expected.json",
                     "--receiver-id", RECEIVER_ID, "--key-id", KEY_ID,
                     expected_rc=1)
    assert (replay["status"], replay.get("reason")) == ("ALERT", "report_replay"), replay
    print("V: replay => ALERT")

    # Independent expected-context mismatch: a valid signature does not override it.
    changed_context = _read(source / "modified.expected.json")
    changed_context["handoff_id"] = "HD-WRONG-CONTEXT"
    _write(own / "wrong.expected.json", changed_context)
    wrong_context = _invoke("verifier-check-report", "--registry", db,
                            "--report", received / "modified.report.json",
                            "--expected", own / "wrong.expected.json",
                            "--receiver-id", RECEIVER_ID, "--key-id", KEY_ID,
                            expected_rc=1)
    assert (wrong_context["status"], wrong_context.get("reason")) == (
        "ALERT", "context_mismatch"), wrong_context
    print("V: wrong expected context => ALERT")

    tampered = _read(received / "received.report.json")
    sig = base64.b64decode(tampered["signature"], validate=True)
    tampered["signature"] = base64.b64encode(
        bytes([sig[0] ^ 1]) + sig[1:]).decode("ascii")
    _write(own / "tampered.report.json", tampered)
    forged = _invoke("verifier-check-report", "--registry", db,
                     "--report", own / "tampered.report.json",
                     "--expected", source / "received.expected.json",
                     "--receiver-id", RECEIVER_ID, "--key-id", KEY_ID,
                     expected_rc=1)
    assert (forged["status"], forged.get("reason")) == (
        "ALERT", "invalid_signature"), forged
    print("V: forged signature => ALERT")
    from handoff_monitor.receiver_registry import ReceiverTrustRegistry
    ReceiverTrustRegistry(db).revoke_key(receiver_id=RECEIVER_ID, key_id=KEY_ID)
    revoked = _invoke("verifier-check-report", "--registry", db,
                      "--report", received / "received.report.json",
                      "--expected", source / "received.expected.json",
                      "--receiver-id", RECEIVER_ID, "--key-id", KEY_ID,
                      expected_rc=1)
    assert (revoked["status"], revoked.get("reason")) == (
        "ALERT", "revoked_receiver_key"), revoked
    print("V: revoked signing key => ALERT")
    print("LOT5-CI-TRANSFER: 4 receiver observations + 5 negative verifier checks PASSED")
    print("LIMIT: different ephemeral CI runners, not independently administered operators")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("sender", "prepare-sender-evidence", "confirm-sender-upload", "receiver", "prepare-receiver-arrivals", "verifier", "verify-collected", "verify-continuity", "verify-parallel"))
    parser.add_argument("--root", type=Path, default=Path("lot5-transfer"))
    parser.add_argument("--upload-artifact-id")
    parser.add_argument("--upload-artifact-digest")
    args = parser.parse_args()
    if args.stage == "verify-continuity":
        prepare_continuity_scenario(args.root)
        prepare_continuity_dispatch(args.root)
        prepare_continuity_relay(args.root)
        prepare_continuity_destination(args.root)
        verify_continuity_scenario(args.root)
        return
    if args.stage == "verify-parallel":
        prepare_parallel_scenario(args.root)
        prepare_parallel_evidence(args.root)
        verify_parallel_scenario(args.root)
        return
    if args.stage == "verify-collected":
        result = verify_collected_cases(args.root)
        _write(args.root / "verifier" / "collected-results.json", result)
        for name, outcome in result["outcomes"].items():
            print(f"V: collected {name} => {outcome['status']} / {outcome['code']}")
        return
    if args.stage == "confirm-sender-upload":
        confirm_sender_upload(args.root, args.upload_artifact_id,
                              args.upload_artifact_digest or "")
        return
    {"sender": sender, "prepare-sender-evidence": prepare_sender_evidence,
     "receiver": receiver, "prepare-receiver-arrivals": prepare_receiver_arrivals,
     "verifier": verifier}[args.stage](args.root)


if __name__ == "__main__":
    main()
