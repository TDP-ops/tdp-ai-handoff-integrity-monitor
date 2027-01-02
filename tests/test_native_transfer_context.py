"""Native workflow context: observe the real bytes without a manual plan file."""
import json
import hashlib
from copy import deepcopy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from handoff_monitor.transport_adapter import (ObservedSender, ObservedReceiver, TransferRun,
    TRANSFER_EVENT_CONTEXT_FIELDS, normalize_dispatch_event)
from handoff_monitor.receiver_registry import ReceiverTrustRegistry
from handoff_monitor.receiver_evidence import instruction_commitment
from handoff_monitor.instruction_registry import InstructionRegistry
from handoff_monitor.custody import compare_transfer_evidence
from handoff_monitor.core import merge_transfer_result
from handoff_monitor import verify_collected_transfers, compare_handoff_validated
from handoff_monitor.receiver_cli import _native_sign_inputs
from cryptography.hazmat.primitives import serialization


def contract(source, destination):
    return dict(contract_id=source + "-" + destination, version="1",
                from_step=source, to_step=destination, required_artifact_ids=[],
                accepted_versions={}, required_rule_ids=[], allowed_transforms=[],
                allowed_lifecycle_events=[])


class NativeTransferContextTests(unittest.TestCase):
    def test_native_route_and_continuity(self):
        workflow = dict(steps=["A", "B", "C", "D"],
                        contracts=[contract("A", "B"), contract("B", "C"),
                                   contract("A", "D")], critical_rule_ids=[])
        run = TransferRun(**workflow)
        # Separate receiving domain obtains the same execution identity from
        # the workflow and resolves its own declarations.
        receiver_run = TransferRun(**workflow, run_id=run.run_id,
                                   plan_version=run.plan_version)
        wire = {}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"actual bytes")

            def dispatch(data, context, request):
                self.assertEqual(context["to_step"], request["to_step"])
                self.assertEqual(data, b"actual bytes")
                wire[request["to_step"]] = (data, context["transfer"])
                return True

            sender = ObservedSender(send=dispatch, sender_id="S", key_id="KS",
                                    observe_egress=lambda context: wire[context["to_step"]][0],
                                    private_key=Ed25519PrivateKey.generate(),
                                    resolve=lambda request: dict(run=run, **request))
            receiver = ObservedReceiver(
                receive=lambda context, message: message[0], receiver_id="R",
                key_id="KR", private_key=Ed25519PrivateKey.generate(),
                resolve=lambda message: {"run": receiver_run, "transfer": message[1]})
            request = dict(from_step="A", to_step="B", artifact={"kind": "other"},
                           file_path=path)
            first = sender.send(request)["dispatch"]["body"]
            data, arrival = receiver.receive(wire["B"])
            self.assertEqual(data, b"actual bytes")
            self.assertEqual(arrival["body"]["code"], "ARRIVAL_OBSERVED")
            self.assertEqual(first["code"], "TRANSPORT_ACCEPTED")
            for key in ("run_id", "handoff_id", "sent_event_id", "artifact_id",
                        "artifact_version_id", "content_sha256"):
                self.assertEqual(first[key], arrival["body"][key])
            second = sender.send(dict(request, from_step="B", to_step="C",
                                      prior_transfer=wire["B"][1]))["dispatch"]["body"]
            third = sender.send(dict(request, to_step="D"))["dispatch"]["body"]
            self.assertEqual(first["run_id"], second["run_id"])
            self.assertEqual(first["artifact_id"], second["artifact_id"])
            self.assertEqual(first["artifact_version_id"], second["artifact_version_id"])
            self.assertNotEqual(first["handoff_id"], second["handoff_id"])
            self.assertNotEqual(first["handoff_id"], third["handoff_id"])
            self.assertEqual(third["to_step"], "D")
            self.assertEqual(request["artifact"], {"kind": "other"})
            packet = json.loads(wire["B"][1])
            packet["run_id"] = "other-run"
            with self.assertRaises(ValueError):
                receiver.receive((data, json.dumps(packet)))

    def test_native_instruction_capture_is_independent_and_lossless(self):
        workflow = dict(steps=["A", "B", "C", "D"],
                        contracts=[contract("A", "B"), contract("B", "C"),
                                   contract("A", "D")], critical_rule_ids=[])
        run_a = TransferRun(**workflow)
        run_b = TransferRun(**workflow, run_id=run_a.run_id,
                            plan_version=run_a.plan_version)
        run_c = TransferRun(**workflow, run_id=run_a.run_id,
                            plan_version=run_a.plan_version)
        run_d = TransferRun(**workflow, run_id=run_a.run_id,
                            plan_version=run_a.plan_version)
        sender_key = Ed25519PrivateKey.generate()
        receiver_key = Ed25519PrivateKey.generate()
        wire = {}
        original = {"messages": ["  instruction\n", "é"], "raw": b"\x00\xff"}
        expected = {"messages": ["  instruction\n", "é"], "raw": b"\x00\xff"}
        modified = b"  changed\r\n\x00"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"artifact")

            def dispatch(data, context, request):
                destination = request["to_step"]
                message = {"data": data, "transfer": context["transfer"]}
                if destination == "B":
                    message["instructions"] = modified
                elif "instructions" in request:
                    message["instructions"] = request["instructions"]
                wire[destination] = message
                return True

            def sender(run):
                return ObservedSender(
                    send=dispatch, sender_id="S", key_id="KS",
                    observe_egress=lambda context: wire[context["to_step"]]["data"],
                    private_key=sender_key,
                    resolve=lambda request: dict(run=run, **request))

            def receiver(run):
                def resolve(message):
                    native = {"run": run, "transfer": message["transfer"]}
                    if "instructions" in message:
                        native["instructions"] = message["instructions"]
                    return native
                return ObservedReceiver(
                    receive=lambda context, message: message["data"],
                    receiver_id="R", key_id="KR",
                    private_key=receiver_key, resolve=resolve)

            request = {"from_step": "A", "to_step": "B",
                       "artifact": {"kind": "other"}, "file_path": path,
                       "instructions": original}
            first_result = sender(run_a).send(request)
            first = first_result["dispatch"]["body"]
            _, arrival = receiver(run_b).receive(wire["B"])
            original["messages"].append("later mutation")
            source = run_a.instruction_observations[0]
            destination = run_b.instruction_observations[0]
            self.assertEqual(source["content"], expected)
            self.assertEqual(destination["content"], modified)
            self.assertEqual(source["direction"], "sent")
            self.assertEqual(destination["direction"], "received")
            self.assertEqual(source["evidence_id"], first["dispatch_id"])
            self.assertEqual(destination["evidence_id"], arrival["body"]["arrival_id"])
            self.assertEqual(source["commitment"], instruction_commitment(
                {"status": "OBSERVED", "content": expected}))
            self.assertEqual(first["instructions"], source["commitment"])
            self.assertEqual(arrival["body"]["instructions"], destination["commitment"])
            registry = ReceiverTrustRegistry(Path(directory) / "trust.sqlite")
            sender_public = sender_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            receiver_public = receiver_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            registry.enroll_sender_key(sender_id="S", key_id="KS",
                public_key=sender_public,
                independently_expected_sha256=hashlib.sha256(sender_public).hexdigest())
            registry.enroll_key(receiver_id="R", key_id="KR", public_key=receiver_public)

            def compare(sent_record, received_record):
                dispatch_report = sent_record["evidence"]
                arrival_report = received_record["evidence"]
                context = {key: sent_record[key] for key in TRANSFER_EVENT_CONTEXT_FIELDS}
                expected_sender = dict(context, sender_id="S",
                    content_sha256=dispatch_report["body"]["content_sha256"],
                    size_bytes=dispatch_report["body"]["size_bytes"])
                expected_receiver = dict(context, receiver_id="R")
                return registry.compare_instruction_evidence(
                    dispatch_report, arrival_report, expected_sender=expected_sender,
                    expected_receiver=expected_receiver)

            self.assertEqual(compare(source, destination)["reason"],
                             "instruction_content_mismatch")
            tampered = deepcopy(destination)
            tampered["evidence"]["body"]["instructions"]["sha256"] = "0" * 64
            self.assertEqual(compare(source, tampered)["reason"], "invalid_signature")
            malformed = deepcopy(destination)
            malformed["evidence"]["body"]["instructions"]["sha256"] = "bad"
            self.assertEqual(compare(source, malformed)["reason"], "malformed_transfer_event")
            normalized = normalize_dispatch_event({
                "stage": "sender_dispatch", "code": first["code"],
                "source_id": "source", "source_generation": 0,
                "record_index": 0, "record": source["evidence"]})
            self.assertEqual(normalized["original_record"]["body"]["instructions"],
                             source["commitment"])
            for key in ("run_id", "handoff_id", "artifact_id", "sent_event_id"):
                self.assertEqual(source[key], destination[key])
            source["content"]["messages"].clear()
            self.assertEqual(run_a.instruction_observations[0]["content"], expected)

            second_result = sender(run_b).send(dict(request, from_step="B", to_step="C",
                                             prior_transfer=wire["B"]["transfer"],
                                             instructions=b""))
            second = second_result["dispatch"]["body"]
            receiver(run_c).receive(wire["C"])
            self.assertEqual(run_b.instruction_observations[1]["content"], b"")
            self.assertEqual(run_c.instruction_observations[0]["content"], b"")
            self.assertEqual(run_c.instruction_observations[0]["status"], "OBSERVED")
            self.assertEqual(compare(run_b.instruction_observations[1],
                                     run_c.instruction_observations[0])["reason"],
                             "instruction_content_matches")
            self.assertNotEqual(source["handoff_id"], second["handoff_id"])
            self.assertEqual(source["artifact_id"], second["artifact_id"])

            instructions = InstructionRegistry(run_a.run_id)
            def verify_edge(message, send_result, receive_record):
                packet = json.loads(message["transfer"])
                aid = packet["artifact_id"]
                bundle = dict(send_result, arrival=receive_record["evidence"])
                transfer = compare_transfer_evidence(
                    run_a._plan, packet["sent"], registry=registry,
                    evidence_by_artifact={aid: bundle},
                    expected_sender_id="S", expected_receiver_id="R",
                    instruction_registry=instructions)
                return transfer, transfer["artifacts"][aid]["instruction_integrity"]

            first_transfer, first_integrity = verify_edge(
                wire["B"], first_result, run_b.instruction_observations[0])
            second_transfer, second_integrity = verify_edge(
                wire["C"], second_result, run_c.instruction_observations[0])
            self.assertEqual(first_transfer["status"], "VERIFIED")
            self.assertEqual(first_integrity["reason"], "instruction_content_mismatch")
            self.assertEqual(second_integrity["reason"], "instruction_content_matches")
            self.assertEqual(first_integrity["contract_reference"]["contract_id"], "A-B")
            self.assertEqual(second_integrity["contract_reference"]["contract_id"], "B-C")
            self.assertEqual(merge_transfer_result(
                {"verdict": "PASS", "findings": []}, first_transfer)["verdict"], "ALERT")
            self.assertEqual(merge_transfer_result(
                {"verdict": "PASS", "findings": []}, second_transfer)["verdict"], "PASS")
            self.assertEqual(len(instructions.transfer_instructions), 2)
            self.assertEqual(instructions.active_for(artifact_id=source["artifact_id"]), [])
            self.assertNotEqual(instructions.transfer_instructions[0]["context"]["handoff_id"],
                                instructions.transfer_instructions[1]["context"]["handoff_id"])

            missing = dict(request, to_step="D")
            missing.pop("instructions")
            sender(run_a).send(missing)
            receiver(run_d).receive(wire["D"])
            self.assertEqual(run_a.instruction_observations[1]["status"], "NOT_OBSERVED")
            self.assertEqual(run_d.instruction_observations[0]["status"], "NOT_OBSERVED")
            self.assertEqual(compare(run_a.instruction_observations[1],
                                     run_d.instruction_observations[0])["status"], "UNKNOWN")
            sender(run_a).send(dict(missing, instructions=None))
            receiver(run_d).receive(wire["D"])
            self.assertEqual(run_a.instruction_observations[2]["status"], "ABSENT")
            self.assertEqual(run_d.instruction_observations[1]["status"], "ABSENT")
            self.assertEqual(compare(run_a.instruction_observations[2],
                                     run_d.instruction_observations[1])["reason"],
                             "instructions_absent_on_both_sides")

            # Independently observed absence on just one side is not a match.
            for sent_value, received_value, reason in (
                    (b"check X", None, "received_instructions_missing"),
                    (None, b"unexpected", "unexpected_received_instructions")):
                with self.subTest(reason=reason):
                    sender(run_a).send(dict(missing, instructions=sent_value))
                    wire["D"]["instructions"] = received_value
                    receiver(run_d).receive(wire["D"])
                    result = compare(run_a.instruction_observations[-1],
                                     run_d.instruction_observations[-1])
                    self.assertEqual(result["status"], "ALERT")
                    self.assertEqual(result["reason"], reason)

    def test_direct_native_observation_without_signing_keys(self):
        for reject, expected_code in ((None, "MATCHING_COLLECTED_TRANSFER_OBSERVATIONS"),
                                      (True, "ARTIFACT_REJECTED")):
            with self.subTest(reject=reject), tempfile.TemporaryDirectory() as directory:
                run = TransferRun(steps=["A", "B"], participant_ids={"A": "S", "B": "R"},
                                  direct_observation=True)
                path = Path(directory) / "source.txt"
                destination = Path(directory) / "destination.txt"
                path.write_bytes(b"actual bytes")
                wire = {}

                def send(data, context, request):
                    wire.update(data=data, transfer=context["transfer"],
                                instructions=request["instructions"])
                    destination.write_bytes(data)
                    return True

                sender = ObservedSender(send=send, sender_id="S",
                    observe_egress=lambda context: wire.get("data"),
                    resolve=lambda request: dict(run=run, **request))
                receiver = ObservedReceiver(receive=lambda context, message: message["data"],
                    receiver_id="R", resolve=lambda message: dict(run=run,
                        transfer=message["transfer"], instructions=message["instructions"],
                        received_metadata={"file_path": destination}),
                    reject=(lambda data, context, message: {"rejected": True, "reason": "not compliant"})
                           if reject else None)
                with patch("handoff_monitor.sender_adapter._crypto", side_effect=AssertionError), \
                     patch("handoff_monitor.receiver_adapter._crypto", side_effect=AssertionError):
                    outgoing = sender.send(dict(from_step="A", to_step="B", file_path=path,
                                             artifact={"kind": "text"}, instructions=b"check X"))
                    _, incoming = receiver.receive(wire)
                aid = outgoing["dispatch"]["body"]["artifact_id"]
                self.assertNotIn("signature", outgoing["dispatch"])
                self.assertNotIn("signature", incoming)
                # A caller can edit its returned copy, not the monitor's evidence.
                outgoing["dispatch"]["body"]["code"] = "TRANSPORT_REJECTED"
                registry = InstructionRegistry(run.run_id)
                verified = verify_collected_transfers(run, instruction_registry=registry)
                outcome = verified["transfer_result"]["artifacts"][aid]
                self.assertEqual(outcome["code"], expected_code)
                self.assertEqual(outcome["checks"]["dispatch"]["authentication_status"],
                                 "VERIFIED_DIRECT_OBSERVATION")
                self.assertEqual(outcome["checks"]["arrival"]["authentication_status"],
                                 "VERIFIED_DIRECT_OBSERVATION")
                self.assertEqual(outcome["instruction_integrity"]["reason"],
                                 "instruction_content_matches")
                provenance = outcome["instruction_integrity"]["provenance"]
                for side, participant, step, report, event in (
                        ("sent", "S", "A", outgoing["dispatch"], "dispatch_id"),
                        ("received", "R", "B", incoming, "arrival_id")):
                    self.assertEqual(provenance[side], {
                        "step_id": step, "participant_id": participant,
                        "evidence_id": report["body"][event],
                        "authentication_status": "VERIFIED_DIRECT_OBSERVATION"})
                self.assertEqual(registry.transfer_instructions[0]["authenticated_content"],
                                 {"sent": b"check X", "received": b"check X"})
                self.assertEqual(registry.active_for(artifact_id=aid), [])
                if reject:
                    self.assertEqual(outcome["reported_rejection_reason"], "not compliant")
                self.assertEqual(verify_collected_transfers(run, sources={})["verdict"], "ALERT")
                self.assertEqual(verify_collected_transfers(run, related_runs=[run])["verdict"], "ALERT")
                # Exported unsigned evidence cannot be authenticated by the external registry.
                external = ReceiverTrustRegistry(Path(directory) / "trust.sqlite")
                expected = {k: incoming["body"][k] for k in TRANSFER_EVENT_CONTEXT_FIELDS}
                expected["receiver_id"] = "R"
                self.assertNotEqual(external.verify_transfer_event(
                    incoming, stage="receiver_arrival", expected=expected)["status"],
                    "VERIFIED_SIGNATURE")

    def test_native_instruction_runs_at_the_bound_step(self):
        action = {"agent_id": "C", "operation": "remove",
                  "parameters": {"format": "json", "transform_id": "remove-member"},
                  "limits": {}, "required": ["/remove"], "permitted": [],
                  "protected": ["/keep"]}
        initial = b'{"remove":1,"keep":2}'
        final = b'{"keep":2}'
        for direct, payloads, expected in (
                (True, [initial, initial, final, final], "VERIFIED"),
                (False, [initial, initial, final, final], "VERIFIED"),
                (True, [initial, final, final, final], "ALERT"),
                (True, [initial, initial, initial, initial], "ALERT"),
                (True, [initial, initial, b'{"keep":3}', b'{"keep":3}'], "ALERT")):
            with self.subTest(direct=direct, payloads=payloads), tempfile.TemporaryDirectory() as directory:
                steps = ["A", "B", "C", "D", "E"]
                run = TransferRun(steps=steps, participant_ids={step: step for step in steps},
                                  direct_observation=direct)
                registry = InstructionRegistry(run.run_id)
                trust = None
                sources = {}
                keys = {}
                if not direct:
                    trust = ReceiverTrustRegistry(Path(directory) / "trust.sqlite")
                    for step in steps:
                        key = Ed25519PrivateKey.generate()
                        public = key.public_key().public_bytes(
                            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                        trust.enroll_sender_key(sender_id=step, key_id="K"+step, public_key=public,
                            independently_expected_sha256=hashlib.sha256(public).hexdigest())
                        trust.enroll_key(receiver_id=step, key_id="K"+step, public_key=public)
                        keys[step] = {"key_id": "K"+step, "private_key": key}
                previous = None
                for i, (a, b) in enumerate(zip(steps, steps[1:])):
                    # Real workflows can reuse their working file at every step.
                    source = Path(directory) / "working-source.json"
                    dest = Path(directory) / "working-destination.json"
                    source.write_bytes(payloads[i])
                    wire = {}
                    directive = {"target_step": "C", "action": action} if i == 0 else None

                    def send(data, context):
                        wire.update(data=data, transfer=context["transfer"])
                        dest.write_bytes(data)
                        return True

                    sender = ObservedSender(send=send, sender_id=a, observe_egress=lambda context: wire.get("data"), resolve=lambda: dict(
                        run=run, from_step=a, to_step=b, artifact={"kind": "json"},
                        file_path=source, prior_transfer=previous, instructions=directive),
                        **keys.get(a, {}))
                    receiver = ObservedReceiver(receive=lambda context: wire["data"], receiver_id=b,
                        resolve=lambda: dict(run=run, transfer=wire["transfer"], instructions=directive,
                                             received_metadata={"file_path": dest}),
                        **keys.get(b, {}))
                    dispatch = sender.send()["dispatch"]
                    _, arrival = receiver.receive()
                    if not direct:
                        for stage, participant, report in (("sender_dispatch", a, dispatch),
                                                            ("receiver_arrival", b, arrival)):
                            source_id = f"{i}-{stage}"
                            log = Path(directory) / (source_id + ".jsonl")
                            log.write_text(json.dumps(report) + "\n", encoding="utf-8")
                            trust.enroll_transfer_source(source_id=source_id, location=log,
                                stage=stage, participant_id=participant, key_id="K"+participant)
                            sources[source_id] = log
                    previous = wire["transfer"]
                result = verify_collected_transfers(run, instruction_registry=registry,
                    **({} if direct else {"registry": trust, "sources": sources}))
                self.assertEqual(result.get("transfer_continuity_status"), expected, result)
                if expected == "VERIFIED":
                    self.assertEqual(result["verdict"], "PASS", [(f["code"], f.get("explanation")) for f in result["findings"]])
                    boundaries = result["transfer_continuity_results"]
                    self.assertEqual(next(iter(boundaries[1]["artifacts"].values()))["code"],
                                     "NATIVE_INSTRUCTION_TRANSFORMATION_VERIFIED")
                self.assertEqual(registry.active_for(
                    artifact_id=run.instruction_observations[0]["artifact_id"]), [])

    def test_native_directives_follow_actual_dag_branch(self):
        steps = ["A", "B", "C", "D", "E", "F"]
        routes = [("A", "B"), ("B", "C"), ("B", "E"), ("C", "D"), ("E", "F")]
        action = {"agent_id": "C", "operation": "remove",
                  "parameters": {"format": "json", "transform_id": "remove-member"},
                  "limits": {}, "required": ["/remove"], "permitted": [],
                  "protected": ["/keep"]}
        with tempfile.TemporaryDirectory() as directory:
            run = TransferRun(steps=steps, routes=routes, journey_mode="dag",
                              participant_ids={step: step for step in steps}, direct_observation=True)
            previous = {}
            for a, b in routes:
                source = Path(directory) / (a + b + ".json")
                source.write_bytes(b'{"keep":2}' if a == "C" else b'{"remove":1,"keep":2}')
                wire = {}
                directive = {"target_step": "C", "action": action} if a == "A" else None

                def send(data, context):
                    wire.update(data=data, transfer=context["transfer"])
                    return True

                ObservedSender(send=send, sender_id=a, observe_egress=lambda context: wire.get("data"), resolve=lambda: dict(
                    run=run, from_step=a, to_step=b, artifact={"kind": "json", "required": True},
                    file_path=source, prior_transfer=previous.get(a),
                    instructions=directive)).send()
                ObservedReceiver(receive=lambda context: wire["data"], receiver_id=b,
                    resolve=lambda: dict(run=run, transfer=wire["transfer"],
                                         instructions=directive)).receive()
                previous[b] = wire["transfer"]
            result = verify_collected_transfers(run)
            self.assertEqual(result["transfer_continuity_status"], "VERIFIED")
            self.assertEqual(result["verdict"], "PASS", result.get("findings"))
            checks = [item["code"] for boundary in result["transfer_continuity_results"]
                      for item in boundary["artifacts"].values()]
            self.assertEqual(checks.count("NATIVE_INSTRUCTION_TRANSFORMATION_VERIFIED"), 1)

    def test_direct_observation_requires_bound_participants_and_no_key_fallback(self):
        with self.assertRaises(ValueError):
            TransferRun(steps=["A", "B"], direct_observation=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "source.txt"
            path.write_bytes(b"actual bytes")
            request = dict(from_step="A", to_step="B", file_path=path, artifact={"kind": "text"})
            for direct in (False, True):
                run = TransferRun(steps=["A", "B"], direct_observation=direct,
                                  participant_ids={"A": "S", "B": "R"})
                sender = ObservedSender(send=lambda *args: self.fail("unexpected dispatch"),
                    sender_id="wrong" if direct else "S", resolve=lambda: dict(run=run, **request))
                with self.assertRaises(ValueError):
                    sender.send()

    def test_native_run_feeds_existing_verifier_without_manifest_files(self):
        run_a = TransferRun(steps=["A", "B"], participant_ids={"A": "S", "B": "R"})
        run_b = TransferRun(steps=["A", "B"], run_id=run_a.run_id,
                            plan_version=run_a.plan_version)
        sender_key = Ed25519PrivateKey.generate()
        receiver_key = Ed25519PrivateKey.generate()
        wire = {}
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            source = directory / "source.txt"
            destination = directory / "destination.txt"
            source.write_bytes(b"actual bytes")

            def send(data, context, request):
                destination.write_bytes(data)
                wire.update(transfer=context["transfer"], data=data,
                            instructions=request["instructions"])
                return True

            sender = ObservedSender(send=send, sender_id="S", key_id="KS",
                observe_egress=lambda context: wire.get("data"),
                private_key=sender_key, resolve=lambda request: dict(run=run_a, **request))
            receiver = ObservedReceiver(receive=lambda context, message: message["data"],
                receiver_id="R", key_id="KR", private_key=receiver_key,
                resolve=lambda message: dict(run=run_b, transfer=message["transfer"],
                    instructions=message["instructions"],
                    received_metadata={"file_path": destination}))
            outgoing = sender.send(dict(from_step="A", to_step="B", file_path=source,
                                        artifact={"kind": "text"}, instructions=b"check X"))
            _, incoming = receiver.receive(wire)
            inputs = run_a.verification_inputs(related_runs=[run_b])
            hop = inputs["handoffs"][0]
            aid = hop["sent"]["artifacts"][0]["artifact_id"]
            self.assertEqual(hop["received"]["artifacts"][0]["content_sha256"],
                             hashlib.sha256(b"actual bytes").hexdigest())
            self.assertEqual(hop["received"]["event_id"], incoming["body"]["arrival_id"])
            self.assertEqual(hop["sent"]["contract_id"], hop["received"]["contract_id"])
            self.assertEqual(inputs["plan"]["contracts"][0]["accepted_versions"], {})
            # Generated technical IDs must not produce a stale-version alert.
            local = compare_handoff_validated(inputs["plan"], hop["sent"], hop["received"],
                sender_files={aid: source}, receiver_files={aid: destination})
            self.assertNotIn("STALE_ARTIFACT_VERSION", [f["code"] for f in local["findings"]])
            constrained = deepcopy(inputs["plan"])
            constrained["contracts"][0]["accepted_versions"][aid] = ["approved-version"]
            rejected = compare_handoff_validated(constrained, hop["sent"], hop["received"],
                sender_files={aid: source}, receiver_files={aid: destination})
            self.assertIn("STALE_ARTIFACT_VERSION", [f["code"] for f in rejected["findings"]])

            registry = ReceiverTrustRegistry(directory / "trust.sqlite")
            sender_public = sender_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            receiver_public = receiver_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            registry.enroll_sender_key(sender_id="S", key_id="KS", public_key=sender_public,
                independently_expected_sha256=hashlib.sha256(sender_public).hexdigest())
            registry.enroll_key(receiver_id="R", key_id="KR", public_key=receiver_public)
            sources = {}
            for source_id, stage, participant, key_id, record in (
                    ("SLOG", "sender_dispatch", "S", "KS", outgoing["dispatch"]),
                    ("RLOG", "receiver_arrival", "R", "KR", incoming)):
                path = directory / (source_id + ".jsonl")
                path.write_text(json.dumps(record) + "\n", encoding="utf-8")
                registry.enroll_transfer_source(source_id=source_id, location=path,
                    stage=stage, participant_id=participant, key_id=key_id)
                sources[source_id] = path
            instructions = InstructionRegistry(run_a.run_id)
            verified = verify_collected_transfers(
                run_a, related_runs=[run_b], sources=sources, registry=registry,
                instruction_registry=instructions)
            self.assertEqual(instructions.transfer_instructions[0]["authenticated_content"],
                             {"sent": b"check X", "received": b"check X"})
            self.assertEqual(instructions.active_for(artifact_id=aid), [])
            self.assertEqual(verified["transfer_result"]["artifacts"][aid][
                "instruction_integrity"]["reason"], "instruction_content_matches")
            self.assertEqual(verified["transfer_result"]["artifacts"][aid]["status"], "VERIFIED")
            checks = verified["transfer_result"]["artifacts"][aid]["checks"]
            self.assertEqual(checks["dispatch"]["authentication_status"], "VERIFIED_SIGNATURE")
            self.assertEqual(checks["arrival"]["authentication_status"], "VERIFIED_SIGNATURE")
            provenance = verified["transfer_result"]["artifacts"][aid]["instruction_integrity"]["provenance"]
            self.assertEqual(provenance["sent"], {
                "step_id": "A", "participant_id": "S", "evidence_id": outgoing["dispatch"]["body"]["dispatch_id"],
                "authentication_status": "VERIFIED_SIGNATURE", "key_id": "KS", "source_id": "SLOG"})
            self.assertEqual(provenance["received"], {
                "step_id": "B", "participant_id": "R", "evidence_id": incoming["body"]["arrival_id"],
                "authentication_status": "VERIFIED_SIGNATURE", "key_id": "KR", "source_id": "RLOG"})

            args = SimpleNamespace(native_binding="native_module:resolve",
                                   artifact_id=None, file=None)
            binding = SimpleNamespace(resolve=lambda args: dict(run=run_a,
                related_runs=[run_b], handoff_id=hop["sent"]["handoff_id"]))
            with patch("handoff_monitor.receiver_cli.importlib.import_module",
                       return_value=binding):
                plan, sent, received = _native_sign_inputs(args)
            self.assertEqual((plan, sent, received), (inputs["plan"], hop["sent"], hop["received"]))
            self.assertEqual(args.artifact_id, aid)
            self.assertEqual(Path(args.file), destination)

    def test_authenticated_native_directive_targets(self):
        registry = InstructionRegistry("RUN")
        plan = {"run_id": "RUN", "plan_version": "1", "steps": ["A", "B", "C", "D"],
                "contracts": [contract("A", "B"), contract("B", "C"), contract("C", "D")]}
        sent = dict(run_id="RUN", handoff_id="H", contract_id="A-B",
                    contract_version="1", from_step="A", to_step="B", event_id="E")
        artifact = dict(artifact_id="X", artifact_version_id="V")
        content = [{"target_step": "B", "action": "table"},
                   {"target_step": "D", "action": "image"},
                   {"target_step": "missing", "action": "invalid"},
                   {"target_step": "C", "action": "edit", "artifact_id": "Y"}]
        snapshot = {"status": "OBSERVED", "content": content}
        body = dict(run_id="RUN", handoff_id="H", contract_id="A-B",
                    contract_version="1", from_step="A", to_step="B",
                    sent_event_id="E", artifact_id="X", artifact_version_id="V",
                    attempt_number=1, retry_of_handoff_id=None,
                    instructions=instruction_commitment(snapshot))
        report = {"body": body}
        # This internal method receives evidence authenticated by custody.
        registry._record_authenticated_transfer(
            plan=plan, sent=sent, artifact=artifact, dispatch=report, arrival=report,
            snapshots={"sent": snapshot, "received": snapshot})
        record = registry.transfer_instructions[0]
        self.assertEqual([(t["origin_step"], t["artifact_id"], t["target_step"], t["action"])
                          for t in record["observed_targets"]],
                         [("A", "X", "B", "table"), ("A", "X", "D", "image")])
        self.assertEqual(record["unresolved_target_count"], 2)
        self.assertEqual(registry.active_for(artifact_id="X"), [])

        # Reuse the same authenticated commitments. Missing, malformed, and
        # altered native snapshots cannot silently become verified directives.
        for snapshots, status, reason in (
                ({"received": snapshot}, "UNKNOWN", "instruction_snapshot_missing"),
                ({"sent": {"status": "OBSERVED"}, "received": snapshot},
                 "ALERT", "instruction_snapshot_invalid"),
                ({"sent": {"status": "OBSERVED", "content": "modified"}, "received": snapshot},
                 "ALERT", "instruction_snapshot_mismatch")):
            with self.subTest(reason=reason):
                current = registry._record_authenticated_transfer(
                    plan=plan, sent=sent, artifact=artifact, dispatch=report, arrival=report,
                    snapshots=snapshots)
                self.assertEqual((current["status"], current["reason"]), (status, reason))
                self.assertEqual(registry.observed_for(artifact_id="X"), [])
                self.assertEqual(registry.transfer_instructions[0]["authenticated_content"]["sent"],
                                 content)
                self.assertEqual(registry.active_for(artifact_id="X"), [])
        current = registry._record_authenticated_transfer(
            plan=plan, sent=sent, artifact=artifact, dispatch=report, arrival=report,
            snapshots={"sent": snapshot, "received": snapshot})
        self.assertEqual(current["status"], "VERIFIED")
        self.assertEqual(len(registry.observed_for(artifact_id="X")), 2)

    def test_native_transport_exceptions_are_not_rejections(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"artifact")
            for failure in (TimeoutError, ConnectionError, OSError):
                with self.subTest(failure=failure.__name__):
                    run_a = TransferRun(steps=["A", "B"])
                    run_b = TransferRun(steps=["A", "B"], run_id=run_a.run_id,
                                        plan_version=run_a.plan_version)
                    wire = {}
                    calls = []

                    def dispatch(data, context, request):
                        calls.append("send")
                        wire["transfer"] = context["transfer"]
                        raise failure("transport failure")

                    def receive(context, message):
                        calls.append("receive")
                        raise failure("receiver failure")

                    sender = ObservedSender(send=dispatch, sender_id="S", key_id="KS",
                        private_key=Ed25519PrivateKey.generate(),
                        resolve=lambda request: dict(run=run_a, **request))
                    receiver = ObservedReceiver(receive=receive, receiver_id="R",
                        key_id="KR", private_key=Ed25519PrivateKey.generate(),
                        resolve=lambda message: dict(run=run_b,
                            transfer=message["transfer"]))
                    outgoing = sender.send(dict(from_step="A", to_step="B",
                        artifact={"kind": "other"}, file_path=path,
                        instructions=b"check X"))
                    self.assertEqual(outgoing["dispatch"]["body"]["code"],
                                     "DISPATCH_OUTCOME_UNKNOWN")
                    data, incoming = receiver.receive(wire)
                    self.assertIsNone(data)
                    self.assertEqual(incoming["body"]["code"], "ARRIVAL_OUTCOME_UNKNOWN")
                    self.assertIsNone(incoming["body"]["content_sha256"])
                    self.assertIsNone(incoming["body"]["size_bytes"])
                    self.assertEqual(calls, ["send", "receive"])
                    self.assertEqual(run_a.instruction_observations[0]["content"], b"check X")
                    self.assertEqual(run_b.instruction_observations[0]["status"], "NOT_OBSERVED")
                    observed = run_b.instruction_observations[0]["manifest"]["artifacts"][0]
                    self.assertEqual(observed["observation"]["access"], "unavailable")
                    self.assertNotIn("content_sha256", observed)

    def test_egress_is_measured_not_reported(self):
        from handoff_monitor.sender_adapter import verify_collected_dispatch
        from handoff_monitor.custody import read_collected_transfer_checks, correlate_collected_transfer_checks
        for emitted, claim, expected in (
                (None, True, "UNKNOWN"), (b"actual", None, "VERIFIED"),
                (b"wrong", True, "ALERT"), (b"actual", False, "VERIFIED")):
            with self.subTest(emitted=emitted, claim=claim), tempfile.TemporaryDirectory() as directory:
                run = TransferRun(steps=["A", "B"], participant_ids={"A": "S", "B": "R"},
                                  direct_observation=True)
                path = Path(directory) / "source"
                channel = Path(directory) / "outgoing"
                path.write_bytes(b"actual")
                def send(data, context):
                    if emitted is not None:
                        channel.write_bytes(emitted)
                    return claim
                sender = ObservedSender(send=send, sender_id="S",
                    observe_egress=lambda context: channel.read_bytes() if channel.exists() else None,
                    resolve=lambda: dict(run=run, from_step="A", to_step="B", file_path=path,
                                         artifact={"kind": "other"}, instructions=b"unchanged"))
                report = sender.send()["dispatch"]["body"]
                sent = run.instruction_observations[0]["manifest"]
                args = dict(plan=run._plan, sent=sent, artifact_id=report["artifact_id"], registry=run)
                check = verify_collected_dispatch(**args, sender_id="S")
                self.assertEqual(check["status"], expected)
                self.assertEqual("egress" in report, emitted is not None)
                self.assertEqual(run.instruction_observations[0]["content"], b"unchanged")
                if emitted == b"actual":
                    checks = read_collected_transfer_checks(**args, expected_sender_id="S",
                                                           expected_receiver_id="R")
                    self.assertEqual(correlate_collected_transfer_checks(checks)["code"],
                                     "ARRIVAL_UNCONFIRMED")

    def test_does_not_invent_contract(self):
        run = TransferRun(steps=["A", "B"], contracts=[], critical_rule_ids=[])
        sender = ObservedSender(
            send=lambda *_: self.fail("No native contract"),
            sender_id="S", key_id="KS", private_key=Ed25519PrivateKey.generate(),
            resolve=lambda request: dict(run=run, **request))
        with self.assertRaisesRegex(ValueError, "No unique native transfer contract"):
            sender.send(dict(from_step="A", to_step="B", artifact={"kind": "other"},
                             file_path="unused"))


if __name__ == "__main__":
    unittest.main()

