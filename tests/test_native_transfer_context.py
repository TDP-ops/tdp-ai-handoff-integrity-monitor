"""Native workflow context: observe the real bytes without a manual plan file."""
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from handoff_monitor.transport_adapter import ObservedSender, ObservedReceiver, TransferRun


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
                    private_key=Ed25519PrivateKey.generate(),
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
                    private_key=Ed25519PrivateKey.generate(), resolve=resolve)

            request = {"from_step": "A", "to_step": "B",
                       "artifact": {"kind": "other"}, "file_path": path,
                       "instructions": original}
            first = sender(run_a).send(request)["dispatch"]["body"]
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
            for key in ("run_id", "handoff_id", "artifact_id", "sent_event_id"):
                self.assertEqual(source[key], destination[key])
            source["content"]["messages"].clear()
            self.assertEqual(run_a.instruction_observations[0]["content"], expected)

            second = sender(run_b).send(dict(request, from_step="B", to_step="C",
                                             prior_transfer=wire["B"]["transfer"],
                                             instructions=b""))["dispatch"]["body"]
            receiver(run_c).receive(wire["C"])
            self.assertEqual(run_b.instruction_observations[1]["content"], b"")
            self.assertEqual(run_c.instruction_observations[0]["content"], b"")
            self.assertEqual(run_c.instruction_observations[0]["status"], "OBSERVED")
            self.assertNotEqual(source["handoff_id"], second["handoff_id"])
            self.assertEqual(source["artifact_id"], second["artifact_id"])

            missing = dict(request, to_step="D")
            missing.pop("instructions")
            sender(run_a).send(missing)
            receiver(run_d).receive(wire["D"])
            self.assertEqual(run_a.instruction_observations[1]["status"], "NOT_OBSERVED")
            self.assertEqual(run_d.instruction_observations[0]["status"], "NOT_OBSERVED")
            sender(run_a).send(dict(missing, instructions=None))
            receiver(run_d).receive(wire["D"])
            self.assertEqual(run_a.instruction_observations[2]["status"], "ABSENT")
            self.assertEqual(run_d.instruction_observations[1]["status"], "ABSENT")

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
