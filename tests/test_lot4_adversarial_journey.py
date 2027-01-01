"""Lot 4: adversarial linear multi-hop continuity through the strict API.

Only the canonical synthetic fixtures are used. A coherent journey remains
UNKNOWN without authenticated receiver custody; violations must be ALERT.
"""
import copy
import json
import unittest
from pathlib import Path

from handoff_monitor import compare_journey_validated

FIXTURES = Path(__file__).resolve().parents[1] / "examples" / "lot1"


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


CASES = (
    ("missing_second_handoff", "CONTRACT_MISMATCH"),
    ("replayed_event_across_hops", "DUPLICATE_OR_UNEXPECTED"),
    ("artifact_dropped_between_hops", "MISSING_REQUIRED_ARTIFACT"),
)


def two_hop_baseline():
    plan = load("run-plan.json")
    first = {"sent": load("pass-sent.json"),
             "received": load("pass-received.json")}
    second = copy.deepcopy(first)
    plan["steps"] = ["A", "B", "C"]
    contract = copy.deepcopy(plan["contracts"][0])
    contract.update({"contract_id": "C-B-C", "from_step": "B", "to_step": "C"})
    plan["contracts"].append(contract)
    for role in ("sent", "received"):
        event = second[role]
        event.update({
            "handoff_id": "H-B-C", "contract_id": "C-B-C",
            "from_step": "B", "to_step": "C",
            "event_id": "E-SECOND-" + role.upper(),
        })
    return plan, [first, second]


def adversarial_journey(name):
    plan, hops = two_hop_baseline()
    if name == "missing_second_handoff":
        hops.pop()
    elif name == "replayed_event_across_hops":
        hops[1]["sent"]["event_id"] = hops[0]["received"]["event_id"]
    elif name == "artifact_dropped_between_hops":
        hops[1]["sent"]["artifacts"] = []
        hops[1]["received"]["artifacts"] = []
    else:
        raise ValueError(f"Unknown scenario: {name}")
    return plan, hops


class AdversarialJourneyTests(unittest.TestCase):
    def test_valid_synthetic_journey_abstains_without_custody(self):
        plan, hops = two_hop_baseline()
        result = compare_journey_validated(plan, hops)
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual(2, len(result["handoffs"]))
        self.assertNotIn("INVALID_MANIFEST", {x["code"] for x in result["findings"]})

    def test_known_continuity_violations_alert(self):
        for name, expected_code in CASES:
            with self.subTest(scenario=name):
                plan, hops = adversarial_journey(name)
                result = compare_journey_validated(plan, hops)
                self.assertEqual("ALERT", result["verdict"])
                self.assertIn(expected_code, {x["code"] for x in result["findings"]})
                self.assertNotIn("INVALID_MANIFEST", {x["code"] for x in result["findings"]})

    def test_cases_do_not_mutate_canonical_fixture(self):
        original = load("pass-sent.json")
        for name, _ in CASES:
            adversarial_journey(name)
        self.assertEqual(original, load("pass-sent.json"))


    def test_authenticated_three_hop_collector(self):
        import hashlib
        from tempfile import TemporaryDirectory
        from handoff_monitor import _verify_collected_transfers
        from scripts.compare_lot4_enriched_unknowns import prepare_authenticated_replay
        from test_lot4_png_dimensions import make_png

        for altered in (False, True):
            with self.subTest(altered=altered), TemporaryDirectory() as folder:
                plan, hops = two_hop_baseline()
                plan["steps"].append("D")
                contract = copy.deepcopy(plan["contracts"][1])
                contract.update(contract_id="C-C-D", from_step="C", to_step="D")
                plan["contracts"].append(contract)
                third = copy.deepcopy(hops[1])
                for role in ("sent", "received"):
                    third[role].update(handoff_id="H-C-D", contract_id="C-C-D",
                                       from_step="C", to_step="D",
                                       event_id="E-THIRD-" + role.upper())
                hops.append(third)
                root = Path(folder)
                raw = make_png(2, 2)
                paths = [root / ("agent-" + name + ".png") for name in "ABCD"]
                paths[0].write_bytes(raw)
                transfers, evidence = {}, {}
                for index, hop in enumerate(hops):
                    for manifest in (hop["sent"], hop["received"]):
                        for artifact in manifest["artifacts"]:
                            artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                            size_bytes=len(raw))
                    hid = hop["sent"]["handoff_id"]
                    aid = hop["sent"]["artifacts"][0]["artifact_id"]
                    def receive(buffer, target=paths[index + 1], last=index == 2):
                        data = buffer[0]
                        if last and altered:
                            data = data[:-1] + bytes([data[-1] ^ 1])
                        target.write_bytes(data)
                        return target.read_bytes()
                    transfers[(hid, aid)] = (paths[index], receive)
                    evidence[hid] = {"sender_files": {aid: paths[index]}}
                staged_arrivals = []

                def after_handoff(hop, sources, registry, senders, receivers):
                    if hop["sent"]["to_step"] != "C":
                        return
                    prefix = copy.deepcopy(plan)
                    prefix["steps"] = ["A", "B", "C"]
                    prefix["contracts"] = prefix["contracts"][:2]
                    result = _verify_collected_transfers(
                        prefix, hops[:2], sources=sources, registry=registry,
                        sender_ids_by_handoff=senders,
                        receiver_ids_by_handoff=receivers,
                        file_evidence={h["sent"]["handoff_id"]:
                                       evidence[h["sent"]["handoff_id"]]
                                       for h in hops[:2]})
                    self.assertEqual("PASS", result["verdict"], result)
                    observation = result["transfer_edge_results"]["H-B-C"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], observation)
                    arrival = observation["checks"]["arrival"]["arrival"]["body"]
                    self.assertEqual("C", arrival["receiver_id"])
                    self.assertEqual(hashlib.sha256(paths[2].read_bytes()).hexdigest(),
                                     arrival["content_sha256"])
                    self.assertFalse(paths[3].exists())
                    staged_arrivals.append(arrival)

                config = prepare_authenticated_replay(
                    plan, hops, transfers, folder, after_handoff=after_handoff)
                self.assertEqual(1, len(staged_arrivals))
                result = _verify_collected_transfers(plan, hops, **config,
                                                    file_evidence=evidence)
                self.assertEqual("ALERT" if altered else "PASS", result["verdict"], result)
                if not altered:
                    self.assertEqual(2, len(result["transfer_continuity_results"]))
                    self.assertTrue(all(x["status"] == "VERIFIED"
                                        for x in result["transfer_continuity_results"]))


    def test_execute_at_authenticated_intermediate_step(self):
        for output, valid in ((b"Y\n2\n", True),
                              (b"X,Y\n1,2\n", False),
                              (b"Y\n9\n", False)):
            with self.subTest(output=output):
                self._exercise_authenticated_intermediate_step(output, valid)

    def _exercise_authenticated_intermediate_step(self, output, valid):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from handoff_monitor import (InstructionRegistry, _verify_collected_transfers,
                                     execute_authorized_transformation)
        from handoff_monitor.policy_evidence import sign_policy_grant
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from tempfile import TemporaryDirectory
        from pathlib import Path
        import hashlib

        with TemporaryDirectory() as folder:
            root = Path(folder)
            plan, sent, received, files, _ = prepare_reception_format_case(
                "csv_receiver_missing", root)
            aid = sent["artifacts"][0]["artifact_id"]
            raw = b"X,Y\n1,2\n"
            files[aid].write_bytes(raw)
            plan["steps"] = ["A", "B", "C"]
            first = {"sent": sent, "received": received}
            second = copy.deepcopy(first)
            contract = copy.deepcopy(plan["contracts"][0])
            contract.update(contract_id="C-B-C", from_step="B", to_step="C",
                            allowed_lifecycle_events=["modified"],
                            allowed_transforms=["REMOVE"])
            plan["contracts"].append(contract)
            for role in ("sent", "received"):
                second[role].update(handoff_id="H-B-C", contract_id="C-B-C",
                                    from_step="B", to_step="C",
                                    event_id="E-SECOND-" + role.upper())
            hops = [first, second]
            for hop in hops:
                for manifest in hop.values():
                    manifest["artifacts"][0].update(
                        content_sha256=hashlib.sha256(raw).hexdigest(),
                        size_bytes=len(raw), checks={"exact_bytes": True})
            incoming = second["sent"]
            expected = {k: incoming[k] for k in
                        ("run_id", "handoff_id", "contract_id", "contract_version")}
            expected.update(step_id="C", artifact_id=aid, event_type="modified",
                            event_id="E-C-MODIFIED", policy_ref="P")
            instruction = dict(agent_id="C", operation="remove",
                               parameters={"transform_id": "REMOVE", "format": "csv"},
                               limits={}, required=["X"], permitted=[], protected=["Y"])
            key = Ed25519PrivateKey.generate()
            trust = dict(trusted_issuer_keys={("I", "K"): key.public_key().public_bytes(
                             Encoding.Raw, PublicFormat.Raw)},
                         issuer_policy_scope={"I": {"P"}},
                         revoked_policy_refs=set(), revoked_issuer_keys=set())
            grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                      **expected, instruction=instruction)
            registry = InstructionRegistry(plan["run_id"])
            gid = grant["body"]["grant_id"]
            self.assertEqual("REGISTERED", registry.register(
                grant, expected=expected, **trust)["status"])
            action = {k: expected[k] for k in
                      ("step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
            action.update(transform_id="REMOVE", instruction=instruction)
            b_path, c_path = root / "agent-b.csv", root / "agent-c.csv"
            transfers, evidence = {}, {}
            for hop, source, target in zip(hops, (files[aid], b_path), (b_path, c_path)):
                hid = hop["sent"]["handoff_id"]
                def receive(buffer, target=target):
                    target.write_bytes(buffer[0])
                    return target.read_bytes()
                transfers[(hid, aid)] = (source, receive)
                evidence[hid] = {"sender_files": {aid: source}}
            third = copy.deepcopy(second)
            third_contract = copy.deepcopy(contract)
            third_contract.update(contract_id="C-C-D", from_step="C", to_step="D")
            third_contract["accepted_versions"][aid].append(
                sent["artifacts"][0]["artifact_version_id"] + "-NEXT")
            plan["steps"].append("D")
            plan["contracts"].append(third_contract)
            for role in ("sent", "received"):
                third[role].update(handoff_id="H-C-D", contract_id="C-C-D",
                                   from_step="C", to_step="D",
                                   event_id="E-THIRD-" + role.upper())
                artifact = third[role]["artifacts"][0]
                parent = artifact["artifact_version_id"]
                artifact.update(artifact_version_id=parent + "-NEXT",
                                parent_version_ids=[parent],
                                content_sha256=hashlib.sha256(output).hexdigest(),
                                size_bytes=len(output))
            third["sent"]["lifecycle_events"] = [{
                "event_id": expected["event_id"],
                "artifact_id": aid,
                "artifact_version_id": third["sent"]["artifacts"][0]["artifact_version_id"],
                "event_type": "modified",
                "step_id": "C",
                "authorized_by_policy": True,
                "policy_ref": expected["policy_ref"],
                "transform_id": "REMOVE",
            }]
            d_path = root / "agent-d.csv"
            def receive_d(buffer):
                d_path.write_bytes(buffer[0])
                return d_path.read_bytes()
            transfers[("H-C-D", aid)] = (c_path, receive_d)
            evidence["H-C-D"] = {"sender_files": {aid: c_path}}
            hops.append(third)
            calls = []
            def after_handoff(hop, sources, transport_registry, senders, receivers):
                if hop["sent"]["to_step"] != "C":
                    return
                result = _verify_collected_transfers(
                    dict(plan, steps=plan["steps"][:3], contracts=plan["contracts"][:2]),
                    hops[:2], sources=sources, registry=transport_registry,
                    sender_ids_by_handoff=senders, receiver_ids_by_handoff=receivers,
                    file_evidence={h['sent']['handoff_id']: evidence[h['sent']['handoff_id']] for h in hops[:2]})
                observation = result["transfer_edge_results"]["H-B-C"]["artifacts"][aid]
                self.assertEqual("VERIFIED", observation["status"], result)
                def execute(data):
                    calls.append(data)
                    return output
                kwargs = dict(instruction_registry=registry, grant_id=gid,
                              source_file=c_path, incoming=observation, plan=plan,
                              handoff=incoming, action=action, execute=execute, **trust)
                self.assertEqual("BLOCK", execute_authorized_transformation(
                    expected_agent_id="B", **kwargs)["decision"])
                self.assertEqual([], calls)
                executed = execute_authorized_transformation(expected_agent_id="C", **kwargs)
                self.assertEqual("EXECUTED_UNVERIFIED", executed["status"], executed)
                c_path.write_bytes(executed["output"])
                self.assertEqual("BLOCK", execute_authorized_transformation(
                    expected_agent_id="C", **kwargs)["decision"])
            config = prepare_authenticated_replay(plan, hops, transfers, folder,
                                                  after_handoff=after_handoff)
            result = _verify_collected_transfers(plan, hops, **config,
                file_evidence=evidence, instruction_registry=registry)
            if valid:
                self.assertEqual("CLOSED", registry.get(gid)["state"], result)
                references = result["validated_transformation_references"]
                self.assertEqual(1, len(references))
                self.assertEqual(hashlib.sha256(d_path.read_bytes()).hexdigest(),
                                 references[0]["content_sha256"])
            else:
                self.assertEqual("ALERT", result["verdict"], result)
                self.assertEqual("EXECUTING", registry.get(gid)["state"], result)
                self.assertFalse(result.get("validated_transformation_references"))
                self.assertTrue(any(item["status"] == "ALERT"
                                    for item in result["instruction_closure_results"]), result)
            self.assertEqual([raw], calls)
            self.assertEqual(output, c_path.read_bytes())
            self.assertEqual(output, d_path.read_bytes())

    def test_signed_instruction_targets_only_c(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from handoff_monitor.instruction_registry import InstructionRegistry
        from handoff_monitor.policy_evidence import sign_policy_grant

        plan, hops = two_hop_baseline()
        incoming = hops[1]["sent"]
        plan["contracts"][1]["allowed_lifecycle_events"].append("modified")
        plan["contracts"][1]["allowed_transforms"] = ["REMOVE"]
        expected = {k: incoming[k] for k in
                    ("run_id", "handoff_id", "contract_id", "contract_version")}
        expected.update(step_id="C", artifact_id=incoming["artifacts"][0]["artifact_id"],
                        event_type="modified", event_id="E-C-MODIFIED", policy_ref="P")
        instruction = dict(agent_id="C", operation="remove",
                           parameters={"transform_id": "REMOVE", "format": "csv"},
                           limits={}, required=["X"], permitted=[], protected=["Y"])
        key = Ed25519PrivateKey.generate()
        trust = dict(trusted_issuer_keys={("I", "K"): key.public_key().public_bytes(
                         Encoding.Raw, PublicFormat.Raw)},
                     issuer_policy_scope={"I": {"P"}},
                     revoked_policy_refs=set(), revoked_issuer_keys=set())
        grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                  **expected, instruction=instruction)
        registry = InstructionRegistry(plan["run_id"])
        gid = grant["body"]["grant_id"]
        self.assertEqual("REGISTERED", registry.register(
            grant, expected=expected, **trust)["status"])
        action = {k: expected[k] for k in
                  ("step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
        action.update(transform_id="REMOVE", instruction=instruction)
        for agent, decision in (("B", "BLOCK"), ("C", "ALLOW"), ("D", "BLOCK")):
            with self.subTest(agent=agent):
                result = registry.authorize_pending(
                    gid, plan=plan, handoff=incoming, action=action,
                    expected_agent_id=agent, **trust)
                self.assertEqual(decision, result["decision"], result)


if __name__ == "__main__":
    unittest.main()
