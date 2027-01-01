"""Regression tests for the run-scoped instruction registry."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from handoff_monitor.instruction_registry import InstructionRegistry
from handoff_monitor.policy_evidence import sign_policy_grant


class InstructionRegistryTests(unittest.TestCase):
    def setUp(self):
        key = Ed25519PrivateKey.generate()
        self.expected = dict(run_id="R", handoff_id="H", contract_id="C",
                             contract_version="1", step_id="B", artifact_id="X",
                             event_type="modified", event_id="E", policy_ref="P")
        self.trust = dict(expected=self.expected,
                          trusted_issuer_keys={("I", "K"): key.public_key().public_bytes(
                              serialization.Encoding.Raw, serialization.PublicFormat.Raw)},
                          issuer_policy_scope={"I": {"P"}},
                          revoked_policy_refs=set(), revoked_issuer_keys=set())
        self.grant = sign_policy_grant(
            private_key=key, issuer_id="I", key_id="K", **self.expected,
            instruction=dict(agent_id="B", operation="remove",
                             parameters={"transform_id": "REMOVE"}, limits={},
                             required=["X"], permitted=[], protected=["Y"]))
        self.registry = InstructionRegistry("R")
        self.gid = self.grant["body"]["grant_id"]

    def test_registration_and_duplicate(self):
        self.assertEqual("REGISTERED", self.registry.register(self.grant, **self.trust)["status"])
        self.assertEqual("INSTRUCTION_ALREADY_REGISTERED",
                         self.registry.register(self.grant, **self.trust)["code"])

    def test_invalid_signature_and_wrong_run(self):
        self.grant["body"]["instruction"]["agent_id"] = "A"
        self.assertEqual("INVALID_POLICY_SIGNATURE",
                         self.registry.register(self.grant, **self.trust)["code"])
        self.assertEqual("INSTRUCTION_REGISTRY_RUN_MISMATCH",
                         InstructionRegistry("OTHER").register(self.grant, **self.trust)["code"])
        self.assertIsNone(self.registry.get(self.gid))

    def test_isolated_snapshots(self):
        self.registry.register(self.grant, **self.trust)
        self.grant["body"]["instruction"]["required"].append("Z")
        snapshot = self.registry.get(self.gid)
        snapshot["grant"]["body"]["instruction"]["required"].append("W")
        self.assertEqual(["X"], self.registry.get(self.gid)["grant"]["body"]["instruction"]["required"])

    def test_forward_only_lifecycle(self):
        self.registry.register(self.grant, **self.trust)
        self.assertEqual(1, len(self.registry.active_for(artifact_id="X")))
        self.assertEqual([], self.registry.active_for(artifact_id="OTHER"))
        for previous, following in (("PENDING", "EXECUTING"), ("EXECUTING", "CLOSED")):
            self.assertEqual("TRANSITIONED", self.registry._transition(
                self.gid, previous=previous, following=following)["status"])
        self.assertEqual([], self.registry.active_for(artifact_id="X"))
        self.assertEqual("CLOSED", self.registry.get(self.gid)["state"])
        self.assertEqual("ALERT", self.registry._transition(
            self.gid, previous="PENDING", following="EXECUTING")["status"])
        self.assertEqual("ALERT", self.registry._transition(
            self.gid, previous="CLOSED", following="PENDING")["status"])

    def test_pending_protection_inventory(self):
        self.registry.register(self.grant, **self.trust)
        self.assertEqual([{"grant_id": self.gid, "step_id": "B",
                           "agent_id": "B", "selectors": ["X", "Y"]}],
                         self.registry.pending_protection(artifact_id="X"))
        self.assertEqual([], self.registry.pending_protection(artifact_id="OTHER"))

    def test_pending_integrity_observes_actual_bytes(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        self.registry.register(self.grant, **self.trust)
        with TemporaryDirectory() as folder:
            before = Path(folder) / "before.txt"
            after = Path(folder) / "after.txt"
            before.write_bytes(b"original")
            after.write_bytes(b"original")
            def check():
                return self.registry.verify_pending_integrity(
                    artifact_id="X", before_path=before, after_path=after)
            self.assertEqual("VERIFIED", check()["status"])
            after.write_bytes(b"modified")
            self.assertEqual("PREMATURE_ARTIFACT_MODIFICATION", check()["code"])
            self.assertEqual("ALERT", check()["status"])
            after.unlink()
            self.assertEqual("ERROR", check()["status"])

    def test_pending_integrity_not_applicable_after_activation(self):
        self.registry.register(self.grant, **self.trust)
        self.registry._transition(self.gid, previous="PENDING", following="EXECUTING")
        self.assertEqual("NOT_APPLICABLE", self.registry.verify_pending_integrity(
            artifact_id="X", before_path=None, after_path=None)["status"])

    def test_activation_cannot_be_reused(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertEqual("REGISTERED", self.registry.register(
            self.grant, **self.trust)["status"])
        plan = dict(run_id="R", contracts=[dict(
            contract_id="C", version="1", from_step="A", to_step="B",
            allowed_lifecycle_events=["modified"], allowed_transforms=["REMOVE"])])
        handoff = dict(run_id="R", handoff_id="H", contract_id="C",
                       contract_version="1", from_step="A", to_step="B")
        action = dict(step_id="B", artifact_id="X", event_type="modified",
                      event_id="E", policy_ref="P", transform_id="REMOVE",
                      instruction=self.grant["body"]["instruction"])
        trust = {key: value for key, value in self.trust.items() if key != "expected"}

        def activate(agent):
            return self.registry.activate(
                self.gid, plan=plan, handoff=handoff, action=action,
                expected_agent_id=agent, **trust)

        self.assertEqual("BLOCK", activate("A")["decision"])
        self.assertEqual("PENDING", self.registry.get(self.gid)["state"])
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(activate, ["B"] * 4))
        self.assertEqual(1, sum(item["decision"] == "ALLOW" for item in outcomes))
        self.assertEqual(3, sum(item["code"] == "INSTRUCTION_NOT_PENDING"
                                for item in outcomes))
        self.assertEqual("EXECUTING", self.registry.get(self.gid)["state"])
        self.assertEqual("BLOCK", activate("B")["decision"])
        self.registry._transition(self.gid, previous="EXECUTING", following="CLOSED")
        self.assertEqual("BLOCK", activate("B")["decision"])
        self.assertEqual("INSTRUCTION_ALREADY_REGISTERED",
                         self.registry.register(self.grant, **self.trust)["code"])

    def test_transformation_captures(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import hashlib
        self.registry.register(self.grant, **self.trust)
        def outcome(stage, data, **overrides):
            body = dict(run_id="R", handoff_id="H", contract_id="C",
                        contract_version="1", artifact_id="X",
                        to_step="B", receiver_id="B", from_step="B", sender_id="B",
                        content_sha256=hashlib.sha256(data).hexdigest(),
                        size_bytes=len(data))
            body.update(overrides)
            return dict(status="VERIFIED", scope="collected_dispatch_and_arrival",
                        checks={stage: {stage: {"body": body}}})
        with TemporaryDirectory() as folder:
            path = Path(folder) / "artifact.txt"
            path.write_bytes(b"original")
            def before(evidence):
                return self.registry.capture_before(
                    self.gid, source_file=path, incoming=evidence)
            self.assertEqual("UNKNOWN", before({})["status"])
            self.assertEqual("ALERT", before(outcome("arrival", b"wrong"))["status"])
            self.assertEqual("ALERT", before(outcome(
                "arrival", b"original", receiver_id="OTHER"))["status"])
            self.assertEqual("CAPTURED", before(outcome("arrival", b"original"))["status"])
            self.assertEqual("ALERT", before(outcome("arrival", b"original"))["status"])
            self.registry._transition(self.gid, previous="PENDING", following="EXECUTING")
            self.assertEqual("UNKNOWN", self.registry.transformation_evidence(self.gid)["status"])
            path.write_bytes(b"changed")
            def after(evidence):
                return self.registry.capture_after(
                    self.gid, result_file=path, outgoing=evidence)
            self.assertEqual("ALERT", after(outcome("dispatch", b"wrong"))["status"])
            self.assertEqual("ALERT", after(outcome(
                "dispatch", b"changed", sender_id="OTHER"))["status"])
            self.assertEqual("CAPTURED", after(outcome("dispatch", b"changed"))["status"])
            self.assertEqual("ALERT", after(outcome("dispatch", b"changed"))["status"])
            path.unlink()
            evidence = self.registry.transformation_evidence(self.gid)
            self.assertEqual("CAPTURED", evidence["status"])
            self.assertEqual(b"original", evidence["before"]["data"])
            self.assertEqual(b"changed", evidence["after"]["data"])
            self.assertEqual(self.grant["body"]["instruction"], evidence["instruction"])
            evidence["instruction"]["required"].clear()
            self.assertEqual(["X"], self.registry.transformation_evidence(
                self.gid)["instruction"]["required"])

    def test_signed_csv_transformation_integration(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        for output, expected_status in (
                (b"Y\n2\n", "PASS_SCOPED"),
                (b"X,Y\n1,2\n", "ALERT"),
                (b"Y\n9\n", "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id="B", operation="remove",
                                   parameters={"transform_id":"REMOVE", "format":"csv"},
                                   limits={}, required=["X"], permitted=[], protected=[])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **self.expected, instruction=instruction)
                registry = InstructionRegistry("R")
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                def observation(stage, data):
                    body = dict(run_id="R", handoff_id="H", contract_id="C",
                                contract_version="1", artifact_id="X",
                                to_step="B", receiver_id="B", from_step="B", sender_id="B",
                                content_sha256=hashlib.sha256(data).hexdigest(),
                                size_bytes=len(data))
                    return dict(status="VERIFIED", scope="collected_dispatch_and_arrival",
                                checks={stage:{stage:{"body":body}}})
                original = b"X,Y\n1,2\n"
                path = Path(folder) / "artifact.csv"
                path.write_bytes(original)
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=path, incoming=observation("arrival", original))["status"])
                plan = dict(run_id="R", contracts=[dict(
                    contract_id="C", version="1", from_step="A", to_step="B",
                    allowed_lifecycle_events=["modified"], allowed_transforms=["REMOVE"])])
                handoff = dict(run_id="R", handoff_id="H", contract_id="C",
                               contract_version="1", from_step="A", to_step="B")
                action = dict(step_id="B", artifact_id="X", event_type="modified",
                              event_id="E", policy_ref="P", transform_id="REMOVE",
                              instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=handoff, action=action, expected_agent_id="B",
                    **{k:v for k,v in trust.items() if k != "expected"})["decision"])
                self.assertEqual("UNKNOWN", registry.verify_transformation(gid)["status"])
                path.write_bytes(output)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=path, outgoing=observation("dispatch", output))["status"])
                path.unlink()
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"])
                self.assertEqual("EXECUTING", registry.get(gid)["state"])

                closure = registry.close_verified(gid)
                if expected_status != "PASS_SCOPED":
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])
                    continue
                self.assertEqual("CLOSED", closure["state"])
                self.assertEqual([], registry.active_for(artifact_id="X"))
                self.assertEqual("BLOCK", registry.authorize_pending(
                    gid, plan=plan, handoff=handoff, action=action,
                    expected_agent_id="B",
                    **{k:v for k,v in trust.items() if k != "expected"})["decision"])
                self.assertNotEqual("VERIFIED", registry.close_verified(gid)["status"])
                incoming = observation("arrival", original)
                outgoing = observation("dispatch", output)
                outgoing["checks"].update(observation("arrival", output)["checks"])
                def boundary():
                    return registry.verify_closed_boundary(
                        artifact_id="X", step_id="B", handoff_id="H",
                        incoming=incoming, outgoing=outgoing)
                self.assertEqual("VERIFIED", boundary()["status"])
                closure["reference"]["content_sha256"] = "invalid"
                self.assertEqual("VERIFIED", boundary()["status"])
                outgoing["checks"]["arrival"]["arrival"]["body"]["size_bytes"] += 1
                self.assertEqual("ALERT", boundary()["status"])

    def test_unverified_instruction_cannot_close(self):
        self.registry.register(self.grant, **self.trust)
        self.assertEqual("ALERT", self.registry.close_verified(self.gid)["status"])
        self.assertEqual("PENDING", self.registry.get(self.gid)["state"])
        self.registry._transition(self.gid, previous="PENDING", following="EXECUTING")
        self.assertEqual("UNKNOWN", self.registry.close_verified(self.gid)["status"])
        self.assertEqual("EXECUTING", self.registry.get(self.gid)["state"])
        self.assertEqual("UNKNOWN", self.registry.closed_reference(
            artifact_id="X", step_id="B", handoff_id="H")["status"])

    def test_capture_preserves_technical_error(self):
        self.registry.register(self.grant, **self.trust)
        error = {"status": "ERROR", "code": "TRANSPORT_READ_ERROR"}
        self.assertEqual(error, self.registry.capture_before(
            self.gid, source_file=None, incoming=error))
        self.assertEqual(error, self.registry.verify_pending_boundary(
            artifact_id="X", incoming=error, outgoing={}))
        self.assertEqual("PENDING", self.registry.get(self.gid)["state"])

    def test_csv_authenticated_transfer_observation(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        with TemporaryDirectory() as folder:
            plan, sent, received, sender_files, receiver_files = (
                prepare_reception_format_case("csv_receiver_missing", folder))
            hid = sent["handoff_id"]
            transfers = {}
            for artifact in sent["artifacts"]:
                aid = artifact["artifact_id"]
                raw = sender_files[aid].read_bytes()
                for manifest in (sent, received):
                    for item in manifest["artifacts"]:
                        if item["artifact_id"] == aid:
                            item["content_sha256"] = hashlib.sha256(raw).hexdigest()
                            item["size_bytes"] = len(raw)
                transfers[(hid, aid)] = (
                    sender_files[aid], lambda buffer: buffer[0] if buffer else None)
            handoffs = [{"sent": sent, "received": received}]
            config = prepare_authenticated_replay(plan, handoffs, transfers, folder)
            result = _verify_collected_transfers(
                plan, handoffs, **config,
                file_evidence={hid: {"sender_files": sender_files,
                                     "receiver_files": receiver_files}})
            self.assertEqual("PASS", result["verdict"], result)
            for aid in sender_files:
                observation = result["transfer_result"]["artifacts"][aid]
                self.assertEqual("VERIFIED", observation["status"])
                self.assertEqual("collected_dispatch_and_arrival", observation["scope"])
                self.assertEqual(hashlib.sha256(sender_files[aid].read_bytes()).hexdigest(),
                                 observation["checks"]["arrival"]["arrival"]["body"]["content_sha256"])

    def test_csv_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        for output, expected_status in (
                (b"Y\n2\n", "PASS_SCOPED"),
                (b"X,Y\n1,2\n", "ALERT"),
                (b"Y\n9\n", "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "csv_receiver_missing", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", b"X,Y\n1,2\n")
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="remove",
                                   parameters={"transform_id": "REMOVE", "format": "csv"},
                                   limits={}, required=["X"], permitted=[], protected=["Y"])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REMOVE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REMOVE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_guarded_csv_execution_with_authenticated_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import (_verify_collected_transfers,
            execute_authorized_transformation, finalize_authorized_transformation)

        for output, expected_status in (
                (b"Y\n2\n", "PASS_SCOPED"),
                (b"X,Y\n1,2\n", "ALERT"),
                (b"Y\n9\n", "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "csv_receiver_missing", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", b"X,Y\n1,2\n")
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="remove",
                                   parameters={"transform_id": "REMOVE", "format": "csv"},
                                   limits={}, required=["X"], permitted=[], protected=["Y"])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REMOVE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REMOVE", instruction=instruction)
                calls = []
                def execute(data):
                    calls.append(data)
                    return output
                kwargs = dict(instruction_registry=registry, grant_id=gid,
                              source_file=before, incoming=incoming, plan=plan,
                              handoff=sent, action=action, execute=execute,
                              **{k: v for k, v in trust.items() if k != "expected"})
                denied = execute_authorized_transformation(
                    expected_agent_id="UNAUTHORIZED", **kwargs)
                self.assertEqual("BLOCK", denied["decision"])
                self.assertEqual([], calls)
                executed = execute_authorized_transformation(
                    expected_agent_id=instruction["agent_id"], **kwargs)
                self.assertEqual("EXECUTED_UNVERIFIED", executed["status"], executed)
                self.assertEqual([b"X,Y\n1,2\n"], calls)
                replay = execute_authorized_transformation(
                    expected_agent_id=instruction["agent_id"], **kwargs)
                self.assertEqual("BLOCK", replay["decision"])
                self.assertEqual(1, len(calls))
                _, _, after, outgoing = collect(root / "outgoing", executed["output"], outgoing=True)
                closure = finalize_authorized_transformation(
                    instruction_registry=registry, grant_id=gid,
                    result_file=after, outgoing=outgoing)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"], closure)
                else:
                    self.assertEqual("ALERT", closure["status"], closure)
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_authenticated_multistep_transformation_reference(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import (_verify_collected_transfers,
            execute_authorized_transformation, finalize_authorized_transformation)

        for output, expected_status in (
                (b"Y\n2\n", "PASS_SCOPED"),
                (b"X,Y\n1,2\n", "ALERT"),
                (b"Y\n9\n", "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False, downstream=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "csv_receiver_missing", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    if downstream:
                        plan["steps"] = ["C", "D"]
                        plan["contracts"][0].update(from_step="C", to_step="D")
                        for manifest in (sent, received):
                            manifest.update(from_step="C", to_step="D")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", b"X,Y\n1,2\n")
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="remove",
                                   parameters={"transform_id": "REMOVE", "format": "csv"},
                                   limits={}, required=["X"], permitted=[], protected=["Y"])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REMOVE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REMOVE", instruction=instruction)
                calls = []
                def execute(data):
                    calls.append(data)
                    return output
                kwargs = dict(instruction_registry=registry, grant_id=gid,
                              source_file=before, incoming=incoming, plan=plan,
                              handoff=sent, action=action, execute=execute,
                              **{k: v for k, v in trust.items() if k != "expected"})
                denied = execute_authorized_transformation(
                    expected_agent_id="UNAUTHORIZED", **kwargs)
                self.assertEqual("BLOCK", denied["decision"])
                self.assertEqual([], calls)
                executed = execute_authorized_transformation(
                    expected_agent_id=instruction["agent_id"], **kwargs)
                self.assertEqual("EXECUTED_UNVERIFIED", executed["status"], executed)
                self.assertEqual([b"X,Y\n1,2\n"], calls)
                replay = execute_authorized_transformation(
                    expected_agent_id=instruction["agent_id"], **kwargs)
                self.assertEqual("BLOCK", replay["decision"])
                self.assertEqual(1, len(calls))
                _, _, after, outgoing = collect(root / "outgoing", executed["output"], outgoing=True)
                closure = finalize_authorized_transformation(
                    instruction_registry=registry, grant_id=gid,
                    result_file=after, outgoing=outgoing)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"], closure)
                    reference = closure["reference"]
                    self.assertEqual(hashlib.sha256(output).hexdigest(),
                                     reference["content_sha256"])
                    self.assertEqual(len(output), reference["size_bytes"])
                    _, _, _, downstream = collect(root / "downstream", output,
                                                  downstream=True)
                    arrival = downstream["checks"]["arrival"]["arrival"]["body"]
                    self.assertEqual(reference["content_sha256"], arrival["content_sha256"])
                    self.assertEqual(reference["size_bytes"], arrival["size_bytes"])
                    self.assertEqual("D", arrival["receiver_id"])
                    self.assertEqual("CLOSED", registry.get(gid)["state"])
                else:
                    self.assertEqual("ALERT", closure["status"], closure)
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_json_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        for output, expected_status in (
                (b'{"Y":2}', "PASS_SCOPED"),
                (b'{"X":1,"Y":2}', "ALERT"),
                (b'{"Y":9}', "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "json_receiver_missing", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", b'{"X":1,"Y":2}')
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="remove",
                                   parameters={"transform_id": "REMOVE", "format": "json"},
                                   limits={}, required=["/X"], permitted=[], protected=["/Y"])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REMOVE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REMOVE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_txt_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        for output, expected_status in (
                (b"first\nthird\n", "PASS_SCOPED"),
                (b"first\nsecond\nthird\n", "ALERT"),
                (b"first\nchanged\n", "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "text_receiver_unavailable", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", b"first\nsecond\nthird\n")
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="remove",
                                   parameters={"transform_id": "REMOVE", "format": "txt"},
                                   limits={}, required=["line:2"], permitted=[], protected=["line:3"])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REMOVE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REMOVE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_png_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        from test_png_transform_integrity import png

        for output, expected_status in (
                (png([1]+[0]*26), "PASS_SCOPED"),
                (png([0]*27), "ALERT"),
                (png([1,0,0,0,1,0]+[0]*21), "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "png_receiver_unavailable", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", png([0]*27))
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="replace",
                                   parameters={"transform_id": "REPLACE", "format": "png", "replacements": {"pixel:0:0": [1,0,0]}},
                                   limits={}, required=["pixel:0:0"], permitted=[], protected=["pixel:1:0"])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REPLACE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REPLACE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_wav_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        from test_wav_transform_integrity import wav

        for output, expected_status in (
                (wav([-5,10,-20]), "PASS_SCOPED"),
                (wav([0,10,-20]), "ALERT"),
                (wav([-5,11,-20]), "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "wav_receiver_unavailable", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", wav([0,10,-20]))
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="replace",
                                   parameters={"transform_id": "REPLACE", "format": "wav", "replacements": {"sample:0:0": -5}},
                                   limits={}, required=["sample:0:0"], permitted=[], protected=["sample:1:0"])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REPLACE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REPLACE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_sqlite_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        from test_sqlite_transform_integrity import database, A, B

        for output, expected_status in (
                (database([(2,"b"),(3,"c")]), "PASS_SCOPED"),
                (database([(1,"a"),(2,"b"),(3,"c")]), "ALERT"),
                (database([(2,"changed"),(3,"c")]), "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "sqlite_receiver_missing", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", database([(1,"a"),(2,"b"),(3,"c")]))
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="remove",
                                   parameters={"transform_id": "REMOVE", "format": "sqlite"},
                                   limits={}, required=[A], permitted=[], protected=[B])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REMOVE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REMOVE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_xlsx_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        import io
        import zipfile
        from test_xlsx_transform_integrity import workbook as cell_fixture, A, B
        from test_lot4_xlsx_sheets import build_xlsx

        def workbook(**kwargs):
            # Preserve the valid workbook package and replace only its worksheet.
            with zipfile.ZipFile(io.BytesIO(cell_fixture(**kwargs))) as cells:
                sheet = cells.read("xl/worksheets/sheet1.xml")
            output = io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(build_xlsx())) as source:
                with zipfile.ZipFile(output, "w") as target:
                    for member in source.namelist():
                        target.writestr(member, sheet if member ==
                                        "xl/worksheets/sheet1.xml" else source.read(member))
            return output.getvalue()

        for output, expected_status in (
                (workbook(a="4"), "PASS_SCOPED"),
                (workbook(), "ALERT"),
                (workbook(a="4", b="6"), "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "xlsx_receiver_unavailable", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    self.assertIn("transfer_result", result, result)
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", workbook())
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="replace",
                                   parameters={"transform_id": "REPLACE", "format": "xlsx", "replacements": {A: ["n","4"]}},
                                   limits={}, required=[A], permitted=[], protected=[B])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REPLACE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REPLACE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_docx_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        from test_lot4_docx_paragraphs import build_docx
        A = "body:0/run:0/text:0"
        B = "body:1/run:0/text:0"

        for output, expected_status in (
                (build_docx(["new", "Protected middle", "End"]), "PASS_SCOPED"),
                (build_docx(["old", "Protected middle", "End"]), "ALERT"),
                (build_docx(["new", "changed", "End"]), "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "docx_receiver_unavailable", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    self.assertIn("transfer_result", result, result)
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", build_docx(["old", "Protected middle", "End"]))
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="replace",
                                   parameters={"transform_id": "REPLACE", "format": "docx", "replacements": {A: "new"}},
                                   limits={}, required=[A], permitted=[], protected=[B])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REPLACE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REPLACE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])

    def test_pdf_signed_instruction_with_collected_captures(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.compare_lot4_enriched_unknowns import (
            prepare_authenticated_replay, prepare_reception_format_case)
        from handoff_monitor import _verify_collected_transfers

        from test_pdf_transform_integrity import pdf, A, B, NEW, OTHER, digest

        for output, expected_status in (
                (pdf(a=NEW), "PASS_SCOPED"),
                (pdf(), "ALERT"),
                (pdf(a=NEW, b=OTHER), "ALERT")):
            with self.subTest(output=output), TemporaryDirectory() as folder:
                root = Path(folder)

                def collect(directory, raw, outgoing=False):
                    directory.mkdir()
                    plan, sent, received, files, _ = prepare_reception_format_case(
                        "pdf_receiver_missing", directory)
                    if outgoing:
                        plan["steps"] = ["B", "C"]
                        plan["contracts"][0].update(from_step="B", to_step="C")
                        for manifest in (sent, received):
                            manifest.update(from_step="B", to_step="C")
                    aid = sent["artifacts"][0]["artifact_id"]
                    hid = sent["handoff_id"]
                    files[aid].write_bytes(raw)
                    for manifest in (sent, received):
                        artifact = manifest["artifacts"][0]
                        artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                        size_bytes=len(raw), checks={"exact_bytes": True})
                    hops = [{"sent": sent, "received": received}]
                    config = prepare_authenticated_replay(
                        plan, hops, {(hid, aid): (files[aid], lambda buffer: buffer[0])},
                        directory)
                    result = _verify_collected_transfers(
                        plan, hops, **config,
                        file_evidence={hid: {"sender_files": files}})
                    self.assertIn("transfer_result", result, result)
                    observation = result["transfer_result"]["artifacts"][aid]
                    self.assertEqual("VERIFIED", observation["status"], result)
                    return plan, sent, files[aid], observation

                plan, sent, before, incoming = collect(root / "incoming", pdf())
                expected = dict(self.expected, **{k: sent[k] for k in (
                    "run_id", "handoff_id", "contract_id", "contract_version")},
                    artifact_id=sent["artifacts"][0]["artifact_id"], step_id=sent["to_step"])
                key = Ed25519PrivateKey.generate()
                trust = dict(self.trust, expected=expected, trusted_issuer_keys={
                    ("I", "K"): key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw)})
                instruction = dict(agent_id=sent["to_step"], operation="replace",
                                   parameters={"transform_id": "REPLACE", "format": "pdf", "replacements": {A: digest(NEW)}},
                                   limits={}, required=[A], permitted=[], protected=[B])
                grant = sign_policy_grant(private_key=key, issuer_id="I", key_id="K",
                                          **expected, instruction=instruction)
                registry = InstructionRegistry(expected["run_id"])
                gid = grant["body"]["grant_id"]
                self.assertEqual("REGISTERED", registry.register(grant, **trust)["status"])
                self.assertEqual("CAPTURED", registry.capture_before(
                    gid, source_file=before, incoming=incoming)["status"])
                plan["contracts"][0].update(allowed_lifecycle_events=["modified"],
                                            allowed_transforms=["REPLACE"])
                action = {k: expected[k] for k in (
                    "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
                action.update(transform_id="REPLACE", instruction=instruction)
                self.assertEqual("ALLOW", registry.activate(
                    gid, plan=plan, handoff=sent, action=action,
                    expected_agent_id=instruction["agent_id"],
                    **{k: v for k, v in trust.items() if k != "expected"})["decision"])
                _, _, after, outgoing = collect(root / "outgoing", output, outgoing=True)
                self.assertEqual("CAPTURED", registry.capture_after(
                    gid, result_file=after, outgoing=outgoing)["status"])
                result = registry.verify_transformation(gid)
                self.assertEqual(expected_status, result["status"], result)
                closure = registry.close_verified(gid)
                if expected_status == "PASS_SCOPED":
                    self.assertEqual("CLOSED", closure["state"])
                else:
                    self.assertEqual("ALERT", closure["status"])
                    self.assertEqual("EXECUTING", registry.get(gid)["state"])
