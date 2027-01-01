"""Group 2: execute every historic policy/transform UNKNOWN, grouped by cause.

These fixtures deliberately contain no independently authenticated policy
issuer or transformation evidence. Keep the baseline stable; separate opt-in
trusted evidence scenarios are required for any claimed resolution.
"""
import unittest

from test_lot4_adversarial_replacements import replacement_baseline, compare as compare_replacement
from test_lot4_adversarial_lifecycle import ABSTENTIONS as LIFECYCLE, compare_lifecycle
from test_lot4_policy_grants import GRANT_ABSTENTIONS, compare_grant
from test_lot4_version_transitions import ABSTENTIONS as VERSION, compare_version
from test_lot4_transform_policy import (
    SINGLE_ABSTENTIONS, JOURNEY_ABSTENTIONS, compare_transform,
)

GROUPS = {
    "policy_authority_unverified": (
        ("permitted_replacement_untrusted_grant",
         lambda: compare_replacement(*replacement_baseline())),
        *((name, lambda n=name: compare_lifecycle(n))
          for name in LIFECYCLE),
        *((name, lambda n=name: compare_grant(n))
          for name, _, _ in GRANT_ABSTENTIONS),
    ),
    "change_execution_unverified": (
        *((name, lambda n=name: compare_version(n)) for name in VERSION),
        *((name, lambda n=name: compare_transform(n))
          for name in SINGLE_ABSTENTIONS + JOURNEY_ABSTENTIONS
          if "legacy_" not in name),
    ),
    "transform_identifier_missing": (
        *((name, lambda n=name: compare_transform(n))
          for name in SINGLE_ABSTENTIONS + JOURNEY_ABSTENTIONS
          if "legacy_" in name),
    ),
}


def audit_group2():
    return [
        {"group": group, "case": name,
         "verdict": run()["verdict"]}
        for group, entries in GROUPS.items() for name, run in entries
    ]


def replay_authority_cases():
    """Enrich each historical authority case with a synthetic trusted issuer.

    Report authorization separately from the end-to-end verdict.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from handoff_monitor.policy_evidence import sign_policy_grant
    from handoff_monitor.policy_handoff import compare_handoff_with_policy_validated
    from test_lot4_adversarial_lifecycle import lifecycle_case

    from test_lot4_adversarial_replacements import GRANTS

    cases = [("permitted_replacement_untrusted_grant", replacement_baseline(),
              {"policy_grants": GRANTS})]
    cases.extend((name, lifecycle_case(name), {}) for name in LIFECYCLE)
    cases.extend((name, lifecycle_case(baseline), {"policy_grants": grants})
                 for name, baseline, grants in GRANT_ABSTENTIONS)
    rows = []
    for name, (plan, sent, received), historical_options in cases:
        key = Ed25519PrivateKey.generate()
        approvals, scope = {}, set()
        for role, manifest in (("sent", sent), ("received", received)):
            for event in manifest.get("lifecycle_events", []):
                scope.add(event["policy_ref"])
                approvals[(role, event["event_id"])] = sign_policy_grant(
                    private_key=key, issuer_id="ISSUER", key_id="KEY",
                    **{k: manifest[k] for k in ("run_id", "handoff_id",
                                                "contract_id", "contract_version")},
                    **{k: event[k] for k in ("policy_ref", "step_id", "artifact_id",
                                            "event_type", "event_id")})
        if name == "declared_rejection_untrusted":
            import hashlib
            from pathlib import Path
            from tempfile import TemporaryDirectory
            from handoff_monitor import _verify_collected_transfers
            from scripts.compare_lot4_enriched_unknowns import prepare_authenticated_replay
            from test_png_transform_integrity import png

            raw = png([0] * 27)
            reason = received["lifecycle_events"][0]["reason"]
            aid = received["lifecycle_events"][0]["artifact_id"]
            hid = sent["handoff_id"]
            with TemporaryDirectory() as folder:
                files = {}
                for role, manifest in (("sent", sent), ("received", received)):
                    artifact = next(a for a in manifest["artifacts"] if a["artifact_id"] == aid)
                    artifact.update(content_sha256=hashlib.sha256(raw).hexdigest(),
                                    size_bytes=len(raw))
                    path = Path(folder) / (role + ".png")
                    path.write_bytes(raw)
                    files[role] = {aid: path}
                hops = [{"sent": sent, "received": received}]
                config = prepare_authenticated_replay(
                    plan, hops, {(hid, aid): (files["sent"][aid],
                                              lambda buffer: buffer[0])}, folder,
                    rejection_callbacks={(hid, aid): lambda data: {
                        "rejected": data == raw, "reason": reason}})
                result = _verify_collected_transfers(
                    plan, hops, **config,
                    file_evidence={hid: {"sender_files": files["sent"],
                                         "receiver_files": files["received"]}},
                    policy_approvals=approvals,
                    trusted_issuer_keys={("ISSUER", "KEY"): key.public_key().public_bytes(
                        Encoding.Raw, PublicFormat.Raw)},
                    issuer_policy_scope={"ISSUER": scope},
                    revoked_policy_refs=set(), revoked_issuer_keys=set())
            outcome = result["transfer_result"]["artifacts"][aid]
            if (result["verdict"] != "ALERT" or outcome["code"] != "ARTIFACT_REJECTED"
                    or outcome["checks"]["arrival"]["status"] != "VERIFIED"
                    or outcome.get("reported_rejection_reason") != reason):
                raise AssertionError(result)
            rows.append({"case": name, "verdict": result["verdict"],
                         "policy_status": result["policy_status"],
                         "policy_results": result["policy_results"],
                         "findings": result.get("findings", []),
                         "transfer_outcome": outcome,
                         "added_evidence": ["signed_authority", "signed_arrival",
                                            "signed_post_arrival_rejection"]})
            continue
        # The replacement replay now supplies both independently materialized
        # files to the existing comparator. File paths alone do not establish
        # authenticated replacement custody.
        if name == "permitted_replacement_untrusted_grant":
            from tempfile import TemporaryDirectory
            with TemporaryDirectory() as folder:
                plan, sent, received, files = prepare_replacement_byte_evidence(folder)
                result = compare_handoff_with_policy_validated(
                    plan, sent, received, policy_approvals=approvals,
                    trusted_issuer_keys={("ISSUER", "KEY"): key.public_key().public_bytes(
                        Encoding.Raw, PublicFormat.Raw)},
                    issuer_policy_scope={"ISSUER": scope},
                    revoked_policy_refs=set(), revoked_issuer_keys=set(),
                    sender_files=files["sent"], receiver_files=files["received"],
                    **historical_options)
            rows.append({"case": name, "verdict": result["verdict"],
                         "policy_status": result["policy_status"],
                         "policy_results": result["policy_results"],
                         "findings": result.get("findings", []),
                         "added_evidence": ["signed_authority", "distinct_local_before_after_bytes"]})
            continue
        result = compare_handoff_with_policy_validated(
            plan, sent, received, policy_approvals=approvals,
            trusted_issuer_keys={("ISSUER", "KEY"): key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw)},
            issuer_policy_scope={"ISSUER": scope},
            revoked_policy_refs=set(), revoked_issuer_keys=set(),
            **historical_options)
        rows.append({"case": name, "verdict": result["verdict"],
                     "policy_status": result["policy_status"],
                     "policy_results": result["policy_results"],
                     "findings": result.get("findings", [])})
    return rows


def prepare_replacement_byte_evidence(folder):
    """Materialize distinct old/new PNG artifacts for the replacement replay."""
    import hashlib
    from pathlib import Path
    from test_png_transform_integrity import png
    plan, sent, received = replacement_baseline()
    files = {}
    for role, manifest, raw in (
            ("sent", sent, png([0] * 27)),
            ("received", received, png([1] + [0] * 26))):
        artifact = manifest["artifacts"][0]
        path = Path(folder) / (role + "-replacement.png")
        path.write_bytes(raw)
        artifact["content_sha256"] = hashlib.sha256(raw).hexdigest()
        artifact["size_bytes"] = len(raw)
        artifact["observation"]["access"] = "verified"
        artifact["checks"] = {"exact_bytes": True}
        files[role] = {artifact["artifact_id"]: path}
    return plan, sent, received, files


class Group2UnknownAudit(unittest.TestCase):
    def test_replacement_replay_materializes_distinct_bytes(self):
        import hashlib
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            plan, sent, received, files = prepare_replacement_byte_evidence(folder)
            old, new = sent["artifacts"][0], received["artifacts"][0]
            self.assertEqual(old["artifact_id"], new["replaces_artifact_id"])
            self.assertNotEqual(old["artifact_id"], new["artifact_id"])
            self.assertNotEqual(old["content_sha256"], new["content_sha256"])
            for role, artifact in (("sent", old), ("received", new)):
                raw = files[role][artifact["artifact_id"]].read_bytes()
                self.assertEqual(artifact["content_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(artifact["size_bytes"], len(raw))

    def test_all_eleven_historical_cases_have_named_root_causes(self):
        rows = audit_group2()
        self.assertEqual(11, len(rows))
        self.assertEqual(11, len({row["case"] for row in rows}))
        self.assertEqual(
            {"policy_authority_unverified": 6,
             "change_execution_unverified": 3,
             "transform_identifier_missing": 2},
            {group: len(entries) for group, entries in GROUPS.items()})

    def test_enriched_authority_replay_preserves_scope(self):
        rows = replay_authority_cases()
        self.assertEqual({name for name, _ in GROUPS["policy_authority_unverified"]},
                         {row["case"] for row in rows})
        for row in rows:
            with self.subTest(case=row["case"]):
                # A signed event grant alone cannot establish a modification
                # whose historical declaration has no transform identifier.
                if row["case"] in ("declared_modification_untrusted",
                                   "modification_matching_untrusted_grant"):
                    self.assertEqual("UNKNOWN", row["policy_status"], row)
                    self.assertEqual({"TRANSFORM_EVIDENCE_MISSING"},
                                     {r["code"] for r in row["policy_results"].values()})
                else:
                    self.assertEqual("VERIFIED_POLICY_AUTHORIZATIONS",
                                     row["policy_status"], row)
                self.assertEqual("ALERT" if row["case"] == "declared_rejection_untrusted"
                                 else "UNKNOWN", row["verdict"], row)

    def test_original_untrusted_claims_do_not_become_pass(self):
        rows = audit_group2()
        self.assertTrue(all(row["verdict"] == "UNKNOWN" for row in rows), rows)



def prepare_authenticated_version_change(folder, *, case="declared_version_change_untrusted"):
    """Enrich only the synthetic replay, never the historical fixture."""
    import hashlib
    from pathlib import Path
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from handoff_monitor.policy_evidence import sign_policy_grant
    from test_lot4_version_transitions import version_case
    from test_png_transform_integrity import png

    if case == "matching_transform_untrusted":
        import copy
        from test_lot4_transform_policy import single_case
        plan, sent, received = single_case(case)
        event = received["lifecycle_events"][0]
        plan["steps"].append("C")
        contract = copy.deepcopy(plan["contracts"][0])
        contract.update(contract_id="C-B-C", from_step="B", to_step="C")
        aid = event["artifact_id"]
        parent = sent["artifacts"][0]["artifact_version_id"]
        version = parent + "-REPLAY-NEXT"
        contract["accepted_versions"][aid].append(version)
        plan["contracts"].append(contract)
        outgoing = {"sent": copy.deepcopy(sent), "received": copy.deepcopy(received)}
        for role, manifest in outgoing.items():
            manifest.update(handoff_id="H-B-C", contract_id="C-B-C",
                            from_step="B", to_step="C", event_id="E-REPLAY-" + role.upper(),
                            lifecycle_events=[])
            manifest["artifacts"][0].update(artifact_version_id=version,
                                             parent_version_ids=[parent])
        outgoing["sent"]["lifecycle_events"] = [dict(event, artifact_version_id=version)]
        hops = [{"sent": sent, "received": received}, outgoing]
    elif case == "declared_version_change_untrusted":
        plan, hops = version_case(case)
    elif case == "matching_interhop_transform_untrusted":
        from test_lot4_transform_policy import interhop_case
        plan, hops = interhop_case(case)
    else:
        raise ValueError(case)
    event = hops[1]["sent"]["lifecycle_events"][0]
    transform_id = event.get("transform_id", "REPLAY-PNG-REPLACE")
    event["transform_id"] = transform_id
    for contract in plan["contracts"]:
        if "modified" not in contract["allowed_lifecycle_events"]:
            contract["allowed_lifecycle_events"].append("modified")
        if transform_id not in contract.setdefault("allowed_transforms", []):
            contract["allowed_transforms"].append(transform_id)
    before, after = png([0]*27), png([1]+[0]*26)
    paths = {}
    for index, raw in enumerate((before, after)):
        path = Path(folder) / ("version-" + str(index+1) + ".png")
        path.write_bytes(raw)
        paths[hops[index]["sent"]["handoff_id"]] = path
        for role in ("sent", "received"):
            hops[index][role]["artifacts"][0].update(
                content_sha256=hashlib.sha256(raw).hexdigest(),
                size_bytes=len(raw), checks={"exact_bytes": True})
    incoming = hops[0]["sent"]
    expected = {k: incoming[k] for k in (
        "run_id", "handoff_id", "contract_id", "contract_version")}
    expected.update({k: event[k] for k in (
        "step_id", "artifact_id", "event_type", "event_id", "policy_ref")})
    instruction = dict(agent_id=event["step_id"], operation="replace",
                       parameters={"transform_id": transform_id, "format": "png",
                                   "replacements": {"pixel:0:0": [1,0,0]}},
                       limits={}, required=["pixel:0:0"], permitted=[],
                       protected=["pixel:1:0"])
    key = Ed25519PrivateKey.generate()
    grant = sign_policy_grant(private_key=key, issuer_id="REPLAY-ISSUER",
                              key_id="REPLAY-KEY", **expected, instruction=instruction)
    trust = dict(expected=expected, trusted_issuer_keys={
        ("REPLAY-ISSUER", "REPLAY-KEY"): key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)},
        issuer_policy_scope={"REPLAY-ISSUER": {event["policy_ref"]}},
        revoked_policy_refs=set(), revoked_issuer_keys=set())
    return dict(plan=plan, hops=hops, paths=paths, grant=grant,
                trust=trust, instruction=instruction,
                added_evidence=(["synthetic_transform_id"] if case == "declared_version_change_untrusted"
                                else ["synthetic_outgoing_handoff"] if case == "matching_transform_untrusted"
                                else []) +
                               ["signed_instruction", "synthetic_png_before_after"])



def replay_authenticated_modification(case, folder):
    """Execute at B after authenticated arrival, then independently verify C."""
    from pathlib import Path
    from handoff_monitor import (InstructionRegistry, _verify_collected_transfers,
                                 execute_authorized_transformation)
    from scripts.compare_lot4_enriched_unknowns import prepare_authenticated_replay
    from test_png_transform_integrity import png
    replay = prepare_authenticated_version_change(folder, case=case)
    plan, hops = replay["plan"], replay["hops"]
    incoming, outgoing = (hop["sent"] for hop in hops)
    first_id, second_id = incoming["handoff_id"], outgoing["handoff_id"]
    expected = replay["trust"]["expected"]
    trust = {k: v for k, v in replay["trust"].items() if k != "expected"}
    aid = expected["artifact_id"]
    registry = InstructionRegistry(plan["run_id"])
    grant = replay["grant"]
    gid = grant["body"]["grant_id"]
    registered = registry.register(grant, **replay["trust"])
    if registered["status"] != "REGISTERED":
        raise AssertionError(registered)
    action = {k: expected[k] for k in (
        "step_id", "artifact_id", "event_type", "event_id", "policy_ref")}
    action.update(transform_id=replay["instruction"]["parameters"]["transform_id"],
                  instruction=replay["instruction"])
    source = replay["paths"][first_id]
    b_path, c_path = Path(folder)/"arrival-b.png", Path(folder)/"arrival-c.png"
    def receive_b(buffer):
        b_path.write_bytes(buffer[0])
        return b_path.read_bytes()
    def receive_c(buffer):
        c_path.write_bytes(buffer[0])
        return c_path.read_bytes()
    transfers = {(first_id, aid): (source, receive_b),
                 (second_id, aid): (b_path, receive_c)}
    evidence = {first_id: {"sender_files": {aid: source}},
                second_id: {"sender_files": {aid: b_path}}}
    execution = []
    def after_handoff(hop, sources, transport_registry, senders, receivers):
        if hop["sent"]["handoff_id"] != first_id:
            return
        prefix = _verify_collected_transfers(
            dict(plan, steps=plan["steps"][:2], contracts=plan["contracts"][:1]),
            hops[:1], sources=sources, registry=transport_registry,
            sender_ids_by_handoff=senders, receiver_ids_by_handoff=receivers,
            file_evidence={first_id: evidence[first_id]})
        observation = prefix["transfer_result"]["artifacts"][aid]
        def execute(raw):
            if raw != png([0]*27):
                raise ValueError("Unexpected input bytes")
            return png([1]+[0]*26)
        result = execute_authorized_transformation(
            instruction_registry=registry, grant_id=gid, source_file=b_path,
            incoming=observation, plan=plan, handoff=incoming, action=action,
            execute=execute, expected_agent_id="B", **trust)
        execution.append(result["status"])
        if result["status"] != "EXECUTED_UNVERIFIED":
            raise AssertionError(result)
        b_path.write_bytes(result["output"])
    config = prepare_authenticated_replay(plan, hops, transfers, folder,
                                          after_handoff=after_handoff)
    result = _verify_collected_transfers(plan, hops, **config,
        file_evidence=evidence, instruction_registry=registry)
    return dict(case=case, verdict=result["verdict"],
                findings=result.get("findings", []),
                edge_diagnostics=[
                    {"verdict": edge["verdict"],
                     "findings": [issue for issue in edge.get("findings", [])
                                  if issue.get("verdict") != "PASS"],
                     "statuses": {key: value for key, value in edge.items()
                                  if key.endswith("_status")}}
                    for edge in result.get("handoffs", [])],
                transfer_status=result.get("transfer_journey_status"),
                continuity_status=result.get("transfer_continuity_status"),
                execution=execution, registry_state=registry.get(gid)["state"],
                references=result.get("validated_transformation_references", []),
                closure_results=result.get("instruction_closure_results", []),
                added_evidence=replay["added_evidence"])



def replay_missing_transform_identifiers():
    """Keep missing identifiers missing; never infer an authorized operation."""
    from test_lot4_transform_policy import single_case, interhop_case
    from handoff_monitor.policy_handoff import compare_handoff_with_policy_validated
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from handoff_monitor.policy_evidence import sign_policy_grant
    from handoff_monitor import compare_journey_validated
    rows = []
    for case in ("legacy_transform_without_identifier",
                 "legacy_interhop_transform_without_identifier"):
        if case == "legacy_transform_without_identifier":
            plan, sent, received = single_case(case)
            hops = [{"sent": sent, "received": received}]
            role = "received"
        else:
            plan, hops = interhop_case(case)
            role = "sent"
        hop = hops[-1]
        manifest = hop[role]
        event = manifest["lifecycle_events"][0]
        if "transform_id" in event:
            raise AssertionError("Historical identifier must remain absent")
        key = Ed25519PrivateKey.generate()
        grant = sign_policy_grant(private_key=key, issuer_id="REPLAY-ISSUER",
            key_id="REPLAY-KEY", **{k: manifest[k] for k in (
                "run_id", "handoff_id", "contract_id", "contract_version")},
            **{k: event[k] for k in (
                "step_id", "artifact_id", "event_type", "event_id", "policy_ref")})
        result = compare_handoff_with_policy_validated(
            plan, hop["sent"], hop["received"],
            policy_approvals={(role, event["event_id"]): grant},
            trusted_issuer_keys={("REPLAY-ISSUER", "REPLAY-KEY"):
                key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)},
            issuer_policy_scope={"REPLAY-ISSUER": {event["policy_ref"]}},
            revoked_policy_refs=set(), revoked_issuer_keys=set())
        journey = compare_journey_validated(plan, hops) if len(hops) > 1 else result
        rows.append(dict(case=case, verdict=journey["verdict"],
                         policy_status=result["policy_status"],
                         policy_results=result["policy_results"],
                         findings=journey.get("findings", []),
                         added_evidence=["signed_authority_only"],
                         transform_identifier_present=False))
    return rows


class AuthenticatedVersionPreparationTests(unittest.TestCase):
    def test_version_change_preparation(self):
        from tempfile import TemporaryDirectory
        from handoff_monitor.instruction_registry import InstructionRegistry
        from test_lot4_version_transitions import version_case
        with TemporaryDirectory() as folder:
            replay = prepare_authenticated_version_change(folder)
            registry = InstructionRegistry(replay["plan"]["run_id"])
            self.assertEqual("REGISTERED", registry.register(
                replay["grant"], **replay["trust"])["status"])
            self.assertEqual(2, len(replay["paths"]))
            self.assertNotEqual(*[p.read_bytes() for p in replay["paths"].values()])
            _, original = version_case("declared_version_change_untrusted")
            self.assertNotIn("transform_id", original[1]["sent"]["lifecycle_events"][0])


    def test_matching_transform_preparation(self):
        from tempfile import TemporaryDirectory
        from handoff_monitor.instruction_registry import InstructionRegistry
        with TemporaryDirectory() as folder:
            replay = prepare_authenticated_version_change(
                folder, case="matching_transform_untrusted")
            self.assertEqual("TRANSFORM-APPROVED",
                             replay["instruction"]["parameters"]["transform_id"])
            self.assertEqual("TRANSFORM-APPROVED",
                             replay["hops"][0]["received"]["lifecycle_events"][0]["transform_id"])
            self.assertEqual("REGISTERED", InstructionRegistry(
                replay["plan"]["run_id"]).register(replay["grant"], **replay["trust"])["status"])
            self.assertEqual(["A", "B", "C"], replay["plan"]["steps"])


    def test_matching_interhop_transform_preparation(self):
        from tempfile import TemporaryDirectory
        from handoff_monitor.instruction_registry import InstructionRegistry
        from test_lot4_transform_policy import interhop_case
        with TemporaryDirectory() as folder:
            replay = prepare_authenticated_version_change(
                folder, case="matching_interhop_transform_untrusted")
            _, original = interhop_case("matching_interhop_transform_untrusted")
            event = replay["hops"][1]["sent"]["lifecycle_events"][0]
            self.assertEqual(original[1]["sent"]["lifecycle_events"][0], event)
            self.assertEqual("TRANSFORM-APPROVED",
                             replay["instruction"]["parameters"]["transform_id"])
            self.assertEqual("B", replay["instruction"]["agent_id"])
            self.assertEqual("REGISTERED", InstructionRegistry(
                replay["plan"]["run_id"]).register(replay["grant"], **replay["trust"])["status"])
            self.assertEqual(["A", "B", "C"], replay["plan"]["steps"])
            self.assertNotIn("synthetic_transform_id", replay["added_evidence"])

    def test_authenticated_modification_replays(self):
        from tempfile import TemporaryDirectory
        for case in ("declared_version_change_untrusted", "matching_transform_untrusted",
                     "matching_interhop_transform_untrusted"):
            with self.subTest(case=case), TemporaryDirectory() as folder:
                row = replay_authenticated_modification(case, folder)
                self.assertEqual(["EXECUTED_UNVERIFIED"], row["execution"])
                self.assertEqual("CLOSED", row["registry_state"], row)
                self.assertEqual(1, len(row["references"]), row)
                self.assertEqual("PASS", row["verdict"], row)
                self.assertFalse(any(issue.get("verdict") in ("UNKNOWN", "ALERT")
                                     for issue in row["findings"]), row)

    def test_missing_transform_identifiers_remain_unverified(self):
        rows = replay_missing_transform_identifiers()
        self.assertEqual(2, len(rows))
        for row in rows:
            with self.subTest(case=row["case"]):
                self.assertFalse(row["transform_identifier_present"])
                self.assertEqual("UNKNOWN", row["verdict"], row)
                self.assertEqual("UNKNOWN", row["policy_status"], row)
                self.assertIn("TRANSFORM_EVIDENCE_MISSING",
                              {item["code"] for item in row["policy_results"].values()})

if __name__ == "__main__":
    unittest.main()
