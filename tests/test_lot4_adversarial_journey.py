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
        from handoff_monitor import verify_collected_transfers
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
                config = prepare_authenticated_replay(plan, hops, transfers, folder)
                result = verify_collected_transfers(plan, hops, **config,
                                                    file_evidence=evidence)
                self.assertEqual("ALERT" if altered else "PASS", result["verdict"], result)
                if not altered:
                    self.assertEqual(2, len(result["transfer_continuity_results"]))
                    self.assertTrue(all(x["status"] == "VERIFIED"
                                        for x in result["transfer_continuity_results"]))


if __name__ == "__main__":
    unittest.main()
