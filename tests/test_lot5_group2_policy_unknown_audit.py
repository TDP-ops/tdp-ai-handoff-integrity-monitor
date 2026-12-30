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


class Group2UnknownAudit(unittest.TestCase):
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
                self.assertEqual("UNKNOWN", row["verdict"], row)

    def test_original_untrusted_claims_do_not_become_pass(self):
        rows = audit_group2()
        self.assertTrue(all(row["verdict"] == "UNKNOWN" for row in rows), rows)


if __name__ == "__main__":
    unittest.main()
