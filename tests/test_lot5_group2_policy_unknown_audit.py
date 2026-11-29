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

    def test_original_untrusted_claims_do_not_become_pass(self):
        rows = audit_group2()
        self.assertTrue(all(row["verdict"] == "UNKNOWN" for row in rows), rows)


if __name__ == "__main__":
    unittest.main()
