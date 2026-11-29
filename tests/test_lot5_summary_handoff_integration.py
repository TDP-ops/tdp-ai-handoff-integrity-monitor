"""Validate scoped summary review is wired into the public handoff verdict."""
import json
import unittest
from pathlib import Path

from handoff_monitor import compare_handoff_with_summary_validated

FIXTURES = Path(__file__).resolve().parents[1] / "examples" / "lot1"


def fixture(path):
    return json.loads((FIXTURES / path).read_text(encoding="utf-8"))


class SummaryHandoffIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.plan = fixture("run-plan.json")
        self.sent = fixture("pass-sent.json")
        self.received = fixture("pass-received.json")
        self.fact = {"id": "B", "subject": "budget", "value": 120000,
                     "currency": "EUR"}
        self.review = {
            "source_text": "The budget is 120000 EUR.",
            "summary_text": "Budget: €120,000.",
            "contract_requirements": [],
            "numeric_facts": [self.fact],
        }

    def compare(self, summary_review=None, **kwargs):
        return compare_handoff_with_summary_validated(
            self.plan, self.sent, self.received,
            summary_review=self.review if summary_review is None
            else summary_review, **kwargs)

    def test_correct_local_fact_never_proves_global_pass(self):
        result = self.compare()
        self.assertEqual("UNKNOWN", result["verdict"])
        self.assertEqual("PASS_SCOPED", result["summary_review"]["status"])
        self.assertTrue(any(f["code"] == "SUMMARY_FIDELITY_UNVERIFIED"
                            for f in result["findings"]))

    def test_contradiction_is_promoted_to_global_alert(self):
        review = dict(self.review, summary_text="The budget is 140000 EUR.")
        result = self.compare(summary_review=review)
        self.assertEqual("ALERT", result["verdict"])
        self.assertTrue(any(f["code"] == "SUMMARY_REQUIREMENT_VIOLATION"
                            for f in result["findings"]))

    def test_invalid_summary_evidence_fails_closed(self):
        result = self.compare(summary_review={"source_text": "abc"})
        self.assertEqual("ALERT", result["verdict"])
        self.assertTrue(any(f["code"] == "INVALID_MANIFEST"
                            for f in result["findings"]))

    def test_invalid_handoff_does_not_run_semantic_review(self):
        self.sent.pop("artifacts")
        result = self.compare()
        self.assertEqual("ALERT", result["verdict"])
        self.assertNotIn("summary_review", result)


if __name__ == "__main__":
    unittest.main()
