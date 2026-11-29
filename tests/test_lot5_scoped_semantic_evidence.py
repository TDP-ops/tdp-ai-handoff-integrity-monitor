"""Regression tests for evidence-backed, bounded numeric summarization."""
import unittest

from handoff_monitor.semantic_evidence import check_numeric_facts
from handoff_monitor.summary_integrity import review_summary

FACT = {"id": "BUDGET", "subject": "budget", "value": 120000, "currency": "EUR"}
SOURCE = "The approved budget is 120000 EUR. The launch is planned next year."


class ScopedSemanticEvidenceTests(unittest.TestCase):
    def check(self, summary, source=SOURCE):
        return check_numeric_facts(
            source_text=source, summary_text=summary, facts=[FACT])[0]

    def test_equivalent_money_format_is_pass(self):
        r = self.check("The budget: €120,000.")
        self.assertEqual(("PASS", "FACT_VALUE_PRESERVED"), (r["status"], r["code"]))

    def test_wrong_amount_is_alert_with_observation(self):
        r = self.check("The budget is 150000 EUR.")
        self.assertEqual(("ALERT", "FACT_VALUE_CONTRADICTED"), (r["status"], r["code"]))
        self.assertEqual([(150000, "EUR")], r["summary_observation"])

    def test_wrong_currency_is_alert(self):
        r = self.check("The budget is 120000 USD.")
        self.assertEqual("ALERT", r["status"])

    def test_missing_required_money_fact_is_alert(self):
        r = self.check("The launch is next year.")
        self.assertEqual("REQUIRED_FACT_ABSENT", r["code"])

    def test_missing_source_provenance_is_unknown(self):
        r = self.check("The budget is 120000 EUR.",
                       source="No budgets are specified.")
        self.assertEqual("UNKNOWN", r["status"])

    def test_negated_fact_is_unknown_not_false_pass(self):
        r = self.check("The budget is not 120000 EUR.")
        self.assertEqual("SUMMARY_FACT_AMBIGUOUS", r["code"])

    def test_ambiguous_multiple_numbers_abstains(self):
        r = self.check("The budget changes from 90000 EUR to 120000 EUR.")
        self.assertEqual("UNKNOWN", r["status"])

    def test_adaptive_review_uses_facts_without_exact_phrasing(self):
        r = review_summary(
            source_text=SOURCE, summary_text="Budget: €120,000.",
            contract_requirements=[], numeric_facts=[FACT])
        self.assertEqual("PASS_SCOPED", r["status"])
        self.assertFalse(r["coverage"]["full_semantic_fidelity_proven"])

    def test_adaptive_review_flags_verified_wrong_budget(self):
        r = review_summary(
            source_text=SOURCE, summary_text="Budget: 130000 EUR.",
            contract_requirements=[], numeric_facts=[FACT])
        self.assertEqual("ALERT", r["status"])

    def test_untrusted_callback_does_not_override_numeric_evidence(self):
        r = review_summary(
            source_text=SOURCE, summary_text="Budget: 130000 EUR.",
            contract_requirements=[], numeric_facts=[FACT],
            check_semantics=lambda _src, _out: {
                "status": "PASS", "reason": "Unverified provider claim"})
        self.assertEqual("ALERT", r["status"])

    def test_untrusted_callback_alone_cannot_raise_false_alarm(self):
        r = review_summary(
            source_text=SOURCE, summary_text="Budget: €120,000.",
            contract_requirements=[], numeric_facts=[FACT],
            check_semantics=lambda _src, _out: {
                "status": "ALERT", "reason": "Unverified provider claim"})
        self.assertEqual("PASS_SCOPED", r["status"])

    def test_multiple_fact_ids_must_be_unique(self):
        with self.assertRaises(ValueError):
            check_numeric_facts(
                source_text=SOURCE, summary_text=SOURCE, facts=[FACT, FACT])


if __name__ == "__main__":
    unittest.main()
