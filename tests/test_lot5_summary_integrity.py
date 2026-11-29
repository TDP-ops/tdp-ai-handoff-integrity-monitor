"""Synthetic regression tests for adaptive, scoped summary review."""
import unittest

from handoff_monitor.summary_integrity import review_summary


class SummaryIntegrityTests(unittest.TestCase):
    SOURCE = (
        "The launch date is 15 March 2027. "
        "The approved budget is 120000 EUR. "
        "The project owner is Agent A. "
        "The pilot takes place in Dubai. "
        "The contract requires explicit customer approval."
    )

    def review(self, summary, **kwargs):
        return review_summary(
            source_text=self.SOURCE, summary_text=summary,
            contract_requirements=[
                {"id": "DATE", "text": "launch date is 15 March 2027"}
            ], **kwargs)

    def test_required_and_user_priority_are_reported_separately(self):
        r = self.review(
            "The launch date is 15 March 2027. "
            "The approved budget is 120000 EUR.",
            user_highlights=[{"id": "BUDGET", "text": "approved budget is 120000 EUR"}])
        self.assertEqual(["contract", "user"],
                         [c["origin"] for c in r["requirements"]])
        self.assertEqual(["PASS", "PASS"],
                         [c["status"] for c in r["requirements"]])
        self.assertEqual("UNKNOWN", r["status"])
        self.assertFalse(r["coverage"]["full_semantic_fidelity_proven"])

    def test_missing_exact_requirement_needs_semantic_review(self):
        result = self.review("The budget is known.")
        self.assertEqual(("UNKNOWN", "SUMMARY_FIDELITY_NOT_FULLY_VERIFIED"),
                         (result["status"], result["code"]))
        self.assertEqual("REQUIREMENT_SEMANTIC_REVIEW_NEEDED",
                         result["requirements"][0]["code"])

    def test_user_priority_is_optional_and_enforced_when_present(self):
        result = self.review(
            "The launch date is 15 March 2027.",
            user_highlights=[{"id": "BUDGET", "text": "approved budget is 120000 EUR"}])
        self.assertEqual("UNKNOWN", result["status"])
        self.assertEqual("user", result["requirements"][1]["origin"])

    def test_source_mismatch_is_unknown_not_fabricated_alert(self):
        result = self.review(
            "The launch date is 15 March 2027.",
            user_highlights=[{"id": "WRONG", "text": "unrelated requirement"}])
        self.assertEqual("UNKNOWN", result["requirements"][1]["status"])
        self.assertEqual("REQUIREMENT_NOT_IN_SOURCE",
                         result["requirements"][1]["code"])

    def test_sample_selection_is_reproducible_and_adaptive(self):
        a = self.review("The launch date is 15 March 2027.",
                        sample_size=3, sample_seed="session-1")
        b = self.review("The launch date is 15 March 2027.",
                        sample_size=3, sample_seed="session-1")
        self.assertEqual(a["samples"], b["samples"])
        self.assertEqual(3, len(a["samples"]))
        self.assertTrue(all(s["status"] == "REVIEW_REQUIRED"
                            for s in a["samples"]))

    def test_sampled_missing_sentence_does_not_become_false_alert(self):
        result = self.review("The launch date is 15 March 2027.",
                             sample_size=5)
        self.assertEqual("UNKNOWN", result["status"])
        self.assertTrue(any(not s["exact_phrase_in_summary"]
                            for s in result["samples"]))

    def test_trusted_semantic_checker_returns_only_scoped_pass(self):
        result = self.review(
            "The launch date is 15 March 2027.",
            check_semantics=lambda _source, _summary: {
                "status": "PASS", "reason": "Scoped semantic assertions verified"})
        self.assertEqual("UNKNOWN", result["status"])
        self.assertFalse(result["coverage"]["full_semantic_fidelity_proven"])

    def test_semantic_contradiction_causes_alert(self):
        result = self.review(
            "The launch date is 15 March 2027.",
            check_semantics=lambda _source, _summary: {
                "status": "ALERT", "reason": "Conflicting deadline"})
        self.assertEqual("UNKNOWN", result["status"])

    def test_invalid_duplicate_requirements_rejected(self):
        with self.assertRaises(ValueError):
            self.review("text", user_highlights=[
                {"id": "DATE", "text": "The project owner is Agent A"}])

    def test_no_requirement_and_no_checker_does_not_pass(self):
        result = review_summary(
            source_text=self.SOURCE, summary_text="Short summary.",
            contract_requirements=[], user_highlights=[], sample_size=0)
        self.assertEqual("UNKNOWN", result["status"])


if __name__ == "__main__":
    unittest.main()
