"""Adversarial evidence-retrieval regressions: no unsupported semantic PASS."""
import unittest

from handoff_monitor.summary_integrity import review_summary
from handoff_monitor.claim_evidence import (
    retrieve_claim_evidence, validate_claim_evidence)


class ClaimEvidenceTests(unittest.TestCase):
    SOURCE = (
        "The project starts in January, subject to client approval. "
        "The funding allocation is 120000 EUR. "
        "The project starts in January, subject to client approval. "
        "Final approval has not yet been granted."
    )

    def verify(self, claim, source=None):
        results = retrieve_claim_evidence(
            source_text=self.SOURCE if source is None else source,
            claims=[{"id": "q1", "text": claim, "required": True}])
        return results[0]

    def test_exact_quote_is_observed_with_provenance(self):
        r = self.verify("The funding allocation is 120000 EUR.")
        self.assertEqual("PASS_EXACT_TEXT", r["status"])
        self.assertTrue(validate_claim_evidence(
            source_text=self.SOURCE, claim_results=[r]))

    def test_paraphrase_requires_semantic_check(self):
        r = self.verify("Client confirmation is needed before the January start.")
        self.assertEqual("UNKNOWN", r["status"])
        self.assertTrue(r["evidence_candidates"])

    def test_inverted_condition_is_not_accepted_as_semantic_fact(self):
        r = self.verify("The launch in January is unconditional.")
        self.assertEqual("UNKNOWN", r["status"])

    def test_missing_evidence_abstains_not_invents(self):
        r = self.verify("The project is cancelled.")
        self.assertEqual("UNKNOWN", r["status"])

    def test_duplicate_sentences_have_real_offsets(self):
        r = self.verify("The project starts in January, subject to client approval.")
        self.assertEqual("PASS_EXACT_TEXT", r["status"])
        self.assertTrue(validate_claim_evidence(
            source_text=self.SOURCE, claim_results=[r]))

    def test_fabricated_span_fails(self):
        r = self.verify("The funding allocation is 120000 EUR.")
        r["evidence_candidates"][0]["text"] = "FABRICATED"
        self.assertFalse(validate_claim_evidence(
            source_text=self.SOURCE, claim_results=[r]))

    def test_source_replacement_invalidates_span(self):
        r = self.verify("The funding allocation is 120000 EUR.")
        self.assertFalse(validate_claim_evidence(
            source_text="Different document", claim_results=[r]))

    def test_claim_identity_rejected_if_duplicated(self):
        with self.assertRaises(ValueError):
            retrieve_claim_evidence(source_text=self.SOURCE, claims=[
                {"id": "x", "text": "January", "required": False},
                {"id": "x", "text": "approval", "required": False},
            ])

    def test_summary_claim_has_source_citations_without_global_pass(self):
        result = review_summary(
            source_text=self.SOURCE,
            summary_text="Client confirmation is needed before the January start.",
            contract_requirements=[],
            claims=[{"id": "condition",
                     "text": "Client confirmation is needed before the January start.",
                     "required": True}])
        self.assertEqual("UNKNOWN", result["status"])
        self.assertEqual(1, len(result["claim_evidence"]))
        self.assertTrue(result["claim_evidence"][0]["evidence_candidates"])
        self.assertFalse(result["coverage"]["full_semantic_fidelity_proven"])

    def test_nonevidence_remains_unknown(self):
        r = self.verify("No corresponding fact is present.", source="Blue.")
        self.assertEqual("UNKNOWN", r["status"])
        self.assertEqual([], r["evidence_candidates"])


if __name__ == "__main__":
    unittest.main()
