"""Synthetic before/after text transformation evidence, scoped to contractual facts."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.transform_integrity import check_text_transformation


class BeforeAfterTransformationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.before = base / "a.txt"
        self.after = base / "b.txt"
        self.source = "Budget projet: 120000 EUR. Le livrable doit rester validé."
        self.after_text = "Budget projet: 120000 EUR. Le livrable doit rester validé."
        self.grant = {"status": "VERIFIED_POLICY_GRANT"}
        self.facts = [{"id": "budget", "subject": "Budget projet",
                       "value": 120000, "currency": "EUR"}]
        self.required = [{"id": "obligation", "text": "Le livrable doit rester validé."}]

    @staticmethod
    def sha(content):
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def run_gate(self, *, grant=None, numeric=True, required=True,
                 expected_result_sha256=None):
        self.before.write_text(self.source, encoding="utf-8")
        self.after.write_text(self.after_text, encoding="utf-8")
        return check_text_transformation(
            source_file=self.before,
            result_file=self.after,
            expected_source_sha256=self.sha(self.source),
            expected_result_sha256=(expected_result_sha256
                                    if expected_result_sha256 is not None
                                    else self.sha(self.after_text)),
            authorized=self.grant if grant is None else grant,
            required_text=self.required if required else [],
            numeric_facts=self.facts if numeric else [])

    def test_all_contractual_facts_preserved_yields_scoped_only(self):
        result = self.run_gate()
        self.assertEqual("PASS_SCOPED", result["status"])
        self.assertFalse(result["full_semantic_fidelity_proven"])

    def test_required_money_fact_removed_alerts(self):
        self.after_text = "Le livrable doit rester validé."
        result = self.run_gate()
        self.assertEqual(("ALERT", "REQUIRED_FACT_LOST_OR_CHANGED"),
                         (result["status"], result["code"]))

    def test_contracted_money_fact_contradicted_alerts(self):
        self.after_text = "Budget projet: 150000 EUR. Le livrable doit rester validé."
        result = self.run_gate()
        self.assertEqual("REQUIRED_FACT_LOST_OR_CHANGED", result["code"])

    def test_missing_required_text_remains_semantically_indeterminate(self):
        self.after_text = "Budget projet: 120000 EUR. Le livrable reste approuvé."
        result = self.run_gate()
        self.assertEqual(("UNKNOWN", "REQUIRED_TEXT_SEMANTIC_REVIEW"),
                         (result["status"], result["code"]))

    def test_unauthorized_transformation_is_not_accepted(self):
        result = self.run_gate(grant={"status": "ALERT"})
        self.assertEqual(("ALERT", "TRANSFORMATION_NOT_AUTHORIZED"),
                         (result["status"], result["code"]))

    def test_unverified_authorization_abstains(self):
        result = self.run_gate(grant={"status": "UNKNOWN"})
        self.assertEqual("TRANSFORMATION_AUTHORIZATION_UNVERIFIED",
                         result["code"])

    def test_result_mismatch_alerts_with_stage(self):
        result = self.run_gate(expected_result_sha256="0" * 64)
        self.assertEqual(("ALERT", "RESULT_BYTES_MISMATCH", "observation"),
                         (result["status"], result["code"], result["stage"]))

    def test_no_preservation_contract_is_not_pass(self):
        result = self.run_gate(numeric=False, required=False)
        self.assertEqual(("UNKNOWN", "PRESERVATION_CONTRACT_MISSING"),
                         (result["status"], result["code"]))

    def test_missing_result_file_is_unknown(self):
        self.before.write_text(self.source, encoding="utf-8")
        result = check_text_transformation(
            source_file=self.before, result_file=self.after,
            expected_source_sha256=self.sha(self.source),
            expected_result_sha256=self.sha(self.after_text),
            authorized=self.grant, numeric_facts=self.facts)
        self.assertEqual(("UNKNOWN", "TRANSFORMATION_BYTES_UNAVAILABLE"),
                         (result["status"], result["code"]))


if __name__ == "__main__":
    unittest.main()
