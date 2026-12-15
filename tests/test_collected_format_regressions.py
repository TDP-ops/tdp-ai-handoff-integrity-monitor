"""Regression coverage for authenticated format reconciliation."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from handoff_monitor.core import merge_transfer_result
from handoff_monitor.structure import check_structure


class CollectedFormatRegressionTests(unittest.TestCase):
    def evaluate(self, kind, *, issues=None, health_status="PASS_SCOPED",
                 proof="VERIFIED", diagnostic=None):
        data = b"fixture"
        digest = hashlib.sha256(data).hexdigest()
        local = {"verdict": "UNKNOWN", "findings": [
            {"code": "RECEIVER_PATH_MISSING", "verdict": "UNKNOWN", "artifact_id": "X"},
            {"code": "UNVERIFIABLE", "verdict": "UNKNOWN", "artifact_id": "X",
             "observation_role": "receiver", "structure_evidence_missing": True,
             "structure_kind": kind}]}
        if kind != "docx":
            local.update(format_status="UNKNOWN", format_results={
                "sender:X": {"status": "PASS_SCOPED"},
                "receiver:X": {"status": "UNKNOWN", "code": "FILE_NOT_OBSERVABLE"}})
        if diagnostic:
            key, status_key, missing_code = diagnostic
            local[key] = {"X": {"status": "UNKNOWN", "code": missing_code}}
            local[status_key] = "UNKNOWN"
        body = {"content_sha256": digest, "size_bytes": len(data)}
        outcome = {"status": proof, "code": "TRANSFER",
                   "scope": "collected_dispatch_and_arrival",
                   "checks": {"arrival": {"arrival": {"body": body}}}}
        transfer = {"status": proof, "code": "TRANSFER", "artifacts": {"X": outcome}}
        received = {"artifacts": [dict(body, artifact_id="X", kind=kind,
                                       checks={"exact_bytes": True})]}
        health = {"status": health_status}
        scoped = {"status": health_status}
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            source.write_bytes(data)
            with patch("handoff_monitor.core._check_authenticated_tabular_structure",
                       return_value=(issues or [], health,
                                     scoped if kind == "xlsx" else None, {},
                                     scoped if kind == "docx" else None,
                                     scoped if kind == "pdf" else None)):
                return merge_transfer_result(local, transfer, received=received,
                                             sender_files={"X": source})

    def test_matching_evidence_resolves_each_format(self):
        for kind in ("csv", "json", "audio", "image", "xlsx", "docx",
                     "pdf", "db_schema", "text"):
            with self.subTest(kind=kind):
                self.assertEqual("PASS", self.evaluate(kind)["verdict"])

    def test_missing_proof_preserves_unknown(self):
        self.assertEqual("UNKNOWN", self.evaluate("csv", proof="UNKNOWN")["verdict"])

    def test_structure_violation_preserves_alert(self):
        self.assertEqual("ALERT", self.evaluate("csv", issues=[
            {"code": "MISSING_REQUIRED_RULE", "verdict": "ALERT"}])["verdict"])

    def test_unreadable_format_preserves_unknown(self):
        self.assertEqual("UNKNOWN", self.evaluate("audio", health_status="UNKNOWN")["verdict"])

    def test_document_diagnostics(self):
        for kind, diagnostic in (
            ("xlsx", ("formula_results", "formula_status", "FORMULA_BYTES_UNOBSERVABLE")),
            ("docx", ("docx_ordered_results", "docx_ordered_status",
                      "DOCX_ORDERED_BODY_EVIDENCE_MISSING")),
            ("pdf", ("pdf_results", "pdf_status", "PDF_EVIDENCE_MISSING")),
        ):
            for status, verdict in (("PASS_SCOPED", "PASS"), ("UNKNOWN", "UNKNOWN"),
                                    ("ALERT", "ALERT")):
                with self.subTest(kind=kind, status=status):
                    self.assertEqual(verdict, self.evaluate(
                        kind, diagnostic=diagnostic, health_status=status)["verdict"])

    def test_real_csv_structure_missing_receiver(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.csv"
            source.write_text("id,amount\n1,2\n", encoding="utf-8")
            issues = check_structure("csv", [
                {"check_type": "csv_required_columns", "column_names": ["id", "amount"]}],
                source, None, "X")
            self.assertEqual(1, len(issues))
            self.assertTrue(issues[0]["structure_evidence_missing"])
            self.assertEqual("receiver", issues[0]["observation_role"])
