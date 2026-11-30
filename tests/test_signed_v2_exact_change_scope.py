"""Exact signed v2 modification scope; v1 remains safely unverified."""
import copy
import unittest

from handoff_monitor.policy_evidence import (
    sign_policy_grant, verify_event_policy_authorization,
)
from handoff_monitor.policy_handoff import compare_handoff_with_policy_validated
from test_lot5_group4_structural_changes import IntegratedStructuralChangeTests
from test_lot5_group4_docx_tables import table_document


class SignedV2ScopeTests(unittest.TestCase):
    def setUp(self):
        fixture = IntegratedStructuralChangeTests(
            methodName="test_signed_policy_and_approved_removal")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.plan, self.sent, self.received = (
            fixture.plan, fixture.sent, fixture.received)
        self.event = fixture.event
        self.identity = fixture.identity
        self.keys = fixture.keys
        self.issuer_scope = {"ISSUER": {"POLICY-UNTRUSTED"}}

    def grant(self, change_scope):
        f = self.fixture
        return sign_policy_grant(
            private_key=f.private, issuer_id="ISSUER", key_id="KEY",
            policy_ref=self.event["policy_ref"],
            run_id=self.plan["run_id"], handoff_id=self.received["handoff_id"],
            contract_id=self.received["contract_id"],
            contract_version=self.received["contract_version"],
            step_id=self.event["step_id"], artifact_id=self.event["artifact_id"],
            event_type="modified", event_id=self.event["event_id"],
            change_scope=change_scope)

    def evaluate(self, grant, *, structural=None, table=None):
        return compare_handoff_with_policy_validated(
            self.plan, self.sent, self.received,
            policy_approvals={self.identity: grant},
            trusted_issuer_keys=self.keys,
            issuer_policy_scope=self.issuer_scope,
            revoked_policy_refs=set(), revoked_issuer_keys=set(),
            structural_reviews=(
                {self.identity: structural} if structural is not None else None),
            table_reviews=(
                {self.identity: table} if table is not None else None))

    def structural(self, allowed=None):
        f = self.fixture
        return {
            "kind": "csv", "source_file": f.source,
            "result_file": f.result,
            "change_log": [{"item": "amount", "reason": "Approved"}],
            "allowed_removed": {"amount"} if allowed is None else allowed,
        }

    def table(self, allowed=None):
        f = self.fixture
        f.source.write_bytes(table_document(
            [["id", "amount"], ["1", "25"]]))
        f.result.write_bytes(table_document(
            [["id", "amount"], ["1", "26"]]))
        cell = "table:0/row:1/cell:1"
        return {
            "source_file": f.source, "result_file": f.result,
            "change_log": [{"item": cell, "reason": "Approved"}],
            "allowed_changes": (
                {cell: ("25", "26")} if allowed is None else allowed),
        }

    def test_v2_signed_column_scope_passes_scoped(self):
        grant = self.grant({"type": "removed_items", "items": ["amount"]})
        result = self.evaluate(grant, structural=self.structural())
        self.assertEqual("VERIFIED_POLICY_AUTHORIZATIONS", result["policy_status"])
        self.assertEqual("PASS_SCOPED", result["structural_status"])
        self.assertEqual("UNKNOWN", result["verdict"])

    def test_v2_signed_column_scope_disagrees_with_caller_allowlist(self):
        grant = self.grant({"type": "removed_items", "items": ["amount"]})
        result = self.evaluate(grant, structural=self.structural(
            allowed={"amount", "client"}))
        self.assertEqual("ALERT", result["structural_status"])
        self.assertEqual("SIGNED_REMOVAL_SCOPE_MISMATCH",
                         result["structural_results"][
                             "received:" + self.event["event_id"]]["code"])

    def test_v1_same_column_remains_unknown(self):
        result = self.evaluate(
            self.fixture.grant, structural=self.structural())
        self.assertEqual("UNKNOWN", result["structural_status"])
        self.assertEqual("SIGNED_REMOVAL_SCOPE_UNVERIFIED",
                         result["structural_results"][
                             "received:" + self.event["event_id"]]["code"])

    def test_v2_signed_docx_exact_cell_change_passes_scoped(self):
        review = self.table()
        cell = "table:0/row:1/cell:1"
        grant = self.grant({
            "type": "docx_cells",
            "changes": [{"cell": cell, "before": "25", "after": "26"}]})
        result = self.evaluate(grant, table=review)
        self.assertEqual("PASS_SCOPED", result["table_status"])

    def test_v2_docx_scope_mismatch_alerts(self):
        review = self.table()
        cell = "table:0/row:1/cell:1"
        grant = self.grant({
            "type": "docx_cells",
            "changes": [{"cell": cell, "before": "25", "after": "27"}]})
        result = self.evaluate(grant, table=review)
        self.assertEqual("ALERT", result["table_status"])
        self.assertEqual("SIGNED_TABLE_CHANGE_SCOPE_MISMATCH",
                         result["table_results"][
                             "received:" + self.event["event_id"]]["code"])

    def test_tampering_with_signed_item_scope_is_rejected(self):
        grant = self.grant({"type": "removed_items", "items": ["amount"]})
        modified = copy.deepcopy(grant)
        modified["body"]["change_scope"]["items"] = ["client"]
        result = verify_event_policy_authorization(
            self.plan, self.received, self.event, modified,
            trusted_issuer_keys=self.keys, issuer_policy_scope=self.issuer_scope,
            revoked_policy_refs=set(), revoked_issuer_keys=set())
        self.assertEqual("INVALID_POLICY_SIGNATURE", result["code"])

    def test_invalid_v2_scope_rejected_at_signing(self):
        with self.assertRaises(ValueError):
            self.grant({"type": "removed_items", "items": ["b", "a"]})
        with self.assertRaises(ValueError):
            self.grant({"type": "docx_cells",
                        "changes": [{"cell": "c", "before": "same", "after": "same"}]})


if __name__ == "__main__":
    unittest.main()
