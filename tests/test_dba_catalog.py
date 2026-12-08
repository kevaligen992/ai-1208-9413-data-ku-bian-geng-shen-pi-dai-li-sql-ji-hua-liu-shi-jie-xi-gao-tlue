"""Unit tests for the SQLite WAL dba_catalog persistence and version store."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from ddl_guard_stream.dba_catalog import (
    ApprovedStatementRecord,
    BlockedOpRecord,
    CatalogError,
    CatalogErrorCode,
    DbaCatalogStore,
    PolicyUpdateRequest,
    ProtectedTableRule,
)


class TestDbaCatalogStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.store = DbaCatalogStore(Path(self._tmp.name) / "catalog.db")

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_wal_mode_enabled_and_initial_policy_seeded(self) -> None:
        self.assertEqual(self.store.journal_mode(), "wal")
        pol = self.store.get_active_policy()
        self.assertEqual(pol.policy_version, 1)
        self.assertEqual(pol.revision, 1)
        self.assertIsNotNone(pol.rule_for_table("prod_ledger"))

    def test_optimistic_lock_policy_update_and_conflict_rejection(self) -> None:
        pol1 = self.store.get_active_policy()
        pol2 = self.store.update_policy(
            PolicyUpdateRequest(
                expected_revision=pol1.revision,
                max_lock_risk_score=50,
                freeze_window_active=False,
                protected_tables=(
                    ProtectedTableRule("prod_ledger", ("SELECT",), max_lock_risk=10),
                ),
                updated_by="dba_ops",
            )
        )
        self.assertEqual(pol2.policy_version, 2)
        self.assertEqual(pol2.revision, 2)
        self.assertEqual(pol2.max_lock_risk_score, 50)

        # Stale expected_revision=1 must fail with optimistic lock conflict
        with self.assertRaises(CatalogError) as ctx:
            self.store.update_policy(
                PolicyUpdateRequest(expected_revision=1, max_lock_risk_score=40)
            )
        self.assertEqual(ctx.exception.code, CatalogErrorCode.ERR_OPTIMISTIC_LOCK_CONFLICT)

    def test_idempotent_approved_statement_commit(self) -> None:
        self.store.register_ticket("T-IDEM", environment="production", plan_id="p-1")
        rec = ApprovedStatementRecord(
            ticket_id="T-IDEM",
            plan_id="p-1",
            stmt_index=0,
            stmt_sha256="abc123",
            statement_kind="SELECT",
            target_tables=("orders_main",),
            lock_risk_score=0,
            policy_version=1,
            ticket_revision=1,
            early_emitted=True,
            sql_text="SELECT id FROM orders_main;",
            byte_start=0,
            byte_end=27,
        )
        r1 = self.store.commit_approved_statement(rec)
        r2 = self.store.commit_approved_statement(rec)
        self.assertFalse(r1.deduplicated)
        self.assertTrue(r2.deduplicated)
        self.assertEqual(len(self.store.list_approved_statements("T-IDEM")), 1)
        self.assertEqual(self.store.get_ticket("T-IDEM").statements_approved, 1)

    def test_rejects_stale_policy_version_commit(self) -> None:
        self.store.register_ticket("T-STALE", environment="production")
        pol = self.store.get_active_policy()
        self.store.update_policy(
            PolicyUpdateRequest(expected_revision=pol.revision, max_lock_risk_score=55)
        )
        rec = ApprovedStatementRecord(
            ticket_id="T-STALE",
            plan_id="p-stale",
            stmt_index=0,
            stmt_sha256="hash1",
            statement_kind="UPDATE",
            target_tables=("orders_main",),
            lock_risk_score=25,
            policy_version=1,
            ticket_revision=1,
            early_emitted=False,
            sql_text="UPDATE orders_main SET status = 'ok' WHERE id = 1;",
            byte_start=0,
            byte_end=48,
        )
        with self.assertRaises(CatalogError) as ctx:
            self.store.commit_approved_statement(rec)
        self.assertEqual(ctx.exception.code, CatalogErrorCode.ERR_STALE_POLICY_VERSION)

    def test_freeze_window_rejects_mutating_commit_in_catalog(self) -> None:
        pol = self.store.get_active_policy()
        pol2 = self.store.update_policy(
            PolicyUpdateRequest(expected_revision=pol.revision, freeze_window_active=True)
        )
        self.store.register_ticket("T-FRZ", environment="production")
        rec = ApprovedStatementRecord(
            ticket_id="T-FRZ",
            plan_id="p-frz",
            stmt_index=0,
            stmt_sha256="hash2",
            statement_kind="INSERT",
            target_tables=("audit_events",),
            lock_risk_score=15,
            policy_version=pol2.policy_version,
            ticket_revision=1,
            early_emitted=False,
            sql_text="INSERT INTO audit_events (k) VALUES ('a');",
            byte_start=0,
            byte_end=42,
        )
        with self.assertRaises(CatalogError) as ctx:
            self.store.commit_approved_statement(rec)
        self.assertEqual(ctx.exception.code, CatalogErrorCode.ERR_FREEZE_WINDOW_ACTIVE)

    def test_checkpoint_optimistic_revision_and_blocked_op_persistence(self) -> None:
        cp0 = self.store.register_ticket("T-CP", environment="production", plan_id="p-0")
        cp1 = self.store.advance_ticket_checkpoint(
            "T-CP",
            expected_revision=cp0.ticket_revision,
            bytes_delta=128,
            chunks_delta=2,
            plan_id="p-1",
            eof_reached=False,
        )
        self.assertEqual(cp1.ticket_revision, 2)
        self.assertEqual(cp1.bytes_processed, 128)
        self.assertEqual(cp1.plan_id, "p-1")

        with self.assertRaises(CatalogError) as ctx:
            self.store.advance_ticket_checkpoint(
                "T-CP",
                expected_revision=1,
                bytes_delta=10,
            )
        self.assertEqual(ctx.exception.code, CatalogErrorCode.ERR_OPTIMISTIC_LOCK_CONFLICT)

        self.store.record_blocked_operation(
            BlockedOpRecord(
                ticket_id="T-CP",
                plan_id="p-1",
                stmt_index=0,
                error_code="ERR_PROTECTED_TABLE_WRITE_DENIED",
                reason="denied",
                statement_kind="DELETE",
                target_tables=("prod_ledger",),
                lock_risk_score=90,
                policy_version=1,
                sql_excerpt="DELETE FROM prod_ledger;",
                byte_start=0,
                byte_end=24,
            )
        )
        self.assertEqual(len(self.store.list_blocked_operations("T-CP")), 1)
        self.assertEqual(self.store.get_ticket("T-CP").statements_blocked, 1)


if __name__ == "__main__":
    unittest.main()
