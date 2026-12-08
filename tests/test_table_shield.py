"""Unit tests for the table_shield buffering, lock-risk, and policy engine."""

from __future__ import annotations

import unittest

from ddl_guard_stream.change_fsm import ChangePlanFsm
from ddl_guard_stream.dba_catalog import PolicySnapshot, ProtectedTableRule
from ddl_guard_stream.sql_scanner import IncrementalSqlScanner
from ddl_guard_stream.table_shield import (
    BufferingMode,
    ShieldAction,
    ShieldReasonCode,
    TableWriteShield,
)


class TestTableWriteShield(unittest.TestCase):
    def setUp(self) -> None:
        self.shield = TableWriteShield()
        self.policy = PolicySnapshot(
            policy_version=2,
            revision=2,
            max_lock_risk_score=60,
            allow_early_emit_select=True,
            require_where_on_mutation=True,
            freeze_window_active=False,
            protected_tables=(
                ProtectedTableRule("prod_ledger", ("SELECT",), max_lock_risk=20),
                ProtectedTableRule("orders_main", ("SELECT", "INSERT", "UPDATE"), max_lock_risk=45),
                ProtectedTableRule("user_balance", ("SELECT", "INSERT"), max_lock_risk=30),
            ),
        )

    def _parse_single(self, sql: str, policy_version: int = 2):
        scan = IncrementalSqlScanner().feed_text(sql, eof=True)
        fsm = ChangePlanFsm(policy_version=policy_version)
        res = fsm.feed_tokens(scan.tokens, eof=True)
        return res.statements[0]

    def test_early_emit_for_safe_select_vs_full_buffer_for_mutations(self) -> None:
        scanner = IncrementalSqlScanner()
        fsm_sel = ChangePlanFsm(policy_version=2)
        res_sel = fsm_sel.feed_tokens(
            scanner.feed_text("SELECT id FROM orders_main WHERE id = 1", eof=False).tokens,
            eof=False,
        )
        assert res_sel.in_flight is not None
        d_sel = self.shield.decide_buffering(res_sel.in_flight, self.policy)
        self.assertEqual(d_sel.mode, BufferingMode.EARLY_EMIT_CANDIDATE)

        fsm_upd = ChangePlanFsm(policy_version=2)
        res_upd = fsm_upd.feed_tokens(
            IncrementalSqlScanner()
            .feed_text("UPDATE orders_main SET status = 'x'", eof=False)
            .tokens,
            eof=False,
        )
        assert res_upd.in_flight is not None
        d_upd = self.shield.decide_buffering(res_upd.in_flight, self.policy)
        self.assertEqual(d_upd.mode, BufferingMode.BUFFER_UNTIL_SEMICOLON)

    def test_blocks_protected_table_write_and_allows_permitted_update(self) -> None:
        stmt_bad = self._parse_single("DELETE FROM prod_ledger WHERE id = 1;")
        v_bad = self.shield.evaluate(stmt_bad, self.policy)
        self.assertEqual(v_bad.action, ShieldAction.BLOCK)
        self.assertEqual(v_bad.reason_code, ShieldReasonCode.ERR_PROTECTED_TABLE_WRITE_DENIED)

        stmt_ok = self._parse_single("UPDATE orders_main SET status = 'done' WHERE id = 9;")
        v_ok = self.shield.evaluate(stmt_ok, self.policy)
        self.assertEqual(v_ok.action, ShieldAction.ALLOW)
        self.assertEqual(v_ok.reason_code, ShieldReasonCode.OK_APPROVED)

    def test_blocks_missing_where_on_update_and_delete(self) -> None:
        stmt = self._parse_single("UPDATE orders_main SET status = 'wiped';")
        verdict = self.shield.evaluate(stmt, self.policy)
        self.assertEqual(verdict.action, ShieldAction.BLOCK)
        self.assertEqual(verdict.reason_code, ShieldReasonCode.ERR_MISSING_WHERE_CLAUSE)
        self.assertGreaterEqual(verdict.lock_risk_score, 80)

    def test_blocks_high_lock_risk_ddl_on_unlisted_table(self) -> None:
        stmt = self._parse_single("ALTER TABLE analytics_events DROP COLUMN payload;")
        verdict = self.shield.evaluate(stmt, self.policy)
        self.assertEqual(verdict.action, ShieldAction.BLOCK)
        self.assertEqual(verdict.reason_code, ShieldReasonCode.ERR_GLOBAL_LOCK_RISK_EXCEEDED)

    def test_blocks_stale_bound_or_declared_policy_version(self) -> None:
        stmt_stale = self._parse_single(
            "UPDATE orders_main SET status = 'ok' WHERE id = 1;",
            policy_version=1,
        )
        v1 = self.shield.evaluate(stmt_stale, self.policy)
        self.assertEqual(v1.action, ShieldAction.BLOCK)
        self.assertEqual(v1.reason_code, ShieldReasonCode.ERR_STALE_POLICY_VERSION)

        stmt_hdr_stale = self._parse_single(
            "-- @policy_version=1\nSELECT id FROM orders_main;",
            policy_version=2,
        )
        v2 = self.shield.evaluate(stmt_hdr_stale, self.policy)
        self.assertEqual(v2.action, ShieldAction.BLOCK)
        self.assertEqual(v2.reason_code, ShieldReasonCode.ERR_STALE_POLICY_VERSION)

    def test_freeze_window_blocks_mutations_but_allows_select(self) -> None:
        frozen = PolicySnapshot(
            policy_version=3,
            revision=3,
            max_lock_risk_score=60,
            allow_early_emit_select=True,
            require_where_on_mutation=True,
            freeze_window_active=True,
            protected_tables=self.policy.protected_tables,
        )
        upd = self._parse_single("UPDATE orders_main SET status = 'ok' WHERE id = 1;", policy_version=3)
        sel = self._parse_single("SELECT id FROM orders_main WHERE id = 1;", policy_version=3)
        self.assertEqual(
            self.shield.evaluate(upd, frozen).reason_code,
            ShieldReasonCode.ERR_FREEZE_WINDOW_ACTIVE,
        )
        self.assertEqual(
            self.shield.evaluate(sel, frozen).action,
            ShieldAction.ALLOW,
        )


if __name__ == "__main__":
    unittest.main()
