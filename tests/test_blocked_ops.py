"""Unit tests for the blocked_ops quarantine, injection screening, and resync module."""

from __future__ import annotations

import unittest

from ddl_guard_stream.blocked_ops import (
    BlockedOpsQuarantine,
    QuarantineCategory,
    QuarantineErrorCode,
)
from ddl_guard_stream.change_fsm import ChangePlanFsm
from ddl_guard_stream.sql_scanner import IncrementalSqlScanner, LexicalErrorCode


class TestBlockedOpsQuarantine(unittest.TestCase):
    def _parse(self, sql: str):
        scan = IncrementalSqlScanner().feed_text(sql, eof=True)
        fsm = ChangePlanFsm(policy_version=1)
        res = fsm.feed_tokens(scan.tokens, eof=True)
        return scan, res

    def test_detects_boolean_and_equality_tautology_injection(self) -> None:
        q = BlockedOpsQuarantine()
        _, res1 = self._parse("SELECT id FROM orders_main WHERE id = 10 OR 1 = 1;")
        f1 = q.inspect_injection(res1.statements[0])
        self.assertIsNotNone(f1)
        assert f1 is not None
        self.assertEqual(f1.code, QuarantineErrorCode.ERR_SQLI_TAUTOLOGY)

        _, res2 = self._parse("SELECT id FROM orders_main WHERE status = 'x' OR TRUE;")
        f2 = q.inspect_injection(res2.statements[0])
        self.assertIsNotNone(f2)
        assert f2 is not None
        self.assertEqual(f2.code, QuarantineErrorCode.ERR_SQLI_TAUTOLOGY)

    def test_detects_union_probe_and_system_catalog_access(self) -> None:
        q = BlockedOpsQuarantine()
        _, res_union = self._parse(
            "SELECT id FROM orders_main WHERE id = 1 UNION SELECT id FROM user_balance;"
        )
        f_union = q.inspect_injection(res_union.statements[0])
        self.assertIsNotNone(f_union)
        assert f_union is not None
        self.assertEqual(f_union.code, QuarantineErrorCode.ERR_SQLI_UNION_PROBE)

        _, res_cat = self._parse("SELECT usename FROM pg_shadow;")
        f_cat = q.inspect_injection(res_cat.statements[0])
        self.assertIsNotNone(f_cat)
        assert f_cat is not None
        self.assertEqual(f_cat.code, QuarantineErrorCode.ERR_SQLI_SYSTEM_CATALOG_PROBE)

    def test_detects_side_channel_functions_and_exfiltration(self) -> None:
        q = BlockedOpsQuarantine()
        _, res = self._parse("SELECT pg_sleep(10) FROM orders_main;")
        finding = q.inspect_injection(res.statements[0])
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.code, QuarantineErrorCode.ERR_SQLI_SIDE_CHANNEL)

    def test_quarantines_unclosed_lexical_fault_without_poisoning_next_plan(self) -> None:
        q = BlockedOpsQuarantine()
        scan, _ = self._parse("SELECT 'unclosed_string_value")
        self.assertEqual(len(scan.faults), 1)
        entry = q.quarantine_lexical_fault(
            ticket_id="T-Q1",
            plan_id="p-1",
            stmt_index=0,
            policy_version=1,
            fault=scan.faults[0],
        )
        self.assertEqual(entry.category, QuarantineCategory.LEXICAL_FAULT)
        self.assertEqual(entry.error_code, LexicalErrorCode.ERR_UNCLOSED_SINGLE_QUOTE.value)
        self.assertTrue(entry.poison_isolated)

    def test_quarantines_truncated_eof_statement(self) -> None:
        q = BlockedOpsQuarantine()
        _, res = self._parse("UPDATE orders_main SET status = 'partial' WHERE id = 5")
        self.assertEqual(len(res.truncated), 1)
        entry = q.quarantine_truncated_statement(ticket_id="T-Q2", event=res.truncated[0])
        self.assertEqual(entry.category, QuarantineCategory.TRUNCATED_EOF)
        self.assertEqual(entry.error_code, QuarantineErrorCode.ERR_TRUNCATED_STATEMENT_EOF.value)
        self.assertEqual(q.error_code_counts("T-Q2")[QuarantineErrorCode.ERR_TRUNCATED_STATEMENT_EOF.value], 1)

    def test_resync_raw_tail_recovers_next_clean_plan_or_statement(self) -> None:
        q = BlockedOpsQuarantine()
        corrupted = (
            b"SELECT 'broken literal without closing quote\n"
            b"-- @plan_id=recovered-02\n"
            b"SELECT id FROM orders_main WHERE id = 7;\n"
        )
        report = q.resync_raw_tail(corrupted)
        self.assertTrue(report.recovered)
        self.assertEqual(report.anchor_kind, "plan_header")
        self.assertTrue(report.remaining_bytes.startswith(b"-- @plan_id=recovered-02"))

        scan = IncrementalSqlScanner().feed_bytes(report.remaining_bytes, eof=True)
        self.assertEqual(scan.faults, ())
        fsm = ChangePlanFsm(policy_version=1)
        fsm_res = fsm.feed_tokens(scan.tokens, eof=True)
        self.assertEqual(len(fsm_res.statements), 1)
        self.assertEqual(fsm_res.header.plan_id, "recovered-02")


if __name__ == "__main__":
    unittest.main()
