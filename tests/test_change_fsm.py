"""Unit tests for the SQL execution plan state machine."""

from __future__ import annotations

import unittest

from ddl_guard_stream.change_fsm import ChangePlanFsm, StatementKind
from ddl_guard_stream.sql_scanner import IncrementalSqlScanner


class TestChangePlanFsm(unittest.TestCase):
    def _parse(self, sql: str, *, policy_version: int = 1, eof: bool = True):
        scanner = IncrementalSqlScanner()
        scan = scanner.feed_text(sql, eof=eof)
        fsm = ChangePlanFsm(policy_version=policy_version, ticket_revision=3)
        return fsm, fsm.feed_tokens(scan.tokens, eof=eof)

    def test_extracts_plan_header_metadata(self) -> None:
        sql = (
            "-- @plan_id=plan-alpha-9\n"
            "-- @env=production\n"
            "-- @policy_version=4\n"
            "-- @ticket=CHG-77\n"
            "-- @author=dba_lin\n"
            "SELECT id FROM orders_main;\n"
        )
        _, res = self._parse(sql, policy_version=4)
        self.assertEqual(res.header.plan_id, "plan-alpha-9")
        self.assertEqual(res.header.environment, "production")
        self.assertEqual(res.header.declared_policy_version, 4)
        self.assertEqual(res.header.ticket_ref, "CHG-77")
        self.assertEqual(res.header.author, "dba_lin")
        self.assertEqual(len(res.statements), 1)
        self.assertEqual(res.statements[0].declared_policy_version, 4)

    def test_classifies_dml_ddl_and_extracts_qualified_and_cjk_tables(self) -> None:
        sql = (
            'INSERT INTO public."orders_main" (id) VALUES (1);\n'
            'UPDATE ONLY public.orders_main SET status = \'ok\' WHERE id = 1;\n'
            'DELETE FROM "账务"."prod_ledger" WHERE id = 2;\n'
            'ALTER TABLE IF EXISTS user_balance ADD COLUMN flag int;\n'
            'DROP TABLE IF EXISTS staging_tmp;\n'
            'TRUNCATE TABLE audit_events;\n'
        )
        _, res = self._parse(sql)
        kinds = [s.kind for s in res.statements]
        tables = [s.target_tables for s in res.statements]
        self.assertEqual(
            kinds,
            [
                StatementKind.INSERT,
                StatementKind.UPDATE,
                StatementKind.DELETE,
                StatementKind.ALTER,
                StatementKind.DROP,
                StatementKind.TRUNCATE,
            ],
        )
        self.assertEqual(tables[0], ("public.orders_main",))
        self.assertEqual(tables[1], ("public.orders_main",))
        self.assertEqual(tables[2], ("账务.prod_ledger",))
        self.assertEqual(tables[3], ("user_balance",))
        self.assertEqual(tables[4], ("staging_tmp",))
        self.assertEqual(tables[5], ("audit_events",))

    def test_transaction_nesting_and_savepoint_tracking(self) -> None:
        sql = (
            "BEGIN;\n"
            "SAVEPOINT sp1;\n"
            "INSERT INTO audit_events (k) VALUES ('a');\n"
            "ROLLBACK TO sp1;\n"
            "COMMIT;\n"
        )
        fsm, res = self._parse(sql)
        self.assertEqual(fsm.tx_depth, 0)
        self.assertEqual(res.statements[0].tx_depth_after, 1)
        self.assertEqual(res.statements[3].tx_depth_after, 1)
        self.assertEqual(res.statements[4].tx_depth_after, 0)
        self.assertEqual(res.statements[4].anomalies, ())

    def test_cte_statement_classification_and_where_detection(self) -> None:
        sql = (
            "WITH recent AS (SELECT id FROM orders_main WHERE id > 10)\n"
            "UPDATE orders_main SET status = 'archived';\n"
        )
        _, res = self._parse(sql)
        self.assertEqual(len(res.statements), 1)
        stmt = res.statements[0]
        self.assertEqual(stmt.kind, StatementKind.UPDATE)
        # WHERE inside CTE parentheses must NOT count as a top-level WHERE on UPDATE!
        self.assertFalse(stmt.has_where_clause)

    def test_truncated_eof_statement_emitted_as_event(self) -> None:
        sql = "BEGIN;\nDELETE FROM prod_ledger WHERE id = 1"
        _, res = self._parse(sql, eof=True)
        self.assertEqual(len(res.statements), 1)
        self.assertEqual(len(res.truncated), 1)
        self.assertEqual(res.truncated[0].kind, StatementKind.DELETE)
        self.assertEqual(res.truncated[0].target_tables, ("prod_ledger",))

    def test_in_flight_statement_preview_before_semicolon(self) -> None:
        scanner = IncrementalSqlScanner()
        fsm = ChangePlanFsm(policy_version=2)
        scan = scanner.feed_text("SELECT id FROM orders_main WHERE id = ", eof=False)
        res = fsm.feed_tokens(scan.tokens, eof=False)
        self.assertEqual(len(res.statements), 0)
        self.assertIsNotNone(res.in_flight)
        assert res.in_flight is not None
        self.assertEqual(res.in_flight.kind, StatementKind.SELECT)
        self.assertEqual(res.in_flight.target_tables, ("orders_main",))


if __name__ == "__main__":
    unittest.main()
