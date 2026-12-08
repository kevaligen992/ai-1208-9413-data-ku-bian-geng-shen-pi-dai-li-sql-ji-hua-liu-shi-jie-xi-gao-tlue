"""Unit tests for the replay_suite equivalence, benchmark, and fuzzing engine."""

from __future__ import annotations

import unittest

from ddl_guard_stream.dba_catalog import PolicySnapshot, ProtectedTableRule
from ddl_guard_stream.replay_suite import SqlReplaySuite


class TestSqlReplaySuite(unittest.TestCase):
    def setUp(self) -> None:
        self.suite = SqlReplaySuite()

    def test_complex_sql_plan_one_byte_random_whole_equivalence(self) -> None:
        plan = (
            b"\xef\xbb\xbf"
            + (
                "-- @plan_id=eq-check-01\n"
                "-- 中文注释；包含分号与特殊符号\n"
                "BEGIN;\n"
                "SELECT id, \"订单金额\" FROM orders_main WHERE note = 'a''b;c';\n"
                "/* 外层 /* 内层; DROP TABLE prod_ledger; */ 外层 */\n"
                "CREATE FUNCTION fn_x() RETURNS text AS $fn$BEGIN RETURN 'x;y'; END;$fn$;\n"
                "UPDATE orders_main SET status = 'done' WHERE id = 11;\n"
                "DELETE FROM prod_ledger;\n"
                "COMMIT;\n"
            ).encode("utf-8")
        )
        report = self.suite.verify_chunk_equivalence(plan, seed=101, random_trials=6)
        self.assertTrue(report.equivalent, msg=str(report.mismatches))
        self.assertEqual(report.whole_outcome.approved_count, 5)
        self.assertEqual(report.whole_outcome.blocked_count, 1)
        self.assertEqual(report.whole_outcome.final_tx_depth, 0)

    def test_equivalence_with_unclosed_quote_and_truncated_eof(self) -> None:
        broken = (
            "SELECT id FROM orders_main WHERE id = 1;\n"
            "UPDATE orders_main SET status = 'half_cut"
        ).encode("utf-8")
        report = self.suite.verify_chunk_equivalence(broken, seed=202, random_trials=4)
        self.assertTrue(report.equivalent)
        self.assertEqual(report.whole_outcome.approved_count, 1)
        self.assertGreaterEqual(report.whole_outcome.blocked_count, 1)

    def test_benchmark_reports_throughput_tail_latency_and_bounded_memory(self) -> None:
        bench = self.suite.run_benchmark(chunk_count=400, chunk_size=80)
        self.assertEqual(bench.chunks_processed, 400)
        self.assertGreater(bench.statements_processed, 50)
        self.assertGreater(bench.chunks_per_sec, 0.0)
        self.assertGreaterEqual(bench.p95_chunk_us, bench.p50_chunk_us)
        self.assertGreater(bench.peak_memory_bytes, 0)
        self.assertTrue(bench.bounded_memory_ok)

    def test_adversarial_fuzz_passes_with_zero_equivalence_failures(self) -> None:
        fuzz = self.suite.run_adversarial_fuzz(seed=77, iterations=24)
        self.assertTrue(fuzz.passed)
        self.assertEqual(fuzz.equivalence_failures, 0)
        self.assertGreater(fuzz.total_quarantined, 0)
        self.assertGreater(fuzz.resync_recoveries, 0)
        self.assertIn("ERR_SQLI_TAUTOLOGY", fuzz.error_code_counts)
        self.assertIn("ERR_STALE_POLICY_VERSION", fuzz.error_code_counts)

    def test_custom_frozen_policy_blocks_all_mutations_consistently(self) -> None:
        frozen = PolicySnapshot(
            policy_version=5,
            revision=5,
            max_lock_risk_score=60,
            allow_early_emit_select=True,
            require_where_on_mutation=True,
            freeze_window_active=True,
            protected_tables=(
                ProtectedTableRule("orders_main", ("SELECT", "UPDATE"), max_lock_risk=45),
            ),
        )
        sql = (
            "SELECT id FROM orders_main WHERE id = 1;\n"
            "UPDATE orders_main SET status = 'ok' WHERE id = 1;\n"
        ).encode("utf-8")
        report = self.suite.verify_chunk_equivalence(sql, seed=9, random_trials=3, policy=frozen)
        self.assertTrue(report.equivalent)
        self.assertEqual(report.whole_outcome.approved_count, 1)
        self.assertEqual(report.whole_outcome.blocked_count, 1)

    def test_empty_stream_equivalence(self) -> None:
        report = self.suite.verify_chunk_equivalence(b"", seed=1, random_trials=2)
        self.assertTrue(report.equivalent)
        self.assertEqual(report.whole_outcome.approved_count, 0)
        self.assertEqual(report.whole_outcome.blocked_count, 0)


if __name__ == "__main__":
    unittest.main()
