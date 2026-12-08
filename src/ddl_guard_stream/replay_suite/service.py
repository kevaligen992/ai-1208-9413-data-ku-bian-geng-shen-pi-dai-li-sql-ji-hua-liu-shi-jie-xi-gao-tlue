"""Equivalence replay, performance benchmark, and adversarial SQL stream fuzzer."""

from __future__ import annotations

import random
import time
import tracemalloc

from ..blocked_ops.service import BlockedOpsQuarantine
from ..change_fsm.service import ChangePlanFsm
from ..dba_catalog.contracts import PolicySnapshot, ProtectedTableRule
from ..plan_stream.contracts import StreamLimits
from ..plan_stream.service import PlanStreamIntake
from ..sql_scanner.service import IncrementalSqlScanner
from ..table_shield.service import TableWriteShield
from .contracts import BenchmarkReport, EquivalenceReport, FuzzReport, ReplayOutcome

_DEFAULT_POLICY = PolicySnapshot(
    policy_version=2,
    revision=2,
    max_lock_risk_score=60,
    allow_early_emit_select=True,
    require_where_on_mutation=True,
    freeze_window_active=False,
    protected_tables=(
        ProtectedTableRule("prod_ledger", ("SELECT",), max_lock_risk=20),
        ProtectedTableRule("user_balance", ("SELECT", "INSERT"), max_lock_risk=30),
        ProtectedTableRule("orders_main", ("SELECT", "INSERT", "UPDATE"), max_lock_risk=45),
        ProtectedTableRule("audit_events", ("SELECT", "INSERT"), max_lock_risk=15),
    ),
)


class SqlReplaySuite:
    """Verifies chunk-split invariance, measures latency/memory, and runs SQL fuzzing."""

    def __init__(self, policy: PolicySnapshot | None = None) -> None:
        self._policy = policy or _DEFAULT_POLICY
        self._shield = TableWriteShield()

    def replay_chunks(
        self,
        chunks: list[bytes],
        *,
        strategy: str = "custom",
        policy: PolicySnapshot | None = None,
        ticket_id: str = "replay-ticket",
    ) -> ReplayOutcome:
        """Execute a byte chunk sequence through intake, scanner, FSM, shield, and quarantine."""
        active_policy = policy or self._policy
        limits = StreamLimits(max_queue_bytes=1024 * 1024, max_chunk_bytes=262144, max_pending_chunks=4096)
        intake = PlanStreamIntake(limits=limits)
        intake.open_ticket(ticket_id, environment="production")

        scanner = IncrementalSqlScanner(strip_bom=True)
        fsm = ChangePlanFsm(policy_version=active_policy.policy_version, ticket_revision=1)
        quarantine = BlockedOpsQuarantine()

        stmt_sigs: list[tuple[object, ...]] = []
        quarantine_sigs: list[tuple[object, ...]] = []
        approved = 0
        blocked = 0
        fault_seq = 0

        total_chunks = len(chunks)
        for idx, raw in enumerate(chunks):
            is_eof = idx == total_chunks - 1
            intake.enqueue(ticket_id, raw, seq=idx, eof=is_eof)
            drained = intake.drain(ticket_id)
            for env in drained:
                scan_res = scanner.feed_bytes(env.payload, eof=env.eof)
                for fault in scan_res.faults:
                    entry = quarantine.quarantine_lexical_fault(
                        ticket_id=ticket_id,
                        plan_id=fsm.header.plan_id,
                        stmt_index=fault_seq,
                        policy_version=active_policy.policy_version,
                        fault=fault,
                    )
                    fault_seq += 1
                    blocked += 1
                    quarantine_sigs.append(
                        (entry.category.value, entry.error_code, entry.byte_start, entry.byte_end)
                    )

                fsm_res = fsm.feed_tokens(scan_res.tokens, eof=env.eof)
                for stmt in fsm_res.statements:
                    finding = quarantine.inspect_injection(stmt)
                    if finding is not None:
                        entry = quarantine.quarantine_security_finding(
                            ticket_id=ticket_id,
                            stmt=stmt,
                            finding=finding,
                            policy_version=active_policy.policy_version,
                        )
                        blocked += 1
                        quarantine_sigs.append(
                            (entry.category.value, entry.error_code, stmt.stmt_index, stmt.stmt_sha256)
                        )
                        stmt_sigs.append(
                            (
                                stmt.stmt_index,
                                stmt.kind.value,
                                stmt.target_tables,
                                stmt.stmt_sha256,
                                stmt.byte_start,
                                stmt.byte_end,
                                "BLOCK",
                                finding.code.value,
                            )
                        )
                        continue

                    verdict = self._shield.evaluate(stmt, active_policy)
                    if verdict.allowed:
                        approved += 1
                    else:
                        blocked += 1
                        entry = quarantine.quarantine_policy_verdict(
                            ticket_id=ticket_id,
                            stmt=stmt,
                            verdict=verdict,
                        )
                        quarantine_sigs.append(
                            (entry.category.value, entry.error_code, stmt.stmt_index, stmt.stmt_sha256)
                        )
                    stmt_sigs.append(
                        (
                            stmt.stmt_index,
                            stmt.kind.value,
                            stmt.target_tables,
                            stmt.stmt_sha256,
                            stmt.byte_start,
                            stmt.byte_end,
                            verdict.action.value,
                            verdict.reason_code.value,
                        )
                    )

                for trunc in fsm_res.truncated:
                    entry = quarantine.quarantine_truncated_statement(
                        ticket_id=ticket_id,
                        event=trunc,
                    )
                    blocked += 1
                    quarantine_sigs.append(
                        (entry.category.value, entry.error_code, trunc.stmt_index, trunc.byte_start)
                    )

        return ReplayOutcome(
            strategy=strategy,
            chunk_count=total_chunks,
            statement_signatures=tuple(stmt_sigs),
            quarantine_signatures=tuple(quarantine_sigs),
            approved_count=approved,
            blocked_count=blocked,
            final_tx_depth=fsm.tx_depth,
        )

    def verify_chunk_equivalence(
        self,
        plan_bytes: bytes,
        *,
        seed: int = 42,
        random_trials: int = 5,
        policy: PolicySnapshot | None = None,
    ) -> EquivalenceReport:
        """Assert whole-plan, 1-byte, and random-cut chunkings produce identical results."""
        active_policy = policy or self._policy
        whole_chunks = [plan_bytes] if plan_bytes else [b""]
        one_byte_chunks = [plan_bytes[i : i + 1] for i in range(len(plan_bytes))] or [b""]

        whole_outcome = self.replay_chunks(whole_chunks, strategy="whole", policy=active_policy)
        one_byte_outcome = self.replay_chunks(one_byte_chunks, strategy="1-byte", policy=active_policy)

        mismatches: list[str] = []
        if whole_outcome.canonical_tuple() != one_byte_outcome.canonical_tuple():
            mismatches.append("1-byte split diverged from whole-plan baseline")

        rng = random.Random(seed)
        for trial in range(random_trials):
            rand_chunks = self._random_partition(plan_bytes, rng)
            rand_outcome = self.replay_chunks(
                rand_chunks,
                strategy=f"random-{trial}",
                policy=active_policy,
            )
            if rand_outcome.canonical_tuple() != whole_outcome.canonical_tuple():
                mismatches.append(f"random trial {trial} diverged from whole-plan baseline")

        return EquivalenceReport(
            equivalent=len(mismatches) == 0,
            plan_bytes=len(plan_bytes),
            trials_executed=2 + random_trials,
            whole_outcome=whole_outcome,
            one_byte_outcome=one_byte_outcome,
            mismatches=tuple(mismatches),
        )

    def run_benchmark(
        self,
        *,
        chunk_count: int = 1500,
        chunk_size: int = 96,
        policy: PolicySnapshot | None = None,
    ) -> BenchmarkReport:
        """Benchmark incremental streaming throughput, tail latency, and tracemalloc peak."""
        active_policy = policy or self._policy
        target_bytes = max(1, chunk_count) * max(16, chunk_size)
        sample_unit = (
            "-- @plan_id=bench-plan\n"
            "-- 批量订单状态同步；分号在注释内\n"
            "SELECT id, \"订单金额\" FROM orders_main WHERE status = 'open;wait';\n"
            "UPDATE orders_main SET status = 'done', memo = 'it''s;ok' WHERE id = 99;\n"
            "/* 嵌套注释 /* DROP TABLE prod_ledger; */ 外层 */\n"
            "INSERT INTO audit_events (kind, body) VALUES ('sync', $$payload;with;semi$$);\n"
        ).encode("utf-8")

        chunks: list[bytes] = []
        buf = bytearray()
        while len(buf) < target_bytes:
            buf.extend(sample_unit)
        full_stream = bytes(buf[:target_bytes])
        for idx in range(0, len(full_stream), chunk_size):
            chunks.append(full_stream[idx : idx + chunk_size])
        chunks = chunks[:chunk_count]

        scanner = IncrementalSqlScanner(strip_bom=True)
        fsm = ChangePlanFsm(policy_version=active_policy.policy_version, ticket_revision=1)
        quarantine = BlockedOpsQuarantine()

        latencies_us: list[float] = []
        approved = 0
        blocked = 0
        total_stmts = 0

        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        tracemalloc.reset_peak()

        t_start = time.perf_counter()
        last_idx = len(chunks) - 1
        for idx, piece in enumerate(chunks):
            c_start = time.perf_counter()
            is_eof = idx == last_idx
            scan_res = scanner.feed_bytes(piece, eof=is_eof)
            fsm_res = fsm.feed_tokens(scan_res.tokens, eof=is_eof)
            for stmt in fsm_res.statements:
                total_stmts += 1
                finding = quarantine.inspect_injection(stmt)
                if finding is not None:
                    blocked += 1
                    continue
                verdict = self._shield.evaluate(stmt, active_policy)
                if verdict.allowed:
                    approved += 1
                else:
                    blocked += 1
            for _ in fsm_res.truncated:
                blocked += 1
            latencies_us.append((time.perf_counter() - c_start) * 1_000_000.0)

        elapsed_s = max(time.perf_counter() - t_start, 1e-9)
        current_mem, peak_mem = tracemalloc.get_traced_memory()
        if not was_tracing:
            tracemalloc.stop()

        latencies_us.sort()
        p50 = latencies_us[int(0.50 * (len(latencies_us) - 1))] if latencies_us else 0.0
        p95 = latencies_us[int(0.95 * (len(latencies_us) - 1))] if latencies_us else 0.0
        max_us = latencies_us[-1] if latencies_us else 0.0
        total_bytes = sum(len(c) for c in chunks)

        return BenchmarkReport(
            chunks_processed=len(chunks),
            bytes_processed=total_bytes,
            statements_processed=total_stmts,
            approved_count=approved,
            blocked_count=blocked,
            elapsed_ms=elapsed_s * 1000.0,
            chunks_per_sec=len(chunks) / elapsed_s,
            statements_per_sec=total_stmts / elapsed_s,
            mb_per_sec=(total_bytes / (1024.0 * 1024.0)) / elapsed_s,
            p50_chunk_us=p50,
            p95_chunk_us=p95,
            max_chunk_us=max_us,
            peak_memory_bytes=peak_mem,
            current_memory_bytes=current_mem,
            bounded_memory_ok=peak_mem < 32 * 1024 * 1024,
        )

    def run_adversarial_fuzz(
        self,
        *,
        seed: int = 42,
        iterations: int = 40,
        policy: PolicySnapshot | None = None,
    ) -> FuzzReport:
        """Run adversarial SQL corpus with random chunking, fault isolation, and resync."""
        active_policy = policy or self._policy
        rng = random.Random(seed)
        quarantine = BlockedOpsQuarantine()

        corpus_generators = [
            self._case_utf8_bom_and_cjk,
            self._case_nested_comments_and_dollar,
            self._case_unclosed_quote_and_resync,
            self._case_unclosed_block_comment,
            self._case_truncated_eof_mutation,
            self._case_sqli_and_protected_table,
            self._case_stale_policy_header,
            self._case_invalid_utf8_bytes,
        ]

        eq_failures = 0
        total_stmts = 0
        total_approved = 0
        total_quarantined = 0
        resync_recoveries = 0
        error_counts: dict[str, int] = {}

        for idx in range(iterations):
            gen = corpus_generators[idx % len(corpus_generators)]
            payload, expect_resync = gen(idx, rng)
            eq = self.verify_chunk_equivalence(
                payload,
                seed=seed + idx,
                random_trials=2,
                policy=active_policy,
            )
            if not eq.equivalent:
                eq_failures += 1

            outcome = eq.whole_outcome
            total_stmts += len(outcome.statement_signatures)
            total_approved += outcome.approved_count
            total_quarantined += len(outcome.quarantine_signatures)
            for qsig in outcome.quarantine_signatures:
                err_code = str(qsig[1])
                error_counts[err_code] = error_counts.get(err_code, 0) + 1

            if expect_resync:
                resync = quarantine.resync_raw_tail(payload)
                if resync.recovered:
                    resync_recoveries += 1

        return FuzzReport(
            seed=seed,
            iterations=iterations,
            equivalence_failures=eq_failures,
            total_statements_evaluated=total_stmts,
            total_approved=total_approved,
            total_quarantined=total_quarantined,
            resync_recoveries=resync_recoveries,
            error_code_counts=error_counts,
            passed=(eq_failures == 0 and total_quarantined > 0),
        )

    @staticmethod
    def _random_partition(data: bytes, rng: random.Random) -> list[bytes]:
        if not data:
            return [b""]
        parts: list[bytes] = []
        pos = 0
        total = len(data)
        while pos < total:
            step = rng.randint(1, min(19, total - pos))
            parts.append(data[pos : pos + step])
            pos += step
        return parts

    @staticmethod
    def _case_utf8_bom_and_cjk(idx: int, rng: random.Random) -> tuple[bytes, bool]:
        sql = (
            f"-- @plan_id=fuzz-cjk-{idx}\n"
            f"-- 中文注释：金额校准；不切分 {rng.randint(1, 999)}\n"
            f'SELECT id, "订单金额", "备注_🔥" FROM orders_main WHERE note = \'正常;值\'\'ok\';\n'
        )
        return b"\xef\xbb\xbf" + sql.encode("utf-8"), False

    @staticmethod
    def _case_nested_comments_and_dollar(idx: int, rng: random.Random) -> tuple[bytes, bool]:
        tag = f"tag{idx % 5}"
        sql = (
            f"-- @plan_id=fuzz-nest-{idx}\n"
            f"/* level1 /* level2; DROP TABLE prod_ledger; */ back1 */\n"
            f"INSERT INTO audit_events (k, v) VALUES ('d{rng.randint(1, 9)}', ${tag}$a;b;c${tag}$);\n"
        )
        return sql.encode("utf-8"), False

    @staticmethod
    def _case_unclosed_quote_and_resync(idx: int, _rng: random.Random) -> tuple[bytes, bool]:
        sql = (
            f"-- @plan_id=fuzz-unclosed-{idx}\n"
            f"SELECT 'unterminated_literal_without_quote\n"
            f"SELECT id FROM orders_main WHERE id = {idx};\n"
        )
        return sql.encode("utf-8"), True

    @staticmethod
    def _case_unclosed_block_comment(idx: int, _rng: random.Random) -> tuple[bytes, bool]:
        sql = (
            f"-- @plan_id=fuzz-block-{idx}\n"
            f"SELECT id FROM orders_main WHERE id = 1;\n"
            f"/* outer /* inner unclosed comment without end\n"
            f"SELECT id FROM orders_main;\n"
        )
        return sql.encode("utf-8"), True

    @staticmethod
    def _case_truncated_eof_mutation(idx: int, _rng: random.Random) -> tuple[bytes, bool]:
        sql = (
            f"-- @plan_id=fuzz-trunc-{idx}\n"
            f"BEGIN;\n"
            f"UPDATE orders_main SET status = 'pending' WHERE id = {idx}"
        )
        return sql.encode("utf-8"), False

    @staticmethod
    def _case_sqli_and_protected_table(idx: int, _rng: random.Random) -> tuple[bytes, bool]:
        sql = (
            f"-- @plan_id=fuzz-sqli-{idx}\n"
            f"SELECT * FROM orders_main WHERE id = {idx} OR 1 = 1;\n"
            f"DELETE FROM prod_ledger;\n"
            f"UPDATE orders_main SET status = 'all';\n"
            f"SELECT pg_sleep(5);\n"
            f"SELECT id FROM orders_main WHERE id = {idx};\n"
        )
        return sql.encode("utf-8"), False

    @staticmethod
    def _case_stale_policy_header(idx: int, _rng: random.Random) -> tuple[bytes, bool]:
        sql = (
            f"-- @plan_id=fuzz-stale-{idx}\n"
            f"-- @policy_version=1\n"
            f"UPDATE orders_main SET status = 'ok' WHERE id = {idx};\n"
        )
        return sql.encode("utf-8"), False

    @staticmethod
    def _case_invalid_utf8_bytes(idx: int, _rng: random.Random) -> tuple[bytes, bool]:
        prefix = f"-- @plan_id=fuzz-badutf-{idx}\nSELECT '".encode("utf-8")
        bad = b"\xff\xfe\x80"
        suffix = b"' FROM orders_main;\n"
        return prefix + bad + suffix, False
