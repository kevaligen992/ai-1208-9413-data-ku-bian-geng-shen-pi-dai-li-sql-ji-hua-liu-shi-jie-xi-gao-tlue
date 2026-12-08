"""Command-line interface for demo, benchmark, adversarial fuzz, and HTTP server."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile

from .dba_catalog import PolicyUpdateRequest
from .replay_suite import SqlReplaySuite
from .runtime import load_runtime_from_env
from .server import create_http_server

_DEFAULT_DEMO_SQL = (
    b"\xef\xbb\xbf"
    + (
        "-- @plan_id=plan-orders-sync-01\n"
        "-- @env=production\n"
        "-- 审批单备注：更新订单状态；注释内分号不切分\n"
        "BEGIN;\n"
        "SELECT id, \"订单金额\" FROM orders_main WHERE status = 'pending;hold';\n"
        "UPDATE orders_main SET status = 'settled', note = 'ok''s;done' WHERE id = 10042;\n"
        "/* 外层注释 /* 嵌套注释; ALTER TABLE prod_ledger DROP COLUMN amount; */ 结束 */\n"
        "CREATE FUNCTION fn_sync_note() RETURNS text AS $fn$\n"
        "BEGIN\n"
        "  RETURN 'body;with;semicolons';\n"
        "END;\n"
        "$fn$ LANGUAGE plpgsql;\n"
        "DELETE FROM prod_ledger;\n"
        "UPDATE orders_main SET status = 'all_rows';\n"
        "COMMIT;\n"
    ).encode("utf-8")
)


def run_demo(data_dir: str | None = None) -> dict[str, object]:
    """Execute end-to-end streaming SQL demo including policy version propagation."""
    tmp_ctx = tempfile.TemporaryDirectory() if data_dir is None else None
    resolved_dir = data_dir or (tmp_ctx.name if tmp_ctx is not None else "/tmp/ddl_guard_demo")
    runtime = load_runtime_from_env(data_dir=resolved_dir)
    try:
        fixture_path = Path(__file__).resolve().parents[2] / "fixtures" / "sample_workload.json"
        if fixture_path.is_file():
            fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
            plan_sql = fixture["plans"][0]["sql"].encode("utf-8")
            ticket_id = str(fixture.get("ticket_id", "CHG-2026-9413"))
        else:
            plan_sql = _DEFAULT_DEMO_SQL
            ticket_id = "CHG-2026-9413"

        runtime.open_ticket(ticket_id, environment="production", plan_id="plan-orders-sync-01")

        # Stream in small 17-byte chunks to exercise UTF-8 and lexical boundary stitching
        chunk_size = 17
        chunks = [plan_sql[i : i + chunk_size] for i in range(0, len(plan_sql), chunk_size)]
        for idx, piece in enumerate(chunks):
            runtime.ingest_chunk(ticket_id, piece, seq=idx, eof=(idx == len(chunks) - 1))

        summary = runtime.get_ticket_statements(ticket_id)

        # Demonstrate cross-module policy version & freeze-window propagation on a second ticket
        policy_v1 = runtime.get_active_policy()
        runtime.open_ticket("CHG-STALE-CHECK", environment="production", plan_id="plan-stale-02")
        policy_v2 = runtime.update_table_policy(
            PolicyUpdateRequest(
                expected_revision=policy_v1.revision,
                freeze_window_active=True,
                updated_by="demo-operator",
            )
        )
        stale_res = runtime.ingest_chunk(
            "CHG-STALE-CHECK",
            b"UPDATE orders_main SET status = 'x' WHERE id = 7;\n",
            seq=0,
            eof=True,
            rebind_active_policy=False,
        )

        # Verify 1-byte / random-cut / whole equivalence on the demo plan
        suite = SqlReplaySuite(policy=policy_v1)
        eq_report = suite.verify_chunk_equivalence(plan_sql, seed=9413, random_trials=4)

        return {
            "command": "demo",
            "ticket_id": ticket_id,
            "chunks_streamed": len(chunks),
            "approved_count": len(summary["approved_statements"]),
            "blocked_count": len(summary["blocked_operations"]),
            "approved_kinds": [s["statement_kind"] for s in summary["approved_statements"]],
            "blocked_error_codes": [b["error_code"] for b in summary["blocked_operations"]],
            "chunk_equivalence": eq_report.to_dict(),
            "policy_propagation": {
                "initial_version": policy_v1.policy_version,
                "updated_version": policy_v2.policy_version,
                "freeze_window_active": policy_v2.freeze_window_active,
                "stale_ticket_blocked_codes": [
                    b["error_code"] for b in stale_res["blocked_operations"]
                ],
            },
        }
    finally:
        runtime.close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def run_bench(*, chunks: int = 1500, chunk_size: int = 96) -> dict[str, object]:
    """Run throughput, P95 latency, and tracemalloc benchmark."""
    suite = SqlReplaySuite()
    report = suite.run_benchmark(chunk_count=chunks, chunk_size=chunk_size)
    return {"command": "bench", "benchmark": report.to_dict()}


def run_fuzz(*, seed: int = 42, iterations: int = 48) -> dict[str, object]:
    """Run adversarial SQL fuzzer and arbitrary chunk-split verifier."""
    suite = SqlReplaySuite()
    report = suite.run_adversarial_fuzz(seed=seed, iterations=iterations)
    return {"command": "fuzz", "fuzz": report.to_dict()}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ddl-guard-stream",
        description="Incremental SQL execution plan parser and high-risk table write guard",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run end-to-end streaming SQL approval demo")
    p_demo.add_argument("--data-dir", default=None, help="Optional SQLite WAL directory")

    p_bench = sub.add_parser("bench", help="Run throughput, P95, and tracemalloc benchmark")
    p_bench.add_argument("--chunks", type=int, default=1500, help="Number of chunks to stream")
    p_bench.add_argument("--items", type=int, default=None, help="Alias for --chunks")
    p_bench.add_argument("--chunk-size", type=int, default=96, help="Bytes per chunk")

    p_fuzz = sub.add_parser("fuzz", help="Run adversarial SQL fuzzer and split-equivalence suite")
    p_fuzz.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed")
    p_fuzz.add_argument("--iterations", type=int, default=48, help="Number of adversarial plans")

    p_serve = sub.add_parser("serve", help="Run ThreadingHTTPServer API")
    p_serve.add_argument("--host", default="0.0.0.0", help="Bind host")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port")
    p_serve.add_argument("--data-dir", default=None, help="Optional SQLite WAL directory")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        payload = run_demo(data_dir=args.data_dir)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.command == "bench":
        total_chunks = args.items if args.items is not None else args.chunks
        payload = run_bench(chunks=total_chunks, chunk_size=args.chunk_size)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.command == "fuzz":
        payload = run_fuzz(seed=args.seed, iterations=args.iterations)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if payload["fuzz"]["passed"] else 1

    if args.command == "serve":
        runtime = load_runtime_from_env(data_dir=args.data_dir)
        server = create_http_server(host=args.host, port=args.port, runtime=runtime)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            runtime.close()
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
