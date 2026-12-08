"""Regression tests for resumable chunk upload, restart reconciliation, and
exactly-once retry semantics described by the change-ticket streaming contract.

These tests exercise the public runtime and HTTP interfaces only. The latency
budget (short-ticket P95 <= 50 ms while a long ticket occupies the ingress) is
validated by the dedicated benchmark harness/scratch load checks; the structural
fairness guarantee (per-ticket locks, no global head-of-line lock) is covered here
by concurrent long/short ticket traffic completing without errors or duplication.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from ddl_guard_stream.plan_stream import IntakeErrorCode, StreamIntakeError, StreamLimits
from ddl_guard_stream.runtime import DdlGuardRuntime
from ddl_guard_stream.server import create_http_server


# A plan whose cuts deliberately land inside a 3-byte CJK char, a 4-byte emoji,
# a doubled-quote escape (''), a dollar-quote delimiter, and nested comments.
RESUME_PLAN = (
    "-- @plan_id=resume-regression-01\n"
    "-- 中文审批单 🔥 金额校准；注释里的;不切分\n"
    "SELECT id, \"订单金额\" FROM orders_main "
    "WHERE note = '正常;值''ok' AND emoji = '😀';\n"
    "UPDATE orders_main SET status = 'done', memo = 'it''s;ok' WHERE id = 10042;\n"
    "INSERT INTO audit_events (kind, body) VALUES ('sync', $tag$a;b;c''d$tag$);\n"
    "/* 外层 /* 内层; DROP TABLE prod_ledger; */ 结束 */\n"
    "DELETE FROM prod_ledger WHERE id = 1;\n"
).encode("utf-8")


def _nasty_chunks(data: bytes) -> list[bytes]:
    """Partition at every lexical/UTF-8 danger boundary plus a few mid points."""
    cuts = {0, len(data)}
    needles = (
        "中文".encode(),
        "🔥".encode(),
        "😀".encode(),
        "订单金额".encode(),
        "it''s".encode(),
        "值''ok".encode(),
        "$tag$".encode(),
        "$$".encode(),
        "/*".encode(),
        "*/".encode(),
    )
    for needle in needles:
        start = 0
        while True:
            idx = data.find(needle, start)
            if idx < 0:
                break
            for offset in (0, 1, len(needle) - 1, len(needle)):
                pos = idx + offset
                if 0 < pos < len(data):
                    cuts.add(pos)
            start = idx + 1
    for frac in (1, 4, 2, 3):
        pos = (len(data) * frac) // 4
        if 0 < pos < len(data):
            cuts.add(pos)
    bounds = sorted(cuts)
    return [data[bounds[i] : bounds[i + 1]] for i in range(len(bounds) - 1)]


def _ledger_signature(runtime: DdlGuardRuntime, ticket_id: str):
    summary = runtime.get_ticket_statements(ticket_id)
    approved = [
        (item["stmt_index"], item["statement_kind"], item["stmt_sha256"], item["sql_text"])
        for item in summary["approved_statements"]
    ]
    blocked = [
        (item["stmt_index"], item["error_code"])
        for item in summary["blocked_operations"]
    ]
    return approved, blocked


class TestResumableUploadRuntime(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _whole_baseline(self) -> tuple[list, list, dict]:
        baseline_dir = tempfile.mkdtemp(dir=self._tmp.name)
        baseline = DdlGuardRuntime(data_dir=baseline_dir)
        try:
            baseline.open_ticket("BASE", plan_id="resume-regression-01")
            baseline.ingest_chunk("BASE", RESUME_PLAN, seq=0, eof=True)
            approved, blocked = _ledger_signature(baseline, "BASE")
            reconciliation = baseline.reconcile_ticket("BASE")
            self.assertTrue(reconciliation["matched"], msg=str(reconciliation["mismatches"]))
            return approved, blocked, reconciliation
        finally:
            baseline.close()

    def test_restart_resume_at_danger_boundaries_matches_whole_plan(self) -> None:
        chunks = _nasty_chunks(RESUME_PLAN)
        self.assertGreater(len(chunks), 8)
        approved0, blocked0, _ = self._whole_baseline()

        # Restart after several different break points, including boundaries that
        # sit inside a half multi-byte char or an escaped/delimited lexical state.
        for restart_after in (2, len(chunks) // 2, len(chunks) - 2):
            data_dir = tempfile.mkdtemp(dir=self._tmp.name)
            first = DdlGuardRuntime(data_dir=data_dir)
            try:
                first.open_ticket("T", plan_id="resume-regression-01")
                for idx, piece in enumerate(chunks[:restart_after]):
                    first.ingest_chunk("T", piece, seq=idx, eof=False)
                manifest = first.get_ticket_statements("T")["resume"]
                self.assertEqual(manifest["next_seq"], restart_after)
                self.assertEqual(manifest["next_byte_offset"], sum(map(len, chunks[:restart_after])))
            finally:
                first.close()

            # Simulate process restart: brand-new runtime over the same SQLite dir.
            resumed = DdlGuardRuntime(data_dir=data_dir)
            try:
                manifest = resumed.get_ticket_statements("T")["resume"]
                self.assertEqual(manifest["next_seq"], restart_after)
                for idx in range(restart_after, len(chunks)):
                    is_eof = idx == len(chunks) - 1
                    resumed.ingest_chunk("T", chunks[idx], seq=idx, eof=is_eof)

                approved, blocked = _ledger_signature(resumed, "T")
                self.assertEqual(approved, approved0, msg=f"restart K={restart_after}")
                self.assertEqual(blocked, blocked0, msg=f"restart K={restart_after}")
                report = resumed.reconcile_ticket("T")
                self.assertTrue(report["matched"], msg=str(report["mismatches"]))
                self.assertEqual(
                    report["plan_sha256"],
                    hashlib.sha256(RESUME_PLAN).hexdigest(),
                )
            finally:
                resumed.close()

    def test_retry_of_confirmed_chunk_returns_same_receipt_and_effect_once(self) -> None:
        runtime = DdlGuardRuntime(data_dir=self._tmp.name)
        try:
            runtime.open_ticket("DUP", plan_id="p-dup")
            chunk = b"SELECT id FROM orders_main WHERE id = 42;\n"
            first = runtime.ingest_chunk("DUP", chunk, seq=0, eof=False)
            self.assertFalse(first["approved_statements"][0]["deduplicated"])

            responses: list[dict] = []
            errors: list[BaseException] = []

            def retry() -> None:
                try:
                    responses.append(runtime.ingest_chunk("DUP", chunk, seq=0, eof=False))
                except BaseException as exc:  # pragma: no cover - asserted below
                    errors.append(exc)

            threads = [threading.Thread(target=retry) for _ in range(12)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)

            self.assertEqual(errors, [])
            self.assertEqual(len(responses), 12)
            for response in responses:
                self.assertTrue(response["replayed"])
                self.assertTrue(response["duplicate"])
                self.assertTrue(response["receipt"]["deduplicated"])
                self.assertEqual(response["receipt"]["chunk_sha256"], first["receipt"]["chunk_sha256"])
                self.assertTrue(all(item["deduplicated"] for item in response["approved_statements"]))

            ledger = runtime.catalog.list_approved_statements("DUP")
            self.assertEqual(len(ledger), 1)
            self.assertEqual(runtime.catalog.get_ticket("DUP").statements_approved, 1)
            chunks = runtime.catalog.list_chunks("DUP")
            self.assertEqual([chunk_row.seq for chunk_row in chunks], [0])
        finally:
            runtime.close()

    def test_concurrent_first_upload_same_seq_takes_effect_once(self) -> None:
        runtime = DdlGuardRuntime(data_dir=self._tmp.name)
        try:
            runtime.open_ticket("RACE", plan_id="p-race")
            chunk = b"SELECT id FROM orders_main WHERE id = 7;\n"
            barrier = threading.Barrier(12)
            outcomes: list[tuple[bool, int]] = []
            errors: list[BaseException] = []

            def worker() -> None:
                barrier.wait()
                try:
                    result = runtime.ingest_chunk("RACE", chunk, seq=0, eof=False)
                    outcomes.append((bool(result.get("replayed")), len(result["approved_statements"])))
                except BaseException as exc:  # pragma: no cover - asserted below
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(12)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)

            self.assertEqual(errors, [])
            self.assertEqual(len(outcomes), 12)
            new_winners = [item for item in outcomes if not item[0]]
            self.assertEqual(len(new_winners), 1, msg=str(outcomes))
            self.assertTrue(all(count == 1 for _, count in outcomes))
            self.assertEqual(len(runtime.catalog.list_approved_statements("RACE")), 1)
            self.assertEqual(runtime.catalog.get_ticket("RACE").statements_approved, 1)
        finally:
            runtime.close()

    def test_sequence_gap_and_payload_mismatch_are_rejected(self) -> None:
        runtime = DdlGuardRuntime(data_dir=self._tmp.name)
        try:
            runtime.open_ticket("SEQ", plan_id="p-seq")
            with self.assertRaises(StreamIntakeError) as ctx:
                runtime.ingest_chunk("SEQ", b"SELECT 1;\n", seq=2)
            self.assertEqual(ctx.exception.code, IntakeErrorCode.ERR_SEQUENCE_MISMATCH)

            runtime.ingest_chunk("SEQ", b"SELECT id FROM orders_main WHERE id = 1;\n", seq=0)
            # Same seq with different bytes is a conflict, not a silent reprocess.
            from ddl_guard_stream.dba_catalog import CatalogError, CatalogErrorCode

            with self.assertRaises(CatalogError) as ctx2:
                runtime.ingest_chunk("SEQ", b"SELECT id FROM orders_main WHERE id = 2;\n", seq=0)
            self.assertEqual(ctx2.exception.code, CatalogErrorCode.ERR_CHUNK_PAYLOAD_MISMATCH)
        finally:
            runtime.close()

    def test_concurrent_short_tickets_succeed_while_long_chunk_processes(self) -> None:
        runtime = DdlGuardRuntime(
            data_dir=self._tmp.name,
            limits=StreamLimits(
                max_queue_bytes=64 * 1024 * 1024,
                max_chunk_bytes=1024 * 1024,
                max_pending_chunks=4096,
            ),
        )
        try:
            runtime.open_ticket("LONG")
            short_ids = [f"SHORT-{i}" for i in range(24)]
            for ticket_id in short_ids:
                runtime.open_ticket(ticket_id)

            long_chunk = b"SELECT id FROM orders_main WHERE id = 1;\n" * 300
            long_error: list[BaseException] = []

            def long_worker() -> None:
                try:
                    runtime.ingest_chunk("LONG", long_chunk, seq=0, eof=False)
                except BaseException as exc:  # pragma: no cover - asserted below
                    long_error.append(exc)

            long_thread = threading.Thread(target=long_worker)
            long_thread.start()
            results: list[bool] = []
            errors: list[BaseException] = []

            def short_worker(index: int) -> None:
                try:
                    result = runtime.ingest_chunk(
                        short_ids[index],
                        f"SELECT id FROM orders_main WHERE id = {index};\n".encode(),
                        seq=0,
                        eof=True,
                    )
                    results.append(len(result["approved_statements"]) == 1)
                except BaseException as exc:  # pragma: no cover - asserted below
                    errors.append(exc)

            threads = [threading.Thread(target=short_worker, args=(i,)) for i in range(len(short_ids))]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            long_thread.join(timeout=10)

            self.assertEqual(long_error, [])
            self.assertEqual(errors, [])
            self.assertEqual(len(results), len(short_ids))
            self.assertTrue(all(results))
            for ticket_id in short_ids:
                self.assertEqual(len(runtime.catalog.list_approved_statements(ticket_id)), 1)
        finally:
            runtime.close()


class TestResumableUploadHttpRestart(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.runtime = DdlGuardRuntime(data_dir=self._tmp.name)
        self.server = create_http_server(host="127.0.0.1", port=0, runtime=self.runtime)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.runtime.close()
        self._thread.join(timeout=3)
        self._tmp.cleanup()

    def _request(self, method: str, path: str, payload: dict | None = None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_http_restart_resume_retry_receipt_and_reconcile(self) -> None:
        chunks = _nasty_chunks(RESUME_PLAN)
        code, opened = self._request(
            "POST", "/api/v1/tickets",
            {"ticket_id": "HTTP-RESUME", "environment": "production", "plan_id": "resume-regression-01"},
        )
        self.assertEqual(code, 201, msg=opened)

        restart_after = max(3, len(chunks) // 2)
        for idx, piece in enumerate(chunks[:restart_after]):
            code, body = self._request(
                "POST", "/api/v1/tickets/HTTP-RESUME/chunks",
                {
                    "chunk": base64.b64encode(piece).decode("ascii"),
                    "encoding": "base64",
                    "seq": idx,
                    "eof": False,
                },
            )
            self.assertEqual(code, 200, msg=body)

        code, snapshot = self._request("GET", "/api/v1/tickets/HTTP-RESUME/statements")
        self.assertEqual(code, 200)
        self.assertEqual(snapshot["resume"]["next_seq"], restart_after)

        # Baseline whole-plan ledger in an independent data directory.
        baseline_dir = tempfile.mkdtemp(dir=self._tmp.name)
        baseline = DdlGuardRuntime(data_dir=baseline_dir)
        try:
            baseline.open_ticket("BASE", plan_id="resume-regression-01")
            baseline.ingest_chunk("BASE", RESUME_PLAN, seq=0, eof=True)
            approved0, blocked0 = _ledger_signature(baseline, "BASE")
        finally:
            baseline.close()

        # Hard restart: stop the HTTP server and runtime, then serve the same
        # durable directory with a fresh runtime and a new server on the same port.
        self.server.shutdown()
        self.server.server_close()
        self.runtime.close()
        self._thread.join(timeout=3)

        runtime2 = DdlGuardRuntime(data_dir=self._tmp.name)
        server2 = create_http_server(host="127.0.0.1", port=self.port, runtime=runtime2)
        thread2 = threading.Thread(target=server2.serve_forever, daemon=True)
        thread2.start()
        # Hand ownership of the live restarted components to tearDown.
        self.runtime = runtime2
        self.server = server2
        self._thread = thread2

        def http_post(path: str, payload: dict) -> tuple[int, dict]:
            body = json.dumps(payload).encode("utf-8")
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
                response = conn.getresponse()
                raw = response.read().decode("utf-8")
                return response.status, json.loads(raw)
            finally:
                conn.close()

        def http_get(path: str) -> tuple[int, dict]:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                conn.request("GET", path)
                response = conn.getresponse()
                return response.status, json.loads(response.read().decode("utf-8"))
            finally:
                conn.close()

        code, snapshot2 = http_get("/api/v1/tickets/HTTP-RESUME/statements")
        self.assertEqual(code, 200)
        self.assertEqual(snapshot2["resume"]["next_seq"], restart_after)

        # A lost-ack retry of the last confirmed shard must return the receipt.
        code, replay = http_post(
            "/api/v1/tickets/HTTP-RESUME/chunks",
            {
                "chunk": base64.b64encode(chunks[restart_after - 1]).decode("ascii"),
                "encoding": "base64",
                "seq": restart_after - 1,
                "eof": False,
            },
        )
        self.assertEqual(code, 200)
        self.assertTrue(replay["replayed"])

        for idx in range(restart_after, len(chunks)):
            code, body = http_post(
                "/api/v1/tickets/HTTP-RESUME/chunks",
                {
                    "chunk": base64.b64encode(chunks[idx]).decode("ascii"),
                    "encoding": "base64",
                    "seq": idx,
                    "eof": idx == len(chunks) - 1,
                },
            )
            self.assertEqual(code, 200, msg=body)

        code, final = http_get("/api/v1/tickets/HTTP-RESUME/statements")
        self.assertEqual(code, 200)
        approved = [
            (item["stmt_index"], item["statement_kind"], item["stmt_sha256"], item["sql_text"])
            for item in final["approved_statements"]
        ]
        blocked = [
            (item["stmt_index"], item["error_code"])
            for item in final["blocked_operations"]
        ]
        self.assertEqual(approved, approved0)
        self.assertEqual(blocked, blocked0)

        code, report_body = http_post("/api/v1/tickets/HTTP-RESUME/reconcile", {})
        self.assertEqual(code, 200)
        self.assertTrue(report_body["reconciliation"]["matched"])

        # Retrying the final EOF shard after completion is still a replay.
        code, eof_replay = http_post(
            "/api/v1/tickets/HTTP-RESUME/chunks",
            {
                "chunk": base64.b64encode(chunks[-1]).decode("ascii"),
                "encoding": "base64",
                "seq": len(chunks) - 1,
                "eof": True,
            },
        )
        self.assertEqual(code, 200)
        self.assertTrue(eof_replay["replayed"])


if __name__ == "__main__":
    unittest.main()
