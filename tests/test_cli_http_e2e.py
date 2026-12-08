"""End-to-end tests covering runtime, CLI subcommands, and live HTTP server."""

from __future__ import annotations

import base64
import io
import json
import tempfile
import threading
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from ddl_guard_stream.cli import main as cli_main
from ddl_guard_stream.dba_catalog import PolicyUpdateRequest
from ddl_guard_stream.runtime import DdlGuardRuntime
from ddl_guard_stream.server import create_http_server


class TestCliAndHttpEndToEnd(unittest.TestCase):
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

    def _request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, object] | None = None,
    ) -> tuple[int, dict[str, object]]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_healthz_and_routes_endpoints(self) -> None:
        code_h, health = self._request_json("GET", "/healthz")
        self.assertEqual(code_h, 200)
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["journal_mode"], "wal")

        code_r, routes = self._request_json("GET", "/routes")
        self.assertEqual(code_r, 200)
        paths = [r["path"] for r in routes["routes"]]
        self.assertIn("/api/v1/tickets", paths)
        self.assertIn("/api/v1/tickets/<id>/chunks", paths)
        self.assertIn("/api/v1/tickets/<id>/statements", paths)
        self.assertIn("/api/v1/table-policies", paths)

    def test_http_streaming_chunks_base64_utf8_and_high_risk_block(self) -> None:
        code_open, opened = self._request_json(
            "POST",
            "/api/v1/tickets",
            {"ticket_id": "HTTP-01", "environment": "production", "plan_id": "p-http"},
        )
        self.assertEqual(code_open, 201)
        self.assertEqual(opened["active_policy_version"], 1)

        sql = (
            b"\xef\xbb\xbf"
            + (
                "-- @plan_id=p-http-real\n"
                'SELECT id, "订单金额" FROM orders_main WHERE id = 1;\n'
                "DELETE FROM prod_ledger WHERE id = 1;\n"
                "UPDATE orders_main SET status = 'done' WHERE id = 1;\n"
            ).encode("utf-8")
        )
        mid = len(sql) // 2
        c1 = base64.b64encode(sql[:mid]).decode("ascii")
        c2 = base64.b64encode(sql[mid:]).decode("ascii")

        s1, _ = self._request_json(
            "POST",
            "/api/v1/tickets/HTTP-01/chunks",
            {"chunk": c1, "encoding": "base64", "seq": 0, "eof": False},
        )
        s2, _ = self._request_json(
            "POST",
            "/api/v1/tickets/HTTP-01/chunks",
            {"chunk": c2, "encoding": "base64", "seq": 1, "eof": True},
        )
        self.assertEqual(s1, 200)
        self.assertEqual(s2, 200)

        s3, summary = self._request_json("GET", "/api/v1/tickets/HTTP-01/statements")
        self.assertEqual(s3, 200)
        self.assertEqual(len(summary["approved_statements"]), 2)
        self.assertEqual(len(summary["blocked_operations"]), 1)
        self.assertEqual(
            summary["blocked_operations"][0]["error_code"],
            "ERR_PROTECTED_TABLE_WRITE_DENIED",
        )
        self.assertEqual(summary["ticket"]["plan_id"], "p-http-real")

    def test_http_table_policy_update_optimistic_lock_and_stale_propagation(self) -> None:
        self._request_json("POST", "/api/v1/tickets", {"ticket_id": "HTTP-STALE"})

        # Update policy v1 -> v2 with freeze_window_active=True
        code_ok, updated = self._request_json(
            "POST",
            "/api/v1/table-policies",
            {
                "expected_revision": 1,
                "freeze_window_active": True,
                "updated_by": "test-dba",
            },
        )
        self.assertEqual(code_ok, 200)
        self.assertEqual(updated["policy"]["policy_version"], 2)

        # Duplicate update with stale expected_revision=1 must return 409 Conflict
        code_conflict, err = self._request_json(
            "POST",
            "/api/v1/table-policies",
            {"expected_revision": 1, "freeze_window_active": False},
        )
        self.assertEqual(code_conflict, 409)
        self.assertEqual(err["error_code"], "ERR_OPTIMISTIC_LOCK_CONFLICT")

        # Ticket opened under v1 submitting mutation now fails with ERR_STALE_POLICY_VERSION
        code_ing, res = self._request_json(
            "POST",
            "/api/v1/tickets/HTTP-STALE/chunks",
            {
                "chunk": "UPDATE orders_main SET status = 'ok' WHERE id = 2;\n",
                "encoding": "utf-8",
                "seq": 0,
                "eof": True,
            },
        )
        self.assertEqual(code_ing, 200)
        self.assertEqual(len(res["approved_statements"]), 0)
        self.assertEqual(
            res["blocked_operations"][0]["error_code"],
            "ERR_STALE_POLICY_VERSION",
        )

    def test_runtime_rebind_policy_still_enforces_freeze_window(self) -> None:
        self.runtime.open_ticket("RT-FRZ")
        pol = self.runtime.get_active_policy()
        self.runtime.update_table_policy(
            PolicyUpdateRequest(expected_revision=pol.revision, freeze_window_active=True)
        )
        res = self.runtime.ingest_chunk(
            "RT-FRZ",
            b"UPDATE orders_main SET status = 'ok' WHERE id = 3;\n",
            seq=0,
            eof=True,
            rebind_active_policy=True,
        )
        self.assertEqual(len(res["approved_statements"]), 0)
        self.assertEqual(
            res["blocked_operations"][0]["error_code"],
            "ERR_FREEZE_WINDOW_ACTIVE",
        )

    def test_cli_demo_and_bench_json_outputs(self) -> None:
        buf_demo = io.StringIO()
        with mock.patch("sys.stdout", buf_demo):
            rc_demo = cli_main(["demo"])
        self.assertEqual(rc_demo, 0)
        demo_out = json.loads(buf_demo.getvalue())
        self.assertEqual(demo_out["command"], "demo")
        self.assertTrue(demo_out["chunk_equivalence"]["equivalent"])
        self.assertGreater(demo_out["approved_count"], 0)
        self.assertGreater(demo_out["blocked_count"], 0)

        buf_bench = io.StringIO()
        with mock.patch("sys.stdout", buf_bench):
            rc_bench = cli_main(["bench", "--chunks", "200", "--chunk-size", "64"])
        self.assertEqual(rc_bench, 0)
        bench_out = json.loads(buf_bench.getvalue())
        self.assertEqual(bench_out["command"], "bench")
        self.assertTrue(bench_out["benchmark"]["bounded_memory_ok"])

    def test_cli_fuzz_json_output(self) -> None:
        buf_fuzz = io.StringIO()
        with mock.patch("sys.stdout", buf_fuzz):
            rc_fuzz = cli_main(["fuzz", "--seed", "19", "--iterations", "24"])
        self.assertEqual(rc_fuzz, 0)
        fuzz_out = json.loads(buf_fuzz.getvalue())
        self.assertEqual(fuzz_out["command"], "fuzz")
        self.assertTrue(fuzz_out["fuzz"]["passed"])
        self.assertEqual(fuzz_out["fuzz"]["equivalence_failures"], 0)


if __name__ == "__main__":
    unittest.main()
