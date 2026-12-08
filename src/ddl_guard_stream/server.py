"""Standard-library ThreadingHTTPServer API for ddl_guard_stream."""

from __future__ import annotations

import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
from typing import Any
from urllib.parse import urlparse

from .dba_catalog import (
    CatalogError,
    CatalogErrorCode,
    PolicyUpdateRequest,
    ProtectedTableRule,
)
from .plan_stream import IntakeErrorCode, StreamIntakeError
from .runtime import DdlGuardRuntime, load_runtime_from_env

_CHUNKS_PATH_RE = re.compile(r"^/api/v1/tickets/([^/]+)/chunks$")
_STMTS_PATH_RE = re.compile(r"^/api/v1/tickets/([^/]+)/statements$")
_RECONCILE_PATH_RE = re.compile(r"^/api/v1/tickets/([^/]+)/reconcile$")

REGISTERED_ROUTES: tuple[dict[str, str], ...] = (
    {"method": "GET", "path": "/healthz", "description": "Service and SQLite WAL liveness"},
    {"method": "GET", "path": "/routes", "description": "List available API routes"},
    {"method": "POST", "path": "/api/v1/tickets", "description": "Open a change ticket stream"},
    {
        "method": "POST",
        "path": "/api/v1/tickets/<id>/chunks",
        "description": "Ingest an incremental SQL byte chunk into a ticket (idempotent by seq)",
    },
    {
        "method": "GET",
        "path": "/api/v1/tickets/<id>/statements",
        "description": "Query approved statements, blocked operations, checkpoint and resume manifest",
    },
    {
        "method": "POST",
        "path": "/api/v1/tickets/<id>/reconcile",
        "description": "Reconstruct plan from durable chunks and reconcile against approved ledger",
    },
    {
        "method": "POST",
        "path": "/api/v1/table-policies",
        "description": "Publish an optimistically locked table-protection policy update",
    },
)


class DdlGuardHttpServer(ThreadingHTTPServer):
    """HTTP server carrying a shared DdlGuardRuntime instance."""

    daemon_threads = True
    allow_reuse_address = True
    # Default socketserver backlog is only 5; a long ticket and a burst of short
    # ticket requests must not overflow the accept queue into SYN retransmits
    # (which would add ~1s connect tails and violate the short-ticket P95 budget).
    request_queue_size = 512

    def __init__(self, server_address: tuple[str, int], runtime: DdlGuardRuntime) -> None:
        self.runtime = runtime
        super().__init__(server_address, DdlGuardRequestHandler)


class DdlGuardRequestHandler(BaseHTTPRequestHandler):
    """JSON REST request handler for streaming SQL approval proxy."""

    server: DdlGuardHttpServer
    # We always emit an explicit Content-Length, so HTTP/1.1 keep-alive is safe and
    # avoids reconnect cost under concurrent short-ticket bursts.
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, self.server.runtime.health_status())
            return
        if path == "/routes":
            self._send_json(
                HTTPStatus.OK,
                {"service": "ddl_guard_stream", "routes": list(REGISTERED_ROUTES)},
            )
            return
        match = _STMTS_PATH_RE.match(path)
        if match:
            ticket_id = match.group(1)
            try:
                payload = self.server.runtime.get_ticket_statements(ticket_id)
            except CatalogError as exc:
                self._send_catalog_error(exc)
                return
            self._send_json(HTTPStatus.OK, payload)
            return
        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error_code": "ERR_ROUTE_NOT_FOUND", "message": f"unknown route {path}"},
        )

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error_code": "ERR_INVALID_JSON", "message": str(exc)},
            )
            return

        if path == "/api/v1/tickets":
            self._handle_open_ticket(body)
            return
        if path == "/api/v1/table-policies":
            self._handle_update_policy(body)
            return
        reconcile_match = _RECONCILE_PATH_RE.match(path)
        if reconcile_match:
            self._handle_reconcile(reconcile_match.group(1))
            return
        match = _CHUNKS_PATH_RE.match(path)
        if match:
            self._handle_ingest_chunk(match.group(1), body)
            return
        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error_code": "ERR_ROUTE_NOT_FOUND", "message": f"unknown route {path}"},
        )

    def _handle_open_ticket(self, body: dict[str, Any]) -> None:
        ticket_id = str(body.get("ticket_id", "")).strip()
        if not ticket_id:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error_code": "ERR_MISSING_TICKET_ID", "message": "ticket_id is required"},
            )
            return
        environment = str(body.get("environment", "production")).strip() or "production"
        plan_id = str(body.get("plan_id", "")).strip()
        metadata = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
        try:
            result = self.server.runtime.open_ticket(
                ticket_id=ticket_id,
                environment=environment,
                plan_id=plan_id,
                metadata={str(k): str(v) for k, v in metadata.items()},
            )
        except CatalogError as exc:
            self._send_catalog_error(exc)
            return
        except StreamIntakeError as exc:
            self._send_intake_error(exc)
            return
        self._send_json(HTTPStatus.CREATED, result)

    def _handle_ingest_chunk(self, ticket_id: str, body: dict[str, Any]) -> None:
        encoding = str(body.get("encoding", "utf-8")).lower()
        chunk_raw = body.get("chunk", "")
        if not isinstance(chunk_raw, str):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error_code": "ERR_INVALID_CHUNK", "message": "chunk must be a string"},
            )
            return
        try:
            if encoding == "base64":
                chunk_bytes = base64.b64decode(chunk_raw.encode("ascii"), validate=True)
            elif encoding in ("utf-8", "utf8", "text"):
                chunk_bytes = chunk_raw.encode("utf-8")
            else:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error_code": "ERR_UNSUPPORTED_ENCODING", "message": f"unknown encoding {encoding}"},
                )
                return
        except Exception as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error_code": "ERR_CHUNK_DECODE", "message": str(exc)},
            )
            return

        seq_raw = body.get("seq")
        seq = int(seq_raw) if seq_raw is not None else None
        eof = bool(body.get("eof", False))
        rebind = bool(body.get("rebind_active_policy", False))
        try:
            result = self.server.runtime.ingest_chunk(
                ticket_id=ticket_id,
                chunk=chunk_bytes,
                seq=seq,
                eof=eof,
                rebind_active_policy=rebind,
                encoding=encoding,
            )
        except CatalogError as exc:
            self._send_catalog_error(exc)
            return
        except StreamIntakeError as exc:
            self._send_intake_error(exc)
            return
        self._send_json(HTTPStatus.OK, result)

    def _handle_reconcile(self, ticket_id: str) -> None:
        try:
            report = self.server.runtime.reconcile_ticket(ticket_id)
        except CatalogError as exc:
            self._send_catalog_error(exc)
            return
        self._send_json(HTTPStatus.OK, {"reconciliation": report})

    def _handle_update_policy(self, body: dict[str, Any]) -> None:
        if "expected_revision" not in body:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error_code": "ERR_MISSING_EXPECTED_REVISION",
                    "message": "expected_revision is required for optimistic locking",
                },
            )
            return
        try:
            rules = None
            if "protected_tables" in body and body["protected_tables"] is not None:
                rules = tuple(
                    ProtectedTableRule.from_dict(item) for item in body["protected_tables"]
                )
            req = PolicyUpdateRequest(
                expected_revision=int(body["expected_revision"]),
                max_lock_risk_score=(
                    int(body["max_lock_risk_score"])
                    if body.get("max_lock_risk_score") is not None
                    else None
                ),
                allow_early_emit_select=(
                    bool(body["allow_early_emit_select"])
                    if body.get("allow_early_emit_select") is not None
                    else None
                ),
                require_where_on_mutation=(
                    bool(body["require_where_on_mutation"])
                    if body.get("require_where_on_mutation") is not None
                    else None
                ),
                freeze_window_active=(
                    bool(body["freeze_window_active"])
                    if body.get("freeze_window_active") is not None
                    else None
                ),
                protected_tables=rules,
                updated_by=str(body.get("updated_by", "http-api")),
            )
            updated = self.server.runtime.update_table_policy(req)
        except CatalogError as exc:
            self._send_catalog_error(exc)
            return
        except (KeyError, TypeError, ValueError) as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error_code": "ERR_INVALID_POLICY_PAYLOAD", "message": str(exc)},
            )
            return
        self._send_json(HTTPStatus.OK, {"policy": updated.to_dict()})

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def _send_catalog_error(self, exc: CatalogError) -> None:
        status_map = {
            CatalogErrorCode.ERR_TICKET_NOT_FOUND: HTTPStatus.NOT_FOUND,
            CatalogErrorCode.ERR_TICKET_EXISTS: HTTPStatus.CONFLICT,
            CatalogErrorCode.ERR_OPTIMISTIC_LOCK_CONFLICT: HTTPStatus.CONFLICT,
            CatalogErrorCode.ERR_STALE_POLICY_VERSION: HTTPStatus.CONFLICT,
            CatalogErrorCode.ERR_FREEZE_WINDOW_ACTIVE: HTTPStatus.FORBIDDEN,
            CatalogErrorCode.ERR_CHUNK_SEQ_CONFLICT: HTTPStatus.CONFLICT,
            CatalogErrorCode.ERR_CHUNK_PAYLOAD_MISMATCH: HTTPStatus.CONFLICT,
            CatalogErrorCode.ERR_INVALID_POLICY: HTTPStatus.BAD_REQUEST,
        }
        self._send_json(status_map.get(exc.code, HTTPStatus.BAD_REQUEST), exc.to_dict())

    def _send_intake_error(self, exc: StreamIntakeError) -> None:
        status_map = {
            IntakeErrorCode.ERR_UNKNOWN_TICKET: HTTPStatus.NOT_FOUND,
            IntakeErrorCode.ERR_TICKET_ALREADY_OPEN: HTTPStatus.CONFLICT,
            IntakeErrorCode.ERR_TICKET_CLOSED: HTTPStatus.CONFLICT,
            IntakeErrorCode.ERR_CHUNK_TOO_LARGE: HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            IntakeErrorCode.ERR_QUEUE_OVERFLOW: HTTPStatus.TOO_MANY_REQUESTS,
            IntakeErrorCode.ERR_SEQUENCE_MISMATCH: HTTPStatus.CONFLICT,
        }
        self._send_json(status_map.get(exc.code, HTTPStatus.BAD_REQUEST), exc.to_dict())

    def _send_json(self, status: HTTPStatus, payload: dict[str, object]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def create_http_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8000,
    runtime: DdlGuardRuntime | None = None,
) -> DdlGuardHttpServer:
    """Create a configured ThreadingHTTPServer bound to host:port."""
    rt = runtime or load_runtime_from_env()
    return DdlGuardHttpServer((host, port), rt)
