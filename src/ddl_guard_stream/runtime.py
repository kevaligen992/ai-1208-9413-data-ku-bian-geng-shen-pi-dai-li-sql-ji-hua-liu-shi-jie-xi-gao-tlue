"""Runtime coordinator wiring all eight domain modules into a single proxy service."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import threading
import time

from .blocked_ops import BlockedOpsQuarantine
from .change_fsm import ChangePlanFsm
from .dba_catalog import (
    ApprovedStatementRecord,
    CatalogError,
    CatalogErrorCode,
    DbaCatalogStore,
    PolicySnapshot,
    PolicyUpdateRequest,
    ProtectedTableRule,
    TicketCheckpoint,
)
from .plan_stream import PlanStreamIntake, StreamLimits
from .sql_scanner import IncrementalSqlScanner
from .table_shield import TableWriteShield


@dataclass
class _LiveTicketPipeline:
    """In-memory streaming parser state anchored to a persisted DBA ticket."""

    ticket_id: str
    scanner: IncrementalSqlScanner
    fsm: ChangePlanFsm
    fault_counter: int = 0


class DdlGuardRuntime:
    """End-to-end streaming SQL approval proxy with SQLite WAL persistence."""

    def __init__(
        self,
        *,
        data_dir: str | Path | None = None,
        limits: StreamLimits | None = None,
        initial_policy: PolicySnapshot | None = None,
    ) -> None:
        resolved_dir = Path(
            data_dir
            or os.environ.get("APP_DATA_DIR")
            or "/tmp/ddl_guard_stream_data"
        )
        resolved_dir.mkdir(parents=True, exist_ok=True)
        self._data_dir = resolved_dir
        self._lock = threading.RLock()
        self._intake = PlanStreamIntake(limits=limits or StreamLimits())
        self._catalog = DbaCatalogStore(
            resolved_dir / "ddl_guard_catalog.db",
            initial_policy=initial_policy,
        )
        self._shield = TableWriteShield()
        self._quarantine = BlockedOpsQuarantine()
        self._pipelines: dict[str, _LiveTicketPipeline] = {}

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    @property
    def catalog(self) -> DbaCatalogStore:
        return self._catalog

    @property
    def intake(self) -> PlanStreamIntake:
        return self._intake

    @property
    def quarantine(self) -> BlockedOpsQuarantine:
        return self._quarantine

    def close(self) -> None:
        with self._lock:
            self._catalog.close()

    def health_status(self) -> dict[str, object]:
        policy = self._catalog.get_active_policy()
        return {
            "status": "ok",
            "service": "ddl_guard_stream",
            "journal_mode": self._catalog.journal_mode(),
            "active_policy_version": policy.policy_version,
            "active_policy_revision": policy.revision,
            "freeze_window_active": policy.freeze_window_active,
            "queue_summary": self._intake.global_summary(),
        }

    def get_active_policy(self) -> PolicySnapshot:
        return self._catalog.get_active_policy()

    def update_table_policy(self, request: PolicyUpdateRequest) -> PolicySnapshot:
        """Publish a new table-protection policy version with optimistic lock validation."""
        return self._catalog.update_policy(request)

    def open_ticket(
        self,
        ticket_id: str,
        *,
        environment: str = "production",
        plan_id: str = "",
        metadata: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Register a ticket in SQLite WAL and attach a live streaming pipeline."""
        with self._lock:
            checkpoint = self._catalog.register_ticket(
                ticket_id=ticket_id,
                environment=environment,
                plan_id=plan_id,
                metadata=metadata,
            )
            queue_metrics = self._intake.open_ticket(
                ticket_id=ticket_id,
                environment=environment,
                tags={"plan_id": plan_id},
            )
            self._pipelines[ticket_id] = _LiveTicketPipeline(
                ticket_id=ticket_id,
                scanner=IncrementalSqlScanner(strip_bom=True),
                fsm=ChangePlanFsm(
                    plan_id=plan_id,
                    environment=environment,
                    policy_version=checkpoint.bound_policy_version,
                    ticket_revision=checkpoint.ticket_revision,
                ),
            )
            return {
                "ticket": checkpoint.to_dict(),
                "queue": queue_metrics.to_dict(),
                "active_policy_version": self._catalog.get_active_policy().policy_version,
            }

    def ingest_chunk(
        self,
        ticket_id: str,
        chunk: bytes,
        *,
        seq: int | None = None,
        eof: bool = False,
        rebind_active_policy: bool = False,
    ) -> dict[str, object]:
        """Stream a byte chunk through intake, UTF-8/SQL lexer, FSM, shield, and catalog."""
        with self._lock:
            pipeline = self._ensure_pipeline(ticket_id)
            checkpoint = self._catalog.get_ticket(ticket_id)
            active_policy = self._catalog.get_active_policy()

            if rebind_active_policy:
                pipeline.fsm.sync_policy_context(
                    active_policy,
                    ticket_revision=checkpoint.ticket_revision,
                )
            else:
                pipeline.fsm.set_policy_version(
                    checkpoint.bound_policy_version,
                    ticket_revision=checkpoint.ticket_revision,
                )

            _, queue_metrics = self._intake.enqueue(ticket_id, chunk, seq=seq, eof=eof)
            drained = self._intake.drain(ticket_id)

            approved_now: list[dict[str, object]] = []
            blocked_now: list[dict[str, object]] = []
            buffering_hint: dict[str, object] | None = None
            bytes_handled = 0

            for envelope in drained:
                bytes_handled += envelope.byte_length
                scan_res = pipeline.scanner.feed_bytes(envelope.payload, eof=envelope.eof)

                for fault in scan_res.faults:
                    entry = self._quarantine.quarantine_lexical_fault(
                        ticket_id=ticket_id,
                        plan_id=pipeline.fsm.header.plan_id or checkpoint.plan_id,
                        stmt_index=pipeline.fault_counter,
                        policy_version=active_policy.policy_version,
                        fault=fault,
                    )
                    pipeline.fault_counter += 1
                    self._catalog.record_blocked_operation(entry.to_catalog_record())
                    blocked_now.append(entry.to_dict())

                fsm_res = pipeline.fsm.feed_tokens(scan_res.tokens, eof=envelope.eof)

                if fsm_res.in_flight is not None:
                    buf_decision = self._shield.decide_buffering(fsm_res.in_flight, active_policy)
                    buffering_hint = buf_decision.to_dict()

                for stmt in fsm_res.statements:
                    finding = self._quarantine.inspect_injection(stmt)
                    if finding is not None:
                        entry = self._quarantine.quarantine_security_finding(
                            ticket_id=ticket_id,
                            stmt=stmt,
                            finding=finding,
                            policy_version=active_policy.policy_version,
                        )
                        self._catalog.record_blocked_operation(entry.to_catalog_record())
                        blocked_now.append(entry.to_dict())
                        continue

                    verdict = self._shield.evaluate(stmt, active_policy)
                    if not verdict.allowed:
                        entry = self._quarantine.quarantine_policy_verdict(
                            ticket_id=ticket_id,
                            stmt=stmt,
                            verdict=verdict,
                        )
                        self._catalog.record_blocked_operation(entry.to_catalog_record())
                        blocked_now.append(entry.to_dict())
                        continue

                    record = ApprovedStatementRecord(
                        ticket_id=ticket_id,
                        plan_id=stmt.plan_id or checkpoint.plan_id,
                        stmt_index=stmt.stmt_index,
                        stmt_sha256=stmt.stmt_sha256,
                        statement_kind=stmt.kind.value,
                        target_tables=stmt.target_tables,
                        lock_risk_score=verdict.lock_risk_score,
                        policy_version=stmt.policy_version,
                        ticket_revision=stmt.ticket_revision,
                        early_emitted=verdict.early_emit_eligible,
                        sql_text=stmt.sql_text,
                        byte_start=stmt.byte_start,
                        byte_end=stmt.byte_end,
                    )
                    try:
                        receipt = self._catalog.commit_approved_statement(record)
                        approved_item = record.to_dict()
                        approved_item["deduplicated"] = receipt.deduplicated
                        approved_item["risk_tier"] = verdict.risk_tier.value
                        approved_now.append(approved_item)
                    except CatalogError as exc:
                        entry = self._quarantine.quarantine_catalog_rejection(
                            ticket_id=ticket_id,
                            stmt=stmt,
                            error_code=exc.code.value,
                            reason=exc.message,
                            policy_version=active_policy.policy_version,
                        )
                        self._catalog.record_blocked_operation(entry.to_catalog_record())
                        blocked_now.append(entry.to_dict())

                for trunc in fsm_res.truncated:
                    entry = self._quarantine.quarantine_truncated_statement(
                        ticket_id=ticket_id,
                        event=trunc,
                    )
                    self._catalog.record_blocked_operation(entry.to_catalog_record())
                    blocked_now.append(entry.to_dict())

            updated_checkpoint = self._catalog.advance_ticket_checkpoint(
                ticket_id,
                expected_revision=checkpoint.ticket_revision,
                bytes_delta=bytes_handled,
                chunks_delta=len(drained),
                plan_id=pipeline.fsm.header.plan_id or checkpoint.plan_id,
                eof_reached=eof,
                rebind_policy_version=(
                    active_policy.policy_version if rebind_active_policy else None
                ),
            )
            if eof:
                self._intake.close_ticket(ticket_id)

            return {
                "ticket": updated_checkpoint.to_dict(),
                "active_policy_version": active_policy.policy_version,
                "approved_statements": approved_now,
                "blocked_operations": blocked_now,
                "buffering_decision": buffering_hint,
                "tx_depth": pipeline.fsm.tx_depth,
                "queue": self._intake.metrics(ticket_id).to_dict(),
                "received_queue_signal": queue_metrics.signal.value,
            }

    def get_ticket_statements(self, ticket_id: str) -> dict[str, object]:
        """Fetch full persisted audit view for a DBA change ticket."""
        with self._lock:
            checkpoint = self._catalog.get_ticket(ticket_id)
            approved = self._catalog.list_approved_statements(ticket_id)
            blocked = self._catalog.list_blocked_operations(ticket_id)
            policy = self._catalog.get_active_policy()
            queue_info = (
                self._intake.metrics(ticket_id).to_dict()
                if self._intake.has_ticket(ticket_id)
                else None
            )
            return {
                "ticket": checkpoint.to_dict(),
                "active_policy": policy.to_dict(),
                "approved_statements": [item.to_dict() for item in approved],
                "blocked_operations": [item.to_dict() for item in blocked],
                "queue": queue_info,
            }

    def _ensure_pipeline(self, ticket_id: str) -> _LiveTicketPipeline:
        if ticket_id in self._pipelines:
            return self._pipelines[ticket_id]
        checkpoint: TicketCheckpoint = self._catalog.get_ticket(ticket_id)
        if not self._intake.has_ticket(ticket_id):
            self._intake.open_ticket(ticket_id, environment=checkpoint.environment)
        pipe = _LiveTicketPipeline(
            ticket_id=ticket_id,
            scanner=IncrementalSqlScanner(strip_bom=True),
            fsm=ChangePlanFsm(
                plan_id=checkpoint.plan_id,
                environment=checkpoint.environment,
                policy_version=checkpoint.bound_policy_version,
                ticket_revision=checkpoint.ticket_revision,
            ),
        )
        self._pipelines[ticket_id] = pipe
        return pipe


def load_runtime_from_env(
    *,
    data_dir: str | Path | None = None,
    config_path: str | Path | None = None,
) -> DdlGuardRuntime:
    """Construct a runtime initialized from configs/profile.json if available."""
    cfg_candidate = Path(
        config_path
        or os.environ.get("DDL_GUARD_CONFIG")
        or Path(__file__).resolve().parents[2] / "configs" / "profile.json"
    )
    limits = StreamLimits()
    initial_policy: PolicySnapshot | None = None

    if cfg_candidate.is_file():
        raw = json.loads(cfg_candidate.read_text(encoding="utf-8"))
        lim = raw.get("stream_limits", {})
        limits = StreamLimits(
            max_queue_bytes=int(lim.get("max_queue_bytes", 65536)),
            max_chunk_bytes=int(lim.get("max_chunk_bytes", 16384)),
            max_pending_chunks=int(lim.get("max_pending_chunks", 256)),
            high_watermark_ratio=float(lim.get("high_watermark_ratio", 0.75)),
        )
        pol = raw.get("policy_defaults", {})
        rules = tuple(
            ProtectedTableRule.from_dict(item)
            for item in pol.get("protected_tables", [])
        )
        initial_policy = PolicySnapshot(
            policy_version=int(pol.get("policy_version", 1)),
            revision=1,
            max_lock_risk_score=int(pol.get("max_lock_risk_score", 60)),
            allow_early_emit_select=bool(pol.get("allow_early_emit_select", True)),
            require_where_on_mutation=bool(pol.get("require_where_on_mutation", True)),
            freeze_window_active=bool(pol.get("freeze_window_active", False)),
            protected_tables=rules,
            updated_by="profile-config",
            updated_at=time.time(),
        )

    return DdlGuardRuntime(
        data_dir=data_dir,
        limits=limits,
        initial_policy=initial_policy,
    )
