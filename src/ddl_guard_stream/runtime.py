"""Runtime coordinator wiring all eight domain modules into a single proxy service.

Resume / exactly-once model
---------------------------
Every uploaded chunk is recorded in the durable ``ticket_chunks`` ledger inside the
same SQLite transaction that commits its derived approvals/quarantines and advances
the ticket checkpoint. The chunk ledger row is the acknowledgement marker:

* A retry carrying an already committed ``(ticket_id, seq)`` returns the cached
  receipt without re-running the parser or writing any ledger row, so concurrent
  retries take effect exactly once.
* After a process restart the live parser/FSM state is rebuilt by replaying the
  committed chunk byte prefix through a fresh scanner and FSM. Because the stitcher
  and lexer are chunk-boundary invariant, a cut inside a multi-byte character or an
  escaped quote/dollar delimiter is reconstructed exactly, and the resumed approval
  sheet is identical to a single whole-plan run.
* Chunk processing is serialized per ticket (not globally), so a heavy long ticket
  cannot create head-of-line blocking for short tickets on other entries.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Any

from .blocked_ops import BlockedOpsQuarantine
from .change_fsm import ChangePlanFsm
from .dba_catalog import (
    ApprovedStatementRecord,
    BlockedOpRecord,
    CatalogError,
    CatalogErrorCode,
    DbaCatalogStore,
    PolicySnapshot,
    PolicyUpdateRequest,
    ProtectedTableRule,
    StoredChunk,
    TicketCheckpoint,
)
from .plan_stream import IntakeErrorCode, PlanStreamIntake, StreamLimits, StreamIntakeError
from .sql_scanner import IncrementalSqlScanner
from .table_shield import TableWriteShield


@dataclass
class _LiveTicketPipeline:
    """In-memory streaming parser state anchored to a persisted DBA ticket."""

    ticket_id: str
    scanner: IncrementalSqlScanner
    fsm: ChangePlanFsm
    fault_counter: int = 0
    restored_chunks: int = 0


@dataclass
class _ChunkProcessing:
    """In-memory outcome of scanning/dispatching one drained chunk envelope."""

    approved_candidates: list[tuple[ApprovedStatementRecord, Any]]
    blocked_views: list[dict[str, object]]
    blocked_records: list[BlockedOpRecord]
    buffering_hint: dict[str, object] | None
    bytes_handled: int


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
        # Registry lock guards the pipeline/lock dictionaries. Chunk processing for
        # one ticket uses its own lock so different tickets run concurrently.
        self._lock = threading.RLock()
        self._ticket_locks: dict[str, threading.Lock] = {}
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
            self._ticket_locks.setdefault(ticket_id, threading.Lock())
            self._pipelines[ticket_id] = self._build_pipeline(ticket_id, checkpoint)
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
        encoding: str = "utf-8",
    ) -> dict[str, object]:
        """Stream a byte chunk through intake, stitcher, lexer, FSM, shield, and catalog.

        The call is the resumable upload protocol endpoint: duplicate committed
        sequences return the cached receipt (exactly-once), and after a restart the
        pipeline is reconstructed from the durable chunk prefix before continuing.
        """
        if not isinstance(chunk, (bytes, bytearray)):
            raise TypeError("chunk must be bytes or bytearray")
        raw = bytes(chunk)
        ticket_lock = self._ticket_lock(ticket_id)
        with ticket_lock:
            checkpoint = self._catalog.get_ticket(ticket_id)
            chunk_sha256 = hashlib.sha256(raw).hexdigest()
            seq_value: int | None = int(seq) if seq is not None else None

            # Fast path: this exact (ticket, seq) shard is already durable. Return the
            # original receipt instead of re-running the pipeline. Concurrent retries
            # for the same ticket serialize on ticket_lock and observe this row.
            if seq_value is not None:
                stored = self._catalog.get_chunk(ticket_id, seq_value)
                if stored is not None:
                    if stored.chunk_sha256 != chunk_sha256:
                        raise CatalogError(
                            CatalogErrorCode.ERR_CHUNK_PAYLOAD_MISMATCH,
                            f"chunk seq {seq_value} for ticket {ticket_id} was committed "
                            "with different bytes",
                            detail={
                                "ticket_id": ticket_id,
                                "seq": seq_value,
                                "expected_sha256": stored.chunk_sha256,
                                "received_sha256": chunk_sha256,
                            },
                        )
                    return self._replay_stored_chunk(stored)

            expected_seq = checkpoint.chunks_processed
            if seq_value is None:
                seq_value = expected_seq
            if seq_value < expected_seq:
                raise StreamIntakeError(
                    IntakeErrorCode.ERR_SEQUENCE_MISMATCH,
                    f"chunk seq {seq_value} is already committed; resume from seq {expected_seq}",
                    ticket_id=ticket_id,
                )
            if seq_value > expected_seq:
                raise StreamIntakeError(
                    IntakeErrorCode.ERR_SEQUENCE_MISMATCH,
                    f"expected seq {expected_seq}, got {seq_value}",
                    ticket_id=ticket_id,
                )
            if checkpoint.eof_reached:
                raise StreamIntakeError(
                    IntakeErrorCode.ERR_TICKET_CLOSED,
                    f"ticket {ticket_id} already received EOF or is closed",
                    ticket_id=ticket_id,
                )

            active_policy = self._catalog.get_active_policy()
            pipeline = self._ensure_pipeline(ticket_id, checkpoint)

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

            # The in-memory intake sequence gate is ephemeral; realign it with the
            # durable checkpoint (no-op for a long-lived process in strict order).
            self._intake.align_sequence(
                ticket_id,
                next_expected_seq=expected_seq,
                eof_received=False,
                closed=False,
            )
            _, queue_metrics = self._intake.enqueue(
                ticket_id, raw, seq=seq_value, eof=eof
            )
            drained = self._intake.drain(ticket_id)
            processed = self._process_drained(
                pipeline,
                drained,
                active_policy=active_policy,
                checkpoint=checkpoint,
            )
            final_queue = self._intake.metrics(ticket_id).to_dict()

            byte_start = checkpoint.bytes_processed
            byte_end = byte_start + len(raw)
            signal_value = queue_metrics.signal.value
            plan_id = pipeline.fsm.header.plan_id or checkpoint.plan_id
            rebind_version = (
                active_policy.policy_version if rebind_active_policy else None
            )

            def response_factory(
                cp: TicketCheckpoint,
                outcomes: tuple[Any, ...],
            ) -> dict[str, object]:
                approved_now: list[dict[str, object]] = []
                blocked_now: list[dict[str, object]] = list(processed.blocked_views)
                for candidate, outcome in zip(processed.approved_candidates, outcomes):
                    record, verdict = candidate
                    if outcome.receipt is not None:
                        item = record.to_dict()
                        item["deduplicated"] = outcome.receipt.deduplicated
                        item["risk_tier"] = verdict.risk_tier.value
                        approved_now.append(item)
                    else:
                        blocked_now.append(
                            self._catalog_rejection_view(outcome.rejection)
                        )
                return {
                    "ticket": cp.to_dict(),
                    "active_policy_version": active_policy.policy_version,
                    "approved_statements": approved_now,
                    "blocked_operations": blocked_now,
                    "buffering_decision": processed.buffering_hint,
                    "tx_depth": pipeline.fsm.tx_depth,
                    "queue": final_queue,
                    "received_queue_signal": signal_value,
                    "receipt": {
                        "ticket_id": ticket_id,
                        "seq": seq_value,
                        "ack_seq": seq_value + 1,
                        "next_seq": cp.chunks_processed,
                        "byte_start": byte_start,
                        "byte_end": byte_end,
                        "chunk_sha256": chunk_sha256,
                        "encoding": encoding,
                        "eof": bool(eof),
                        "committed": True,
                        "deduplicated": False,
                        "replayed": False,
                    },
                }

            commit_result = self._catalog.commit_chunk(
                ticket_id=ticket_id,
                seq=seq_value,
                payload=raw,
                byte_start=byte_start,
                byte_end=byte_end,
                chunk_sha256=chunk_sha256,
                encoding=encoding,
                eof=bool(eof),
                expected_revision=checkpoint.ticket_revision,
                bytes_delta=processed.bytes_handled,
                plan_id=plan_id,
                rebind_policy_version=rebind_version,
                approved_records=[record for record, _ in processed.approved_candidates],
                blocked_records=processed.blocked_records,
                response_factory=response_factory,
            )

            if eof:
                self._intake.close_ticket(ticket_id)

            return commit_result.response

    def get_ticket_statements(self, ticket_id: str) -> dict[str, object]:
        """Fetch full persisted audit view plus a durable resume manifest."""
        with self._ticket_lock(ticket_id):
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
                "resume": self.build_resume_manifest(ticket_id, checkpoint),
            }

    def build_resume_manifest(
        self,
        ticket_id: str,
        checkpoint: TicketCheckpoint | None = None,
    ) -> dict[str, object]:
        """Return the durable break point and chunk ledger for resuming upload."""
        cp = checkpoint or self._catalog.get_ticket(ticket_id)
        chunks = self._catalog.list_chunks(ticket_id)
        plan_hash = (
            hashlib.sha256(b"".join(chunk.payload for chunk in chunks)).hexdigest()
            if chunks
            else None
        )
        return {
            "next_seq": cp.chunks_processed,
            "next_byte_offset": cp.bytes_processed,
            "committed_chunk_count": len(chunks),
            "committed_chunks": [
                {
                    "seq": chunk.seq,
                    "byte_start": chunk.byte_start,
                    "byte_end": chunk.byte_end,
                    "byte_length": len(chunk.payload),
                    "chunk_sha256": chunk.chunk_sha256,
                    "encoding": chunk.encoding,
                    "eof": chunk.eof,
                }
                for chunk in chunks
            ],
            "plan_sha256": plan_hash,
            "eof_reached": cp.eof_reached,
            "status": cp.status,
            "resume_hint": (
                f"POST /api/v1/tickets/{ticket_id}/chunks with seq={cp.chunks_processed} "
                "and the raw bytes starting at the confirmed break point"
            ),
        }

    def reconcile_ticket(self, ticket_id: str) -> dict[str, object]:
        """Reconstruct the plan from durable chunks and compare it to the approval ledger.

        Verifies seq/offset continuity, replays the exact original byte stream
        through the chunk-invariant parser, and checks every persisted approved
        statement matches the parsed plan text, hash, index, and byte span in order.
        """
        with self._ticket_lock(ticket_id):
            checkpoint = self._catalog.get_ticket(ticket_id)
            chunks = self._catalog.list_chunks(ticket_id)
            seq_list = [chunk.seq for chunk in chunks]
            seq_contiguous = seq_list == list(range(len(chunks)))
            offsets_contiguous = True
            for idx, chunk in enumerate(chunks):
                expected_start = 0 if idx == 0 else chunks[idx - 1].byte_end
                if chunk.byte_start != expected_start or chunk.byte_end != chunk.byte_start + len(
                    chunk.payload
                ):
                    offsets_contiguous = False
                    break

            plan_bytes = b"".join(chunk.payload for chunk in chunks)
            plan_sha256 = hashlib.sha256(plan_bytes).hexdigest()

            scanner = IncrementalSqlScanner(strip_bom=True)
            fsm = ChangePlanFsm(
                plan_id=checkpoint.plan_id,
                environment=checkpoint.environment,
                policy_version=checkpoint.bound_policy_version,
                ticket_revision=checkpoint.ticket_revision,
            )
            parsed_statements: list[Any] = []
            lexical_faults = 0
            for chunk in chunks:
                scan_res = scanner.feed_bytes(chunk.payload, eof=chunk.eof)
                lexical_faults += len(scan_res.faults)
                fsm_res = fsm.feed_tokens(scan_res.tokens, eof=chunk.eof)
                parsed_statements.extend(fsm_res.statements)

            approved = self._catalog.list_approved_statements(ticket_id)
            blocked = self._catalog.list_blocked_operations(ticket_id)
            parsed_by_index = {stmt.stmt_index: stmt for stmt in parsed_statements}
            mismatches: list[dict[str, object]] = []
            for row in approved:
                parsed = parsed_by_index.get(row.stmt_index)
                if parsed is None:
                    mismatches.append(
                        {
                            "stmt_index": row.stmt_index,
                            "problem": "approved statement has no counterpart in reconstructed plan",
                            "ledger_sha256": row.stmt_sha256,
                        }
                    )
                    continue
                if (
                    parsed.stmt_sha256 != row.stmt_sha256
                    or parsed.sql_text != row.sql_text
                    or parsed.byte_start != row.byte_start
                    or parsed.byte_end != row.byte_end
                ):
                    mismatches.append(
                        {
                            "stmt_index": row.stmt_index,
                            "problem": "approved statement diverges from reconstructed plan text",
                            "ledger_sha256": row.stmt_sha256,
                            "plan_sha256": parsed.stmt_sha256,
                        }
                    )

            ledger_indices = [row.stmt_index for row in approved]
            ledger_ordered = ledger_indices == sorted(ledger_indices)
            ledger_keys_unique = len(
                {(row.stmt_index, row.stmt_sha256) for row in approved}
            ) == len(approved)
            bytes_match = checkpoint.bytes_processed == len(plan_bytes)
            matched = (
                seq_contiguous
                and offsets_contiguous
                and bytes_match
                and ledger_ordered
                and ledger_keys_unique
                and not mismatches
            )
            return {
                "ticket_id": ticket_id,
                "matched": matched,
                "plan_bytes": len(plan_bytes),
                "plan_sha256": plan_sha256,
                "committed_chunks": len(chunks),
                "parsed_statements": len(parsed_statements),
                "lexical_faults_replayed": lexical_faults,
                "approved_ledger": len(approved),
                "blocked_ledger": len(blocked),
                "seq_contiguous": seq_contiguous,
                "offsets_contiguous": offsets_contiguous,
                "bytes_checkpoint_match": bytes_match,
                "ledger_ordered": ledger_ordered,
                "ledger_keys_unique": ledger_keys_unique,
                "mismatches": mismatches,
            }

    # ------------------------------------------------------------------ internal

    def _ticket_lock(self, ticket_id: str) -> threading.Lock:
        with self._lock:
            lock = self._ticket_locks.get(ticket_id)
            if lock is None:
                lock = threading.Lock()
                self._ticket_locks[ticket_id] = lock
            return lock

    @staticmethod
    def _build_pipeline(
        ticket_id: str, checkpoint: TicketCheckpoint
    ) -> _LiveTicketPipeline:
        return _LiveTicketPipeline(
            ticket_id=ticket_id,
            scanner=IncrementalSqlScanner(strip_bom=True),
            fsm=ChangePlanFsm(
                plan_id=checkpoint.plan_id,
                environment=checkpoint.environment,
                policy_version=checkpoint.bound_policy_version,
                ticket_revision=checkpoint.ticket_revision,
            ),
        )

    def _ensure_pipeline(
        self, ticket_id: str, checkpoint: TicketCheckpoint
    ) -> _LiveTicketPipeline:
        pipeline = self._pipelines.get(ticket_id)
        if pipeline is not None:
            return pipeline
        pipeline = self._build_pipeline(ticket_id, checkpoint)
        self._pipelines[ticket_id] = pipeline
        # Rebuild exact stitcher/lexer/FSM state from the durable chunk prefix so a
        # resume cut inside a half character or an escape pair is seamless.
        pipeline.restored_chunks = self._replay_committed_prefix(pipeline, ticket_id)
        if not self._intake.has_ticket(ticket_id):
            self._intake.open_ticket(
                ticket_id, environment=checkpoint.environment
            )
        return pipeline

    def _replay_committed_prefix(
        self, pipeline: _LiveTicketPipeline, ticket_id: str
    ) -> int:
        chunks = self._catalog.list_chunks(ticket_id)
        fault_count = 0
        for stored in chunks:
            scan_res = pipeline.scanner.feed_bytes(stored.payload, eof=False)
            fault_count += len(scan_res.faults)
            pipeline.fsm.feed_tokens(scan_res.tokens, eof=False)
        pipeline.fault_counter = fault_count
        return len(chunks)

    @staticmethod
    def _replay_stored_chunk(stored: StoredChunk) -> dict[str, object]:
        """Build a retry response from the cached original receipt."""
        replay = dict(stored.response)
        replay["replayed"] = True
        replay["duplicate"] = True
        receipt = dict(replay.get("receipt") or stored.receipt_dict())
        receipt["committed"] = True
        receipt["deduplicated"] = True
        receipt["replayed"] = True
        replay["receipt"] = receipt
        approved = replay.get("approved_statements")
        if isinstance(approved, list):
            for item in approved:
                if isinstance(item, dict):
                    item["deduplicated"] = True
        return replay

    @staticmethod
    def _catalog_rejection_view(rejection: BlockedOpRecord) -> dict[str, object]:
        return {
            "ticket_id": rejection.ticket_id,
            "plan_id": rejection.plan_id,
            "stmt_index": rejection.stmt_index,
            "category": "CATALOG_REJECT",
            "error_code": rejection.error_code,
            "reason": rejection.reason,
            "statement_kind": rejection.statement_kind,
            "target_tables": list(rejection.target_tables),
            "lock_risk_score": rejection.lock_risk_score,
            "policy_version": rejection.policy_version,
            "sql_excerpt": rejection.sql_excerpt,
            "byte_start": rejection.byte_start,
            "byte_end": rejection.byte_end,
            "poison_isolated": True,
        }

    def _process_drained(
        self,
        pipeline: _LiveTicketPipeline,
        drained: list[Any],
        *,
        active_policy: PolicySnapshot,
        checkpoint: TicketCheckpoint,
    ) -> _ChunkProcessing:
        """Run the lexical/FSM/shield/quarantine chain over drained envelopes."""
        approved_candidates: list[tuple[ApprovedStatementRecord, Any]] = []
        blocked_views: list[dict[str, object]] = []
        blocked_records: list[BlockedOpRecord] = []
        buffering_hint: dict[str, object] | None = None
        bytes_handled = 0

        for envelope in drained:
            bytes_handled += envelope.byte_length
            scan_res = pipeline.scanner.feed_bytes(envelope.payload, eof=envelope.eof)

            for fault in scan_res.faults:
                entry = self._quarantine.quarantine_lexical_fault(
                    ticket_id=pipeline.ticket_id,
                    plan_id=pipeline.fsm.header.plan_id or checkpoint.plan_id,
                    stmt_index=pipeline.fault_counter,
                    policy_version=active_policy.policy_version,
                    fault=fault,
                )
                pipeline.fault_counter += 1
                blocked_records.append(entry.to_catalog_record())
                blocked_views.append(entry.to_dict())

            fsm_res = pipeline.fsm.feed_tokens(scan_res.tokens, eof=envelope.eof)

            if fsm_res.in_flight is not None:
                buf_decision = self._shield.decide_buffering(
                    fsm_res.in_flight, active_policy
                )
                buffering_hint = buf_decision.to_dict()

            for stmt in fsm_res.statements:
                finding = self._quarantine.inspect_injection(stmt)
                if finding is not None:
                    entry = self._quarantine.quarantine_security_finding(
                        ticket_id=pipeline.ticket_id,
                        stmt=stmt,
                        finding=finding,
                        policy_version=active_policy.policy_version,
                    )
                    blocked_records.append(entry.to_catalog_record())
                    blocked_views.append(entry.to_dict())
                    continue

                verdict = self._shield.evaluate(stmt, active_policy)
                if not verdict.allowed:
                    entry = self._quarantine.quarantine_policy_verdict(
                        ticket_id=pipeline.ticket_id,
                        stmt=stmt,
                        verdict=verdict,
                    )
                    blocked_records.append(entry.to_catalog_record())
                    blocked_views.append(entry.to_dict())
                    continue

                record = ApprovedStatementRecord(
                    ticket_id=pipeline.ticket_id,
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
                approved_candidates.append((record, verdict))

            for trunc in fsm_res.truncated:
                entry = self._quarantine.quarantine_truncated_statement(
                    ticket_id=pipeline.ticket_id,
                    event=trunc,
                )
                blocked_records.append(entry.to_catalog_record())
                blocked_views.append(entry.to_dict())

        return _ChunkProcessing(
            approved_candidates=approved_candidates,
            blocked_views=blocked_views,
            blocked_records=blocked_records,
            buffering_hint=buffering_hint,
            bytes_handled=bytes_handled,
        )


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
