"""SQLite WAL catalog persisting policies, checkpoints, and idempotent commits."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable, Sequence

from .contracts import (
    ApprovedChunkOutcome,
    ApprovedStatementRecord,
    BlockedOpRecord,
    CatalogError,
    CatalogErrorCode,
    ChunkCommitResult,
    CommitReceipt,
    PolicySnapshot,
    PolicyUpdateRequest,
    ProtectedTableRule,
    StoredChunk,
    TicketCheckpoint,
)

_DEFAULT_RULES: tuple[ProtectedTableRule, ...] = (
    ProtectedTableRule("prod_ledger", ("SELECT",), max_lock_risk=20, require_ticket_approval=True),
    ProtectedTableRule(
        "user_balance",
        ("SELECT", "INSERT"),
        max_lock_risk=30,
        require_ticket_approval=True,
    ),
    ProtectedTableRule(
        "orders_main",
        ("SELECT", "INSERT", "UPDATE"),
        max_lock_risk=45,
        require_ticket_approval=False,
    ),
    ProtectedTableRule(
        "audit_events",
        ("SELECT", "INSERT"),
        max_lock_risk=15,
        require_ticket_approval=True,
    ),
)

_MUTATING_OPS = frozenset({"INSERT", "UPDATE", "DELETE", "ALTER", "DROP", "TRUNCATE", "CREATE"})


class DbaCatalogStore:
    """Thread-safe SQLite WAL persistence for DBA change policies and statement ledgers."""

    def __init__(
        self,
        db_path: str | Path,
        initial_policy: PolicySnapshot | None = None,
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema(initial_policy)

    @property
    def db_path(self) -> Path:
        return self._db_path

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode").fetchone()
            return str(row[0]).lower() if row else ""

    def get_active_policy(self) -> PolicySnapshot:
        """Load the latest persisted table-protection policy snapshot."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT policy_version, revision, max_lock_risk_score,
                       allow_early_emit_select, require_where_on_mutation,
                       freeze_window_active, protected_tables_json,
                       updated_by, updated_at
                FROM policy_state
                WHERE id = 1
                """
            ).fetchone()
            if row is None:
                raise CatalogError(
                    CatalogErrorCode.ERR_INVALID_POLICY,
                    "policy_state row missing",
                )
            rules_raw = json.loads(row["protected_tables_json"])
            rules = tuple(ProtectedTableRule.from_dict(item) for item in rules_raw)
            return PolicySnapshot(
                policy_version=int(row["policy_version"]),
                revision=int(row["revision"]),
                max_lock_risk_score=int(row["max_lock_risk_score"]),
                allow_early_emit_select=bool(row["allow_early_emit_select"]),
                require_where_on_mutation=bool(row["require_where_on_mutation"]),
                freeze_window_active=bool(row["freeze_window_active"]),
                protected_tables=rules,
                updated_by=str(row["updated_by"]),
                updated_at=float(row["updated_at"]),
            )

    def update_policy(self, request: PolicyUpdateRequest) -> PolicySnapshot:
        """Atomically publish a new policy version using optimistic locking."""
        with self._lock:
            current = self.get_active_policy()
            if request.expected_revision != current.revision:
                raise CatalogError(
                    CatalogErrorCode.ERR_OPTIMISTIC_LOCK_CONFLICT,
                    f"expected revision {request.expected_revision}, active revision is {current.revision}",
                    detail={
                        "expected_revision": request.expected_revision,
                        "active_revision": current.revision,
                        "active_policy_version": current.policy_version,
                    },
                )

            max_lock = (
                current.max_lock_risk_score
                if request.max_lock_risk_score is None
                else int(request.max_lock_risk_score)
            )
            if not (0 <= max_lock <= 100):
                raise CatalogError(
                    CatalogErrorCode.ERR_INVALID_POLICY,
                    "max_lock_risk_score must be within [0, 100]",
                )

            rules = (
                current.protected_tables
                if request.protected_tables is None
                else tuple(request.protected_tables)
            )
            allow_early = (
                current.allow_early_emit_select
                if request.allow_early_emit_select is None
                else bool(request.allow_early_emit_select)
            )
            require_where = (
                current.require_where_on_mutation
                if request.require_where_on_mutation is None
                else bool(request.require_where_on_mutation)
            )
            freeze_active = (
                current.freeze_window_active
                if request.freeze_window_active is None
                else bool(request.freeze_window_active)
            )

            next_version = current.policy_version + 1
            next_revision = current.revision + 1
            now = time.time()
            rules_json = json.dumps([r.to_dict() for r in rules], ensure_ascii=False)

            with self._conn:
                cur = self._conn.execute(
                    """
                    UPDATE policy_state
                    SET policy_version = ?,
                        revision = ?,
                        max_lock_risk_score = ?,
                        allow_early_emit_select = ?,
                        require_where_on_mutation = ?,
                        freeze_window_active = ?,
                        protected_tables_json = ?,
                        updated_by = ?,
                        updated_at = ?
                    WHERE id = 1 AND revision = ?
                    """,
                    (
                        next_version,
                        next_revision,
                        max_lock,
                        int(allow_early),
                        int(require_where),
                        int(freeze_active),
                        rules_json,
                        request.updated_by,
                        now,
                        request.expected_revision,
                    ),
                )
                if cur.rowcount != 1:
                    raise CatalogError(
                        CatalogErrorCode.ERR_OPTIMISTIC_LOCK_CONFLICT,
                        "concurrent policy revision update detected",
                    )
                self._conn.execute(
                    """
                    INSERT INTO policy_history (
                        policy_version, revision, max_lock_risk_score,
                        freeze_window_active, protected_tables_json, updated_by, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_version,
                        next_revision,
                        max_lock,
                        int(freeze_active),
                        rules_json,
                        request.updated_by,
                        now,
                    ),
                )
            return self.get_active_policy()

    def register_ticket(
        self,
        ticket_id: str,
        environment: str = "production",
        plan_id: str = "",
        metadata: dict[str, str] | None = None,
    ) -> TicketCheckpoint:
        """Create a persisted change ticket bound to the current policy version."""
        with self._lock:
            policy = self.get_active_policy()
            meta_json = json.dumps(metadata or {}, ensure_ascii=False)
            now = time.time()
            try:
                with self._conn:
                    self._conn.execute(
                        """
                        INSERT INTO tickets (
                            ticket_id, environment, plan_id, bound_policy_version,
                            ticket_revision, bytes_processed, chunks_processed,
                            statements_approved, statements_blocked, eof_reached,
                            status, metadata_json, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, 1, 0, 0, 0, 0, 0, 'active', ?, ?, ?)
                        """,
                        (
                            ticket_id,
                            environment,
                            plan_id,
                            policy.policy_version,
                            meta_json,
                            now,
                            now,
                        ),
                    )
            except sqlite3.IntegrityError as exc:
                raise CatalogError(
                    CatalogErrorCode.ERR_TICKET_EXISTS,
                    f"ticket {ticket_id} already exists in catalog",
                    detail={"ticket_id": ticket_id},
                ) from exc
            return self.get_ticket(ticket_id)

    def get_ticket(self, ticket_id: str) -> TicketCheckpoint:
        """Load persisted checkpoint for a ticket."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tickets WHERE ticket_id = ?",
                (ticket_id,),
            ).fetchone()
            if row is None:
                raise CatalogError(
                    CatalogErrorCode.ERR_TICKET_NOT_FOUND,
                    f"ticket {ticket_id} not found",
                    detail={"ticket_id": ticket_id},
                )
            return TicketCheckpoint(
                ticket_id=str(row["ticket_id"]),
                environment=str(row["environment"]),
                plan_id=str(row["plan_id"]),
                bound_policy_version=int(row["bound_policy_version"]),
                ticket_revision=int(row["ticket_revision"]),
                bytes_processed=int(row["bytes_processed"]),
                chunks_processed=int(row["chunks_processed"]),
                statements_approved=int(row["statements_approved"]),
                statements_blocked=int(row["statements_blocked"]),
                eof_reached=bool(row["eof_reached"]),
                status=str(row["status"]),
                metadata=json.loads(row["metadata_json"]),
            )

    def advance_ticket_checkpoint(
        self,
        ticket_id: str,
        *,
        expected_revision: int,
        bytes_delta: int,
        chunks_delta: int = 1,
        plan_id: str | None = None,
        eof_reached: bool = False,
        rebind_policy_version: int | None = None,
    ) -> TicketCheckpoint:
        """Advance ticket stream checkpoint with optimistic revision check."""
        with self._lock:
            current = self.get_ticket(ticket_id)
            if current.ticket_revision != expected_revision:
                raise CatalogError(
                    CatalogErrorCode.ERR_OPTIMISTIC_LOCK_CONFLICT,
                    f"ticket {ticket_id} expected revision {expected_revision}, got {current.ticket_revision}",
                    detail={
                        "ticket_id": ticket_id,
                        "expected_revision": expected_revision,
                        "current_revision": current.ticket_revision,
                    },
                )
            next_plan = plan_id if plan_id else current.plan_id
            next_policy_ver = (
                rebind_policy_version
                if rebind_policy_version is not None
                else current.bound_policy_version
            )
            next_eof = current.eof_reached or eof_reached
            next_status = "completed" if next_eof else current.status
            with self._conn:
                cur = self._conn.execute(
                    """
                    UPDATE tickets
                    SET plan_id = ?,
                        bound_policy_version = ?,
                        ticket_revision = ticket_revision + 1,
                        bytes_processed = bytes_processed + ?,
                        chunks_processed = chunks_processed + ?,
                        eof_reached = ?,
                        status = ?,
                        updated_at = ?
                    WHERE ticket_id = ? AND ticket_revision = ?
                    """,
                    (
                        next_plan,
                        next_policy_ver,
                        bytes_delta,
                        chunks_delta,
                        int(next_eof),
                        next_status,
                        time.time(),
                        ticket_id,
                        expected_revision,
                    ),
                )
                if cur.rowcount != 1:
                    raise CatalogError(
                        CatalogErrorCode.ERR_OPTIMISTIC_LOCK_CONFLICT,
                        f"concurrent checkpoint update for ticket {ticket_id}",
                    )
            return self.get_ticket(ticket_id)

    def get_chunk(self, ticket_id: str, seq: int) -> StoredChunk | None:
        """Load a single durable chunk ledger record (with cached receipt)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM ticket_chunks WHERE ticket_id = ? AND seq = ?",
                (ticket_id, seq),
            ).fetchone()
            return self._row_to_chunk(row) if row is not None else None

    def list_chunks(self, ticket_id: str) -> list[StoredChunk]:
        """Return all committed chunk records for a ticket in seq order."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ticket_chunks WHERE ticket_id = ? ORDER BY seq ASC",
                (ticket_id,),
            ).fetchall()
            return [self._row_to_chunk(row) for row in rows]

    def chunk_payload_concat(self, ticket_id: str) -> bytes:
        """Concatenate durable chunk payloads into the original plan byte stream."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM ticket_chunks WHERE ticket_id = ? ORDER BY seq ASC",
                (ticket_id,),
            ).fetchall()
            return b"".join(bytes(row["payload"]) for row in rows)

    def commit_chunk(
        self,
        *,
        ticket_id: str,
        seq: int,
        payload: bytes,
        byte_start: int,
        byte_end: int,
        chunk_sha256: str,
        encoding: str,
        eof: bool,
        expected_revision: int,
        bytes_delta: int,
        plan_id: str | None,
        rebind_policy_version: int | None,
        approved_records: Sequence[ApprovedStatementRecord],
        blocked_records: Sequence[BlockedOpRecord],
        response_factory: Callable[
            [TicketCheckpoint, tuple[ApprovedChunkOutcome, ...]],
            dict[str, Any],
        ],
    ) -> ChunkCommitResult:
        """Atomically persist one chunk's derived effects, ack row, and checkpoint.

        The chunk ledger row is the exactly-once commit marker: it is inserted in
        the same SQLite transaction as every approved/blocked row and the ticket
        checkpoint advance. A retry of the same ``(ticket_id, seq)`` either observes
        the committed row (via :meth:`get_chunk`) or, under cross-process racing,
        hits the primary key and is reported as a sequence conflict.
        """
        with self._lock:
            active_policy = self.get_active_policy()
            outcomes: list[ApprovedChunkOutcome] = []
            now = time.time()

            try:
                with self._conn:
                    for record in approved_records:
                        rejection = self._enforce_commit_policy(record, active_policy)
                        if rejection is not None:
                            self._insert_blocked_locked(rejection, now)
                            outcomes.append(
                                ApprovedChunkOutcome(
                                    record=record, receipt=None, rejection=rejection
                                )
                            )
                            continue

                        existing = self._conn.execute(
                            """
                            SELECT policy_version, ticket_revision
                            FROM approved_statements
                            WHERE ticket_id = ? AND stmt_index = ? AND stmt_sha256 = ?
                            """,
                            (record.ticket_id, record.stmt_index, record.stmt_sha256),
                        ).fetchone()
                        if existing is not None:
                            receipt = CommitReceipt(
                                ticket_id=record.ticket_id,
                                stmt_index=record.stmt_index,
                                stmt_sha256=record.stmt_sha256,
                                deduplicated=True,
                                policy_version=int(existing["policy_version"]),
                                ticket_revision=int(existing["ticket_revision"]),
                            )
                            outcomes.append(
                                ApprovedChunkOutcome(record=record, receipt=receipt)
                            )
                            continue

                        self._insert_approved_row(self._conn, record, now)
                        self._conn.execute(
                            """
                            UPDATE tickets
                            SET statements_approved = statements_approved + 1, updated_at = ?
                            WHERE ticket_id = ?
                            """,
                            (now, record.ticket_id),
                        )
                        receipt = CommitReceipt(
                            ticket_id=record.ticket_id,
                            stmt_index=record.stmt_index,
                            stmt_sha256=record.stmt_sha256,
                            deduplicated=False,
                            policy_version=record.policy_version,
                            ticket_revision=record.ticket_revision,
                        )
                        outcomes.append(ApprovedChunkOutcome(record=record, receipt=receipt))

                    for blocked in blocked_records:
                        self._insert_blocked_locked(blocked, now)

                    current = self.get_ticket(ticket_id)
                    next_plan = plan_id if plan_id else current.plan_id
                    next_policy_ver = (
                        rebind_policy_version
                        if rebind_policy_version is not None
                        else current.bound_policy_version
                    )
                    next_eof = current.eof_reached or eof
                    next_status = "completed" if next_eof else current.status
                    cur = self._conn.execute(
                        """
                        UPDATE tickets
                        SET plan_id = ?,
                            bound_policy_version = ?,
                            ticket_revision = ticket_revision + 1,
                            bytes_processed = bytes_processed + ?,
                            chunks_processed = chunks_processed + 1,
                            eof_reached = ?,
                            status = ?,
                            updated_at = ?
                        WHERE ticket_id = ? AND ticket_revision = ?
                        """,
                        (
                            next_plan,
                            next_policy_ver,
                            bytes_delta,
                            int(next_eof),
                            next_status,
                            now,
                            ticket_id,
                            expected_revision,
                        ),
                    )
                    if cur.rowcount != 1:
                        raise CatalogError(
                            CatalogErrorCode.ERR_OPTIMISTIC_LOCK_CONFLICT,
                            f"ticket {ticket_id} expected revision {expected_revision}, "
                            "concurrent checkpoint update detected",
                            detail={
                                "ticket_id": ticket_id,
                                "expected_revision": expected_revision,
                            },
                        )

                    checkpoint = self.get_ticket(ticket_id)
                    outcome_tuple = tuple(outcomes)
                    response = response_factory(checkpoint, outcome_tuple)
                    response_json = json.dumps(response, ensure_ascii=False, default=str)

                    self._conn.execute(
                        """
                        INSERT INTO ticket_chunks (
                            ticket_id, seq, payload, byte_start, byte_end, chunk_sha256,
                            encoding, eof, status, response_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'committed', ?, ?)
                        """,
                        (
                            ticket_id,
                            seq,
                            sqlite3.Binary(payload),
                            byte_start,
                            byte_end,
                            chunk_sha256,
                            encoding,
                            int(eof),
                            response_json,
                            now,
                        ),
                    )
            except sqlite3.IntegrityError as exc:
                # A concurrent committer already owns (ticket_id, seq) or a ledger
                # unique key; the transaction above was rolled back atomically.
                raise CatalogError(
                    CatalogErrorCode.ERR_CHUNK_SEQ_CONFLICT,
                    f"chunk seq {seq} for ticket {ticket_id} conflicts with an "
                    "already committed chunk or ledger key",
                    detail={"ticket_id": ticket_id, "seq": seq},
                ) from exc

            stored = self.get_chunk(ticket_id, seq)
            if stored is None:  # pragma: no cover - defensive
                raise CatalogError(
                    CatalogErrorCode.ERR_CHUNK_SEQ_CONFLICT,
                    f"chunk {ticket_id}#{seq} missing after commit",
                )
            return ChunkCommitResult(
                checkpoint=checkpoint,
                outcomes=outcome_tuple,
                response=response,
                chunk=stored,
            )

    def _enforce_commit_policy(
        self,
        record: ApprovedStatementRecord,
        active_policy: PolicySnapshot,
    ) -> BlockedOpRecord | None:
        """Catalog-side durability backstop mirroring the shield version/freeze rules."""
        if record.policy_version < active_policy.policy_version:
            return BlockedOpRecord(
                ticket_id=record.ticket_id,
                plan_id=record.plan_id,
                stmt_index=record.stmt_index,
                error_code=CatalogErrorCode.ERR_STALE_POLICY_VERSION.value,
                reason=(
                    f"statement policy_version {record.policy_version} is older than "
                    f"active {active_policy.policy_version}"
                ),
                statement_kind=record.statement_kind,
                target_tables=record.target_tables,
                lock_risk_score=record.lock_risk_score,
                policy_version=active_policy.policy_version,
                sql_excerpt=record.sql_text[:200],
                byte_start=record.byte_start,
                byte_end=record.byte_end,
            )
        if (
            active_policy.freeze_window_active
            and record.statement_kind.upper() in _MUTATING_OPS
        ):
            return BlockedOpRecord(
                ticket_id=record.ticket_id,
                plan_id=record.plan_id,
                stmt_index=record.stmt_index,
                error_code=CatalogErrorCode.ERR_FREEZE_WINDOW_ACTIVE.value,
                reason=f"freeze window active; mutating statement {record.statement_kind} rejected",
                statement_kind=record.statement_kind,
                target_tables=record.target_tables,
                lock_risk_score=record.lock_risk_score,
                policy_version=active_policy.policy_version,
                sql_excerpt=record.sql_text[:200],
                byte_start=record.byte_start,
                byte_end=record.byte_end,
            )
        return None

    def _insert_approved_row(
        self, conn: sqlite3.Connection, record: ApprovedStatementRecord, now: float
    ) -> None:
        conn.execute(
            """
            INSERT INTO approved_statements (
                ticket_id, plan_id, stmt_index, stmt_sha256, statement_kind,
                target_tables_json, lock_risk_score, policy_version,
                ticket_revision, early_emitted, sql_text,
                byte_start, byte_end, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.ticket_id,
                record.plan_id,
                record.stmt_index,
                record.stmt_sha256,
                record.statement_kind,
                json.dumps(list(record.target_tables), ensure_ascii=False),
                record.lock_risk_score,
                record.policy_version,
                record.ticket_revision,
                int(record.early_emitted),
                record.sql_text,
                record.byte_start,
                record.byte_end,
                now,
            ),
        )

    def _insert_blocked_locked(self, record: BlockedOpRecord, now: float) -> None:
        self._conn.execute(
            """
            INSERT INTO blocked_operations (
                ticket_id, plan_id, stmt_index, error_code, reason,
                statement_kind, target_tables_json, lock_risk_score,
                policy_version, sql_excerpt, byte_start, byte_end, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.ticket_id,
                record.plan_id,
                record.stmt_index,
                record.error_code,
                record.reason,
                record.statement_kind,
                json.dumps(list(record.target_tables), ensure_ascii=False),
                record.lock_risk_score,
                record.policy_version,
                record.sql_excerpt,
                record.byte_start,
                record.byte_end,
                now,
            ),
        )
        self._conn.execute(
            """
            UPDATE tickets
            SET statements_blocked = statements_blocked + 1, updated_at = ?
            WHERE ticket_id = ?
            """,
            (now, record.ticket_id),
        )

    @staticmethod
    def _row_to_chunk(row: sqlite3.Row) -> StoredChunk:
        try:
            response = json.loads(row["response_json"] or "{}")
        except (ValueError, TypeError):
            response = {}
        if not isinstance(response, dict):
            response = {}
        return StoredChunk(
            ticket_id=str(row["ticket_id"]),
            seq=int(row["seq"]),
            payload=bytes(row["payload"]),
            byte_start=int(row["byte_start"]),
            byte_end=int(row["byte_end"]),
            chunk_sha256=str(row["chunk_sha256"]),
            encoding=str(row["encoding"] or "utf-8"),
            eof=bool(row["eof"]),
            status=str(row["status"]),
            response=response,
            created_at=float(row["created_at"]),
        )

    def commit_approved_statement(
        self,
        record: ApprovedStatementRecord,
        *,
        enforce_policy_version: bool = True,
    ) -> CommitReceipt:
        """Idempotently persist an approved statement while rejecting stale policies."""
        with self._lock:
            active_policy = self.get_active_policy()
            if enforce_policy_version and record.policy_version < active_policy.policy_version:
                raise CatalogError(
                    CatalogErrorCode.ERR_STALE_POLICY_VERSION,
                    f"statement policy_version {record.policy_version} is older than active {active_policy.policy_version}",
                    detail={
                        "statement_policy_version": record.policy_version,
                        "active_policy_version": active_policy.policy_version,
                    },
                )
            if active_policy.freeze_window_active and record.statement_kind.upper() in _MUTATING_OPS:
                raise CatalogError(
                    CatalogErrorCode.ERR_FREEZE_WINDOW_ACTIVE,
                    f"freeze window active; mutating statement {record.statement_kind} rejected",
                    detail={"active_policy_version": active_policy.policy_version},
                )

            existing = self._conn.execute(
                """
                SELECT policy_version, ticket_revision
                FROM approved_statements
                WHERE ticket_id = ? AND stmt_index = ? AND stmt_sha256 = ?
                """,
                (record.ticket_id, record.stmt_index, record.stmt_sha256),
            ).fetchone()
            if existing is not None:
                return CommitReceipt(
                    ticket_id=record.ticket_id,
                    stmt_index=record.stmt_index,
                    stmt_sha256=record.stmt_sha256,
                    deduplicated=True,
                    policy_version=int(existing["policy_version"]),
                    ticket_revision=int(existing["ticket_revision"]),
                )

            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO approved_statements (
                        ticket_id, plan_id, stmt_index, stmt_sha256, statement_kind,
                        target_tables_json, lock_risk_score, policy_version,
                        ticket_revision, early_emitted, sql_text,
                        byte_start, byte_end, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.ticket_id,
                        record.plan_id,
                        record.stmt_index,
                        record.stmt_sha256,
                        record.statement_kind,
                        json.dumps(list(record.target_tables), ensure_ascii=False),
                        record.lock_risk_score,
                        record.policy_version,
                        record.ticket_revision,
                        int(record.early_emitted),
                        record.sql_text,
                        record.byte_start,
                        record.byte_end,
                        time.time(),
                    ),
                )
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET statements_approved = statements_approved + 1,
                        updated_at = ?
                    WHERE ticket_id = ?
                    """,
                    (time.time(), record.ticket_id),
                )
            return CommitReceipt(
                ticket_id=record.ticket_id,
                stmt_index=record.stmt_index,
                stmt_sha256=record.stmt_sha256,
                deduplicated=False,
                policy_version=record.policy_version,
                ticket_revision=record.ticket_revision,
            )

    def record_blocked_operation(self, record: BlockedOpRecord) -> None:
        """Persist a blocked or quarantined operation for audit queries."""
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO blocked_operations (
                        ticket_id, plan_id, stmt_index, error_code, reason,
                        statement_kind, target_tables_json, lock_risk_score,
                        policy_version, sql_excerpt, byte_start, byte_end, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.ticket_id,
                        record.plan_id,
                        record.stmt_index,
                        record.error_code,
                        record.reason,
                        record.statement_kind,
                        json.dumps(list(record.target_tables), ensure_ascii=False),
                        record.lock_risk_score,
                        record.policy_version,
                        record.sql_excerpt,
                        record.byte_start,
                        record.byte_end,
                        time.time(),
                    ),
                )
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET statements_blocked = statements_blocked + 1,
                        updated_at = ?
                    WHERE ticket_id = ?
                    """,
                    (time.time(), record.ticket_id),
                )

    def list_approved_statements(self, ticket_id: str) -> list[ApprovedStatementRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM approved_statements
                WHERE ticket_id = ?
                ORDER BY stmt_index ASC, id ASC
                """,
                (ticket_id,),
            ).fetchall()
            return [
                ApprovedStatementRecord(
                    ticket_id=str(row["ticket_id"]),
                    plan_id=str(row["plan_id"]),
                    stmt_index=int(row["stmt_index"]),
                    stmt_sha256=str(row["stmt_sha256"]),
                    statement_kind=str(row["statement_kind"]),
                    target_tables=tuple(json.loads(row["target_tables_json"])),
                    lock_risk_score=int(row["lock_risk_score"]),
                    policy_version=int(row["policy_version"]),
                    ticket_revision=int(row["ticket_revision"]),
                    early_emitted=bool(row["early_emitted"]),
                    sql_text=str(row["sql_text"]),
                    byte_start=int(row["byte_start"]),
                    byte_end=int(row["byte_end"]),
                )
                for row in rows
            ]

    def list_blocked_operations(self, ticket_id: str) -> list[BlockedOpRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM blocked_operations
                WHERE ticket_id = ?
                ORDER BY id ASC
                """,
                (ticket_id,),
            ).fetchall()
            return [
                BlockedOpRecord(
                    ticket_id=str(row["ticket_id"]),
                    plan_id=str(row["plan_id"]),
                    stmt_index=int(row["stmt_index"]),
                    error_code=str(row["error_code"]),
                    reason=str(row["reason"]),
                    statement_kind=str(row["statement_kind"]),
                    target_tables=tuple(json.loads(row["target_tables_json"])),
                    lock_risk_score=int(row["lock_risk_score"]),
                    policy_version=int(row["policy_version"]),
                    sql_excerpt=str(row["sql_excerpt"]),
                    byte_start=int(row["byte_start"]),
                    byte_end=int(row["byte_end"]),
                )
                for row in rows
            ]

    def _init_schema(self, initial_policy: PolicySnapshot | None) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            with self._conn:
                self._conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS policy_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        policy_version INTEGER NOT NULL,
                        revision INTEGER NOT NULL,
                        max_lock_risk_score INTEGER NOT NULL,
                        allow_early_emit_select INTEGER NOT NULL,
                        require_where_on_mutation INTEGER NOT NULL,
                        freeze_window_active INTEGER NOT NULL,
                        protected_tables_json TEXT NOT NULL,
                        updated_by TEXT NOT NULL,
                        updated_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS policy_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        policy_version INTEGER NOT NULL,
                        revision INTEGER NOT NULL,
                        max_lock_risk_score INTEGER NOT NULL,
                        freeze_window_active INTEGER NOT NULL,
                        protected_tables_json TEXT NOT NULL,
                        updated_by TEXT NOT NULL,
                        updated_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS tickets (
                        ticket_id TEXT PRIMARY KEY,
                        environment TEXT NOT NULL,
                        plan_id TEXT NOT NULL,
                        bound_policy_version INTEGER NOT NULL,
                        ticket_revision INTEGER NOT NULL,
                        bytes_processed INTEGER NOT NULL,
                        chunks_processed INTEGER NOT NULL,
                        statements_approved INTEGER NOT NULL,
                        statements_blocked INTEGER NOT NULL,
                        eof_reached INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        metadata_json TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS approved_statements (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ticket_id TEXT NOT NULL,
                        plan_id TEXT NOT NULL,
                        stmt_index INTEGER NOT NULL,
                        stmt_sha256 TEXT NOT NULL,
                        statement_kind TEXT NOT NULL,
                        target_tables_json TEXT NOT NULL,
                        lock_risk_score INTEGER NOT NULL,
                        policy_version INTEGER NOT NULL,
                        ticket_revision INTEGER NOT NULL,
                        early_emitted INTEGER NOT NULL,
                        sql_text TEXT NOT NULL,
                        byte_start INTEGER NOT NULL,
                        byte_end INTEGER NOT NULL,
                        created_at REAL NOT NULL,
                        UNIQUE (ticket_id, stmt_index, stmt_sha256)
                    );

                    CREATE TABLE IF NOT EXISTS blocked_operations (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ticket_id TEXT NOT NULL,
                        plan_id TEXT NOT NULL,
                        stmt_index INTEGER NOT NULL,
                        error_code TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        statement_kind TEXT NOT NULL,
                        target_tables_json TEXT NOT NULL,
                        lock_risk_score INTEGER NOT NULL,
                        policy_version INTEGER NOT NULL,
                        sql_excerpt TEXT NOT NULL,
                        byte_start INTEGER NOT NULL,
                        byte_end INTEGER NOT NULL,
                        created_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS ticket_chunks (
                        ticket_id TEXT NOT NULL,
                        seq INTEGER NOT NULL,
                        payload BLOB NOT NULL,
                        byte_start INTEGER NOT NULL,
                        byte_end INTEGER NOT NULL,
                        chunk_sha256 TEXT NOT NULL,
                        encoding TEXT NOT NULL DEFAULT 'utf-8',
                        eof INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL DEFAULT 'committed',
                        response_json TEXT NOT NULL DEFAULT '{}',
                        created_at REAL NOT NULL,
                        PRIMARY KEY (ticket_id, seq)
                    );

                    CREATE INDEX IF NOT EXISTS idx_ticket_chunks_ticket_seq
                        ON ticket_chunks (ticket_id, seq);
                    """
                )
                row = self._conn.execute("SELECT id FROM policy_state WHERE id = 1").fetchone()
                if row is None:
                    seed = initial_policy or PolicySnapshot(
                        policy_version=1,
                        revision=1,
                        max_lock_risk_score=60,
                        allow_early_emit_select=True,
                        require_where_on_mutation=True,
                        freeze_window_active=False,
                        protected_tables=_DEFAULT_RULES,
                        updated_by="bootstrap",
                        updated_at=time.time(),
                    )
                    rules_json = json.dumps(
                        [r.to_dict() for r in seed.protected_tables],
                        ensure_ascii=False,
                    )
                    self._conn.execute(
                        """
                        INSERT INTO policy_state (
                            id, policy_version, revision, max_lock_risk_score,
                            allow_early_emit_select, require_where_on_mutation,
                            freeze_window_active, protected_tables_json,
                            updated_by, updated_at
                        ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            seed.policy_version,
                            seed.revision,
                            seed.max_lock_risk_score,
                            int(seed.allow_early_emit_select),
                            int(seed.require_where_on_mutation),
                            int(seed.freeze_window_active),
                            rules_json,
                            seed.updated_by,
                            seed.updated_at or time.time(),
                        ),
                    )
