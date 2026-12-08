"""Contracts for versioned DBA table policies, checkpoints, and commit ledger."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class CatalogErrorCode(str, Enum):
    """Typed error codes raised by the SQLite WAL catalog."""

    ERR_OPTIMISTIC_LOCK_CONFLICT = "ERR_OPTIMISTIC_LOCK_CONFLICT"
    ERR_STALE_POLICY_VERSION = "ERR_STALE_POLICY_VERSION"
    ERR_FREEZE_WINDOW_ACTIVE = "ERR_FREEZE_WINDOW_ACTIVE"
    ERR_TICKET_NOT_FOUND = "ERR_TICKET_NOT_FOUND"
    ERR_TICKET_EXISTS = "ERR_TICKET_EXISTS"
    ERR_INVALID_POLICY = "ERR_INVALID_POLICY"
    ERR_CHUNK_SEQ_CONFLICT = "ERR_CHUNK_SEQ_CONFLICT"
    ERR_CHUNK_PAYLOAD_MISMATCH = "ERR_CHUNK_PAYLOAD_MISMATCH"


class CatalogError(Exception):
    """Typed exception for catalog persistence and version enforcement errors."""

    def __init__(self, code: CatalogErrorCode, message: str, detail: dict[str, object] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = dict(detail or {})

    def to_dict(self) -> dict[str, object]:
        return {
            "error_code": self.code.value,
            "message": self.message,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ProtectedTableRule:
    """Table-level write permission and lock-risk ceiling."""

    table_name: str
    allowed_ops: tuple[str, ...]
    max_lock_risk: int = 30
    require_ticket_approval: bool = True

    def normalized_table(self) -> str:
        return self.table_name.strip().lower()

    def allows_operation(self, op: str) -> bool:
        return op.upper() in {item.upper() for item in self.allowed_ops}

    def to_dict(self) -> dict[str, object]:
        return {
            "table_name": self.table_name,
            "allowed_ops": list(self.allowed_ops),
            "max_lock_risk": self.max_lock_risk,
            "require_ticket_approval": self.require_ticket_approval,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, object]) -> ProtectedTableRule:
        ops_raw = raw.get("allowed_ops", ["SELECT"])
        ops = tuple(str(item).upper() for item in ops_raw) if isinstance(ops_raw, (list, tuple)) else ("SELECT",)
        return cls(
            table_name=str(raw["table_name"]).strip(),
            allowed_ops=ops,
            max_lock_risk=int(raw.get("max_lock_risk", 30)),
            require_ticket_approval=bool(raw.get("require_ticket_approval", True)),
        )


@dataclass(frozen=True)
class PolicySnapshot:
    """Authoritative table-protection policy state persisted in SQLite."""

    policy_version: int
    revision: int
    max_lock_risk_score: int
    allow_early_emit_select: bool
    require_where_on_mutation: bool
    freeze_window_active: bool
    protected_tables: tuple[ProtectedTableRule, ...]
    updated_by: str = "system"
    updated_at: float = 0.0

    def rule_for_table(self, table_name: str) -> ProtectedTableRule | None:
        target = table_name.strip().lower()
        short = target.split(".")[-1]
        for rule in self.protected_tables:
            rule_norm = rule.normalized_table()
            if rule_norm == target or rule_norm == short:
                return rule
        return None

    def to_dict(self) -> dict[str, object]:
        return {
            "policy_version": self.policy_version,
            "revision": self.revision,
            "max_lock_risk_score": self.max_lock_risk_score,
            "allow_early_emit_select": self.allow_early_emit_select,
            "require_where_on_mutation": self.require_where_on_mutation,
            "freeze_window_active": self.freeze_window_active,
            "protected_tables": [r.to_dict() for r in self.protected_tables],
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class PolicyUpdateRequest:
    """Optimistically locked update to the active table-protection policy."""

    expected_revision: int
    max_lock_risk_score: int | None = None
    allow_early_emit_select: bool | None = None
    require_where_on_mutation: bool | None = None
    freeze_window_active: bool | None = None
    protected_tables: tuple[ProtectedTableRule, ...] | None = None
    updated_by: str = "dba-operator"


@dataclass(frozen=True)
class ApprovedStatementRecord:
    """Persisted approved SQL statement entry."""

    ticket_id: str
    plan_id: str
    stmt_index: int
    stmt_sha256: str
    statement_kind: str
    target_tables: tuple[str, ...]
    lock_risk_score: int
    policy_version: int
    ticket_revision: int
    early_emitted: bool
    sql_text: str
    byte_start: int
    byte_end: int

    def to_dict(self) -> dict[str, object]:
        return {
            "ticket_id": self.ticket_id,
            "plan_id": self.plan_id,
            "stmt_index": self.stmt_index,
            "stmt_sha256": self.stmt_sha256,
            "statement_kind": self.statement_kind,
            "target_tables": list(self.target_tables),
            "lock_risk_score": self.lock_risk_score,
            "policy_version": self.policy_version,
            "ticket_revision": self.ticket_revision,
            "early_emitted": self.early_emitted,
            "sql_text": self.sql_text,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
        }


@dataclass(frozen=True)
class BlockedOpRecord:
    """Persisted quarantined or blocked operation entry."""

    ticket_id: str
    plan_id: str
    stmt_index: int
    error_code: str
    reason: str
    statement_kind: str
    target_tables: tuple[str, ...]
    lock_risk_score: int
    policy_version: int
    sql_excerpt: str
    byte_start: int
    byte_end: int

    def to_dict(self) -> dict[str, object]:
        return {
            "ticket_id": self.ticket_id,
            "plan_id": self.plan_id,
            "stmt_index": self.stmt_index,
            "error_code": self.error_code,
            "reason": self.reason,
            "statement_kind": self.statement_kind,
            "target_tables": list(self.target_tables),
            "lock_risk_score": self.lock_risk_score,
            "policy_version": self.policy_version,
            "sql_excerpt": self.sql_excerpt,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
        }


@dataclass(frozen=True)
class CommitReceipt:
    """Result of an idempotent approved-statement commit."""

    ticket_id: str
    stmt_index: int
    stmt_sha256: str
    deduplicated: bool
    policy_version: int
    ticket_revision: int


@dataclass(frozen=True)
class TicketCheckpoint:
    """Persisted progress checkpoint for a streaming DBA change ticket."""

    ticket_id: str
    environment: str
    plan_id: str
    bound_policy_version: int
    ticket_revision: int
    bytes_processed: int
    chunks_processed: int
    statements_approved: int
    statements_blocked: int
    eof_reached: bool
    status: str = "active"
    metadata: dict[str, str] = field(default_factory=dict)

    @property
    def next_seq(self) -> int:
        """Sequence number of the first chunk not yet durably committed."""
        return self.chunks_processed

    def to_dict(self) -> dict[str, object]:
        return {
            "ticket_id": self.ticket_id,
            "environment": self.environment,
            "plan_id": self.plan_id,
            "bound_policy_version": self.bound_policy_version,
            "ticket_revision": self.ticket_revision,
            "bytes_processed": self.bytes_processed,
            "chunks_processed": self.chunks_processed,
            "next_seq": self.next_seq,
            "statements_approved": self.statements_approved,
            "statements_blocked": self.statements_blocked,
            "eof_reached": self.eof_reached,
            "status": self.status,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class StoredChunk:
    """Durable chunk ledger row: exact bytes, offsets, hash, and cached receipt."""

    ticket_id: str
    seq: int
    payload: bytes
    byte_start: int
    byte_end: int
    chunk_sha256: str
    encoding: str
    eof: bool
    status: str
    response: dict[str, object]
    created_at: float

    def receipt_dict(self) -> dict[str, object]:
        return {
            "ticket_id": self.ticket_id,
            "seq": self.seq,
            "ack_seq": self.seq + 1,
            "next_seq": self.seq + 1,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "chunk_sha256": self.chunk_sha256,
            "encoding": self.encoding,
            "eof": self.eof,
            "committed": True,
        }


@dataclass(frozen=True)
class ApprovedChunkOutcome:
    """Per-approved-candidate result inside an atomic chunk commit."""

    record: ApprovedStatementRecord
    receipt: CommitReceipt | None
    rejection: BlockedOpRecord | None = None


@dataclass(frozen=True)
class ChunkCommitResult:
    """Result of atomically persisting one chunk's effects and ack."""

    checkpoint: TicketCheckpoint
    outcomes: tuple[ApprovedChunkOutcome, ...]
    response: dict[str, object]
    chunk: StoredChunk
