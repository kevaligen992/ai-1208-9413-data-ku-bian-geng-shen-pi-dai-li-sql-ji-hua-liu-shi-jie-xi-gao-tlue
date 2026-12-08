"""Data contracts for SQL execution plan parsing, classification, and TX state."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from ..sql_scanner.contracts import SqlToken


class StatementKind(str, Enum):
    """Normalized SQL statement categories."""

    SELECT = "SELECT"
    INSERT = "INSERT"
    UPDATE = "UPDATE"
    DELETE = "DELETE"
    ALTER = "ALTER"
    DROP = "DROP"
    TRUNCATE = "TRUNCATE"
    CREATE = "CREATE"
    BEGIN = "BEGIN"
    COMMIT = "COMMIT"
    ROLLBACK = "ROLLBACK"
    SAVEPOINT = "SAVEPOINT"
    SET = "SET"
    UNKNOWN = "UNKNOWN"

    @property
    def is_mutating(self) -> bool:
        return self in {
            StatementKind.INSERT,
            StatementKind.UPDATE,
            StatementKind.DELETE,
            StatementKind.ALTER,
            StatementKind.DROP,
            StatementKind.TRUNCATE,
            StatementKind.CREATE,
        }

    @property
    def is_ddl(self) -> bool:
        return self in {
            StatementKind.ALTER,
            StatementKind.DROP,
            StatementKind.TRUNCATE,
            StatementKind.CREATE,
        }


@dataclass(frozen=True)
class PlanHeaderMetadata:
    """Structured plan metadata extracted from leading `-- @key=value` comments."""

    plan_id: str = ""
    environment: str = "production"
    declared_policy_version: int | None = None
    ticket_ref: str = ""
    author: str = ""
    extra: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "plan_id": self.plan_id,
            "environment": self.environment,
            "declared_policy_version": self.declared_policy_version,
            "ticket_ref": self.ticket_ref,
            "author": self.author,
            "extra": dict(self.extra),
        }


@dataclass(frozen=True)
class ParsedStatement:
    """Completed SQL statement emitted when a top-level semicolon is reached."""

    stmt_index: int
    plan_id: str
    kind: StatementKind
    target_tables: tuple[str, ...]
    has_where_clause: bool
    has_dollar_body: bool
    tx_depth_before: int
    tx_depth_after: int
    policy_version: int
    declared_policy_version: int | None
    ticket_revision: int
    sql_text: str
    stmt_sha256: str
    byte_start: int
    byte_end: int
    tokens: tuple[SqlToken, ...]
    anomalies: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "stmt_index": self.stmt_index,
            "plan_id": self.plan_id,
            "kind": self.kind.value,
            "target_tables": list(self.target_tables),
            "has_where_clause": self.has_where_clause,
            "has_dollar_body": self.has_dollar_body,
            "tx_depth_before": self.tx_depth_before,
            "tx_depth_after": self.tx_depth_after,
            "policy_version": self.policy_version,
            "declared_policy_version": self.declared_policy_version,
            "ticket_revision": self.ticket_revision,
            "sql_text": self.sql_text,
            "stmt_sha256": self.stmt_sha256,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "anomalies": list(self.anomalies),
        }


@dataclass(frozen=True)
class InFlightStatement:
    """Preview of an unterminated statement currently buffered in the FSM."""

    stmt_index: int
    kind: StatementKind
    target_tables: tuple[str, ...]
    token_count: int
    byte_start: int
    byte_end: int
    sql_preview: str


@dataclass(frozen=True)
class TruncatedStatementEvent:
    """Unterminated statement fragment left in the FSM buffer at EOF."""

    stmt_index: int
    plan_id: str
    kind: StatementKind
    target_tables: tuple[str, ...]
    sql_excerpt: str
    byte_start: int
    byte_end: int
    policy_version: int
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "stmt_index": self.stmt_index,
            "plan_id": self.plan_id,
            "kind": self.kind.value,
            "target_tables": list(self.target_tables),
            "sql_excerpt": self.sql_excerpt,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "policy_version": self.policy_version,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class FsmFeedResult:
    """Batch output returned after feeding tokens into the change plan FSM."""

    statements: tuple[ParsedStatement, ...]
    truncated: tuple[TruncatedStatementEvent, ...]
    header: PlanHeaderMetadata
    tx_depth: int
    in_flight: InFlightStatement | None
