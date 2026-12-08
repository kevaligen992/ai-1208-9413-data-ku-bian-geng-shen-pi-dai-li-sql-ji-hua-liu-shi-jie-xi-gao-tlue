"""Contracts for quarantined SQL operations, security findings, and resync."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..dba_catalog.contracts import BlockedOpRecord


class QuarantineCategory(str, Enum):
    """High-level classification for quarantined stream artifacts."""

    LEXICAL_FAULT = "LEXICAL_FAULT"
    TRUNCATED_EOF = "TRUNCATED_EOF"
    POLICY_BLOCK = "POLICY_BLOCK"
    SQL_INJECTION = "SQL_INJECTION"
    CATALOG_REJECT = "CATALOG_REJECT"


class QuarantineErrorCode(str, Enum):
    """Typed error codes for quarantine entries."""

    ERR_TRUNCATED_STATEMENT_EOF = "ERR_TRUNCATED_STATEMENT_EOF"
    ERR_SQLI_TAUTOLOGY = "ERR_SQLI_TAUTOLOGY"
    ERR_SQLI_UNION_PROBE = "ERR_SQLI_UNION_PROBE"
    ERR_SQLI_SYSTEM_CATALOG_PROBE = "ERR_SQLI_SYSTEM_CATALOG_PROBE"
    ERR_SQLI_SIDE_CHANNEL = "ERR_SQLI_SIDE_CHANNEL"


@dataclass(frozen=True)
class SecurityFinding:
    """SQL injection or smuggling pattern detected on a parsed statement."""

    code: QuarantineErrorCode
    reason: str
    matched_pattern: str
    severity: str = "CRITICAL"

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code.value,
            "reason": self.reason,
            "matched_pattern": self.matched_pattern,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class QuarantineEntry:
    """Isolated audit ticket for a blocked, malformed, or hostile SQL artifact."""

    ticket_id: str
    plan_id: str
    stmt_index: int
    category: QuarantineCategory
    error_code: str
    reason: str
    statement_kind: str
    target_tables: tuple[str, ...]
    lock_risk_score: int
    policy_version: int
    sql_excerpt: str
    byte_start: int
    byte_end: int
    poison_isolated: bool = True

    def to_catalog_record(self) -> BlockedOpRecord:
        return BlockedOpRecord(
            ticket_id=self.ticket_id,
            plan_id=self.plan_id,
            stmt_index=self.stmt_index,
            error_code=self.error_code,
            reason=self.reason,
            statement_kind=self.statement_kind,
            target_tables=self.target_tables,
            lock_risk_score=self.lock_risk_score,
            policy_version=self.policy_version,
            sql_excerpt=self.sql_excerpt,
            byte_start=self.byte_start,
            byte_end=self.byte_end,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "ticket_id": self.ticket_id,
            "plan_id": self.plan_id,
            "stmt_index": self.stmt_index,
            "category": self.category.value,
            "error_code": self.error_code,
            "reason": self.reason,
            "statement_kind": self.statement_kind,
            "target_tables": list(self.target_tables),
            "lock_risk_score": self.lock_risk_score,
            "policy_version": self.policy_version,
            "sql_excerpt": self.sql_excerpt,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "poison_isolated": self.poison_isolated,
        }


@dataclass(frozen=True)
class ResyncReport:
    """Outcome of scanning past a corrupted SQL segment to find a clean anchor."""

    recovered: bool
    skipped_bytes: int
    anchor_kind: str
    remaining_bytes: bytes

    def to_dict(self) -> dict[str, object]:
        return {
            "recovered": self.recovered,
            "skipped_bytes": self.skipped_bytes,
            "anchor_kind": self.anchor_kind,
            "remaining_length": len(self.remaining_bytes),
        }
