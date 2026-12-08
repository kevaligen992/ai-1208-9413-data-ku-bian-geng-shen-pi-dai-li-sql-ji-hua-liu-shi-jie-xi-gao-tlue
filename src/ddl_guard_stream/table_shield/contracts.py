"""Data contracts for SQL statement risk scoring, buffering, and policy verdicts."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ShieldAction(str, Enum):
    """Decision emitted by the table write shield."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class BufferingMode(str, Enum):
    """Streaming emission strategy for an in-flight SQL statement."""

    EARLY_EMIT_CANDIDATE = "EARLY_EMIT_CANDIDATE"
    BUFFER_UNTIL_SEMICOLON = "BUFFER_UNTIL_SEMICOLON"


class RiskTier(str, Enum):
    """Normalized lock and write impact tier."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ShieldReasonCode(str, Enum):
    """Typed reason codes for allow and block verdicts."""

    OK_APPROVED = "OK_APPROVED"
    ERR_STALE_POLICY_VERSION = "ERR_STALE_POLICY_VERSION"
    ERR_FREEZE_WINDOW_ACTIVE = "ERR_FREEZE_WINDOW_ACTIVE"
    ERR_MISSING_WHERE_CLAUSE = "ERR_MISSING_WHERE_CLAUSE"
    ERR_PROTECTED_TABLE_WRITE_DENIED = "ERR_PROTECTED_TABLE_WRITE_DENIED"
    ERR_TABLE_LOCK_RISK_EXCEEDED = "ERR_TABLE_LOCK_RISK_EXCEEDED"
    ERR_GLOBAL_LOCK_RISK_EXCEEDED = "ERR_GLOBAL_LOCK_RISK_EXCEEDED"
    ERR_UNKNOWN_STATEMENT_BLOCKED = "ERR_UNKNOWN_STATEMENT_BLOCKED"


@dataclass(frozen=True)
class BufferingDecision:
    """Guidance on whether an in-flight statement must wait for semicolon completion."""

    mode: BufferingMode
    reason: str
    stmt_index: int
    statement_kind: str

    def to_dict(self) -> dict[str, object]:
        return {
            "mode": self.mode.value,
            "reason": self.reason,
            "stmt_index": self.stmt_index,
            "statement_kind": self.statement_kind,
        }


@dataclass(frozen=True)
class ShieldVerdict:
    """Authoritative policy decision for a completed SQL statement."""

    action: ShieldAction
    reason_code: ShieldReasonCode
    reason: str
    stmt_index: int
    statement_kind: str
    target_tables: tuple[str, ...]
    lock_risk_score: int
    risk_tier: RiskTier
    evaluated_policy_version: int
    statement_policy_version: int
    early_emit_eligible: bool
    matched_rules: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.action == ShieldAction.ALLOW

    def to_dict(self) -> dict[str, object]:
        return {
            "action": self.action.value,
            "reason_code": self.reason_code.value,
            "reason": self.reason,
            "stmt_index": self.stmt_index,
            "statement_kind": self.statement_kind,
            "target_tables": list(self.target_tables),
            "lock_risk_score": self.lock_risk_score,
            "risk_tier": self.risk_tier.value,
            "evaluated_policy_version": self.evaluated_policy_version,
            "statement_policy_version": self.statement_policy_version,
            "early_emit_eligible": self.early_emit_eligible,
            "matched_rules": list(self.matched_rules),
        }
