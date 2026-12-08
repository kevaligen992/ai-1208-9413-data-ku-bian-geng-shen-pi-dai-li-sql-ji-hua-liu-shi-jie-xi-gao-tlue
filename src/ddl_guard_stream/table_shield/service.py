"""Table-level write permission, lock-risk scoring, and buffering policy engine."""

from __future__ import annotations

from ..change_fsm.contracts import InFlightStatement, ParsedStatement, StatementKind
from ..dba_catalog.contracts import PolicySnapshot
from .contracts import (
    BufferingDecision,
    BufferingMode,
    RiskTier,
    ShieldAction,
    ShieldReasonCode,
    ShieldVerdict,
)

_BASE_LOCK_RISK: dict[StatementKind, int] = {
    StatementKind.SELECT: 0,
    StatementKind.BEGIN: 0,
    StatementKind.COMMIT: 0,
    StatementKind.ROLLBACK: 0,
    StatementKind.SAVEPOINT: 0,
    StatementKind.SET: 5,
    StatementKind.INSERT: 15,
    StatementKind.UPDATE: 25,
    StatementKind.DELETE: 30,
    StatementKind.CREATE: 35,
    StatementKind.ALTER: 70,
    StatementKind.TRUNCATE: 95,
    StatementKind.DROP: 100,
    StatementKind.UNKNOWN: 65,
}

_EARLY_EMIT_FORBIDDEN_WORDS = frozenset({"UNION", "INTO", "FOR", "LOCK", "WAIT", "SLEEP"})


class TableWriteShield:
    """Evaluates buffering policies, lock risk ceilings, and protected table rules."""

    def decide_buffering(
        self,
        in_flight: InFlightStatement,
        policy: PolicySnapshot,
    ) -> BufferingDecision:
        """Decide whether an in-flight statement may emit early or must buffer until `;`."""
        if in_flight.kind != StatementKind.SELECT:
            return BufferingDecision(
                mode=BufferingMode.BUFFER_UNTIL_SEMICOLON,
                reason=f"{in_flight.kind.value} requires full-statement buffering prior to execution",
                stmt_index=in_flight.stmt_index,
                statement_kind=in_flight.kind.value,
            )

        if not policy.allow_early_emit_select:
            return BufferingDecision(
                mode=BufferingMode.BUFFER_UNTIL_SEMICOLON,
                reason="early-emit disabled by active policy",
                stmt_index=in_flight.stmt_index,
                statement_kind=in_flight.kind.value,
            )

        if not in_flight.target_tables:
            return BufferingDecision(
                mode=BufferingMode.BUFFER_UNTIL_SEMICOLON,
                reason="target table not yet identified in streaming SELECT",
                stmt_index=in_flight.stmt_index,
                statement_kind=in_flight.kind.value,
            )

        upper_words = {
            token.strip("(),;")
            for token in in_flight.sql_preview.upper().split()
            if token.strip("(),;")
        }
        if upper_words & _EARLY_EMIT_FORBIDDEN_WORDS:
            return BufferingDecision(
                mode=BufferingMode.BUFFER_UNTIL_SEMICOLON,
                reason="SELECT preview contains clause requiring full-statement inspection",
                stmt_index=in_flight.stmt_index,
                statement_kind=in_flight.kind.value,
            )

        for tbl in in_flight.target_tables:
            rule = policy.rule_for_table(tbl)
            if rule is not None and not rule.allows_operation("SELECT"):
                return BufferingDecision(
                    mode=BufferingMode.BUFFER_UNTIL_SEMICOLON,
                    reason=f"table {tbl} restricts SELECT under active policy",
                    stmt_index=in_flight.stmt_index,
                    statement_kind=in_flight.kind.value,
                )

        return BufferingDecision(
            mode=BufferingMode.EARLY_EMIT_CANDIDATE,
            reason="read-only SELECT against permitted tables eligible for early emit",
            stmt_index=in_flight.stmt_index,
            statement_kind=in_flight.kind.value,
        )

    def score_lock_risk(self, stmt: ParsedStatement, policy: PolicySnapshot) -> int:
        """Compute deterministic table-lock risk score in [0, 100]."""
        score = _BASE_LOCK_RISK.get(stmt.kind, 65)
        upper_tokens = [tok.upper_lexeme for tok in stmt.tokens]

        if stmt.kind == StatementKind.UPDATE and not stmt.has_where_clause:
            score = 85
        elif stmt.kind == StatementKind.DELETE and not stmt.has_where_clause:
            score = 90
        elif stmt.kind == StatementKind.ALTER:
            if "DROP" in upper_tokens or "TYPE" in upper_tokens:
                score = 85
            elif "CONCURRENTLY" in upper_tokens:
                score = 40
        elif stmt.kind == StatementKind.CREATE:
            if "INDEX" in upper_tokens and "CONCURRENTLY" not in upper_tokens:
                has_protected = any(policy.rule_for_table(tbl) is not None for tbl in stmt.target_tables)
                score = 55 if has_protected else 40
            elif "FUNCTION" in upper_tokens:
                score = 20

        return min(100, max(0, score))

    def evaluate(
        self,
        stmt: ParsedStatement,
        active_policy: PolicySnapshot,
        *,
        strict_version_check: bool = True,
    ) -> ShieldVerdict:
        """Evaluate a completed SQL statement against active table policies."""
        lock_risk = self.score_lock_risk(stmt, active_policy)
        risk_tier = self._classify_tier(lock_risk)
        matched_rules = tuple(
            rule.table_name
            for tbl in stmt.target_tables
            if (rule := active_policy.rule_for_table(tbl)) is not None
        )
        early_eligible = (
            stmt.kind == StatementKind.SELECT
            and active_policy.allow_early_emit_select
            and bool(stmt.target_tables)
        )

        if strict_version_check and stmt.policy_version < active_policy.policy_version:
            return self._block(
                stmt=stmt,
                active_policy=active_policy,
                reason_code=ShieldReasonCode.ERR_STALE_POLICY_VERSION,
                reason=(
                    f"statement bound to policy v{stmt.policy_version}, "
                    f"active policy is v{active_policy.policy_version}"
                ),
                lock_risk=lock_risk,
                risk_tier=risk_tier,
                matched_rules=matched_rules,
            )

        if (
            stmt.declared_policy_version is not None
            and stmt.declared_policy_version < active_policy.policy_version
        ):
            return self._block(
                stmt=stmt,
                active_policy=active_policy,
                reason_code=ShieldReasonCode.ERR_STALE_POLICY_VERSION,
                reason=(
                    f"plan header @policy_version={stmt.declared_policy_version} "
                    f"is behind active policy v{active_policy.policy_version}"
                ),
                lock_risk=lock_risk,
                risk_tier=risk_tier,
                matched_rules=matched_rules,
            )

        if active_policy.freeze_window_active and stmt.kind.is_mutating:
            return self._block(
                stmt=stmt,
                active_policy=active_policy,
                reason_code=ShieldReasonCode.ERR_FREEZE_WINDOW_ACTIVE,
                reason=f"production freeze window active; {stmt.kind.value} mutation blocked",
                lock_risk=lock_risk,
                risk_tier=risk_tier,
                matched_rules=matched_rules,
            )

        if stmt.kind == StatementKind.UNKNOWN:
            return self._block(
                stmt=stmt,
                active_policy=active_policy,
                reason_code=ShieldReasonCode.ERR_UNKNOWN_STATEMENT_BLOCKED,
                reason="unrecognized SQL statement type cannot be approved automatically",
                lock_risk=lock_risk,
                risk_tier=risk_tier,
                matched_rules=matched_rules,
            )

        if (
            active_policy.require_where_on_mutation
            and stmt.kind in (StatementKind.UPDATE, StatementKind.DELETE)
            and not stmt.has_where_clause
        ):
            return self._block(
                stmt=stmt,
                active_policy=active_policy,
                reason_code=ShieldReasonCode.ERR_MISSING_WHERE_CLAUSE,
                reason=f"{stmt.kind.value} without top-level WHERE clause is prohibited",
                lock_risk=lock_risk,
                risk_tier=risk_tier,
                matched_rules=matched_rules,
            )

        for tbl in stmt.target_tables:
            rule = active_policy.rule_for_table(tbl)
            if rule is None:
                continue
            if not rule.allows_operation(stmt.kind.value):
                return self._block(
                    stmt=stmt,
                    active_policy=active_policy,
                    reason_code=ShieldReasonCode.ERR_PROTECTED_TABLE_WRITE_DENIED,
                    reason=(
                        f"operation {stmt.kind.value} is not allowed on protected table "
                        f"{rule.table_name} (allowed: {', '.join(rule.allowed_ops)})"
                    ),
                    lock_risk=lock_risk,
                    risk_tier=risk_tier,
                    matched_rules=matched_rules,
                )
            if lock_risk > rule.max_lock_risk:
                return self._block(
                    stmt=stmt,
                    active_policy=active_policy,
                    reason_code=ShieldReasonCode.ERR_TABLE_LOCK_RISK_EXCEEDED,
                    reason=(
                        f"lock risk {lock_risk} exceeds table {rule.table_name} ceiling "
                        f"{rule.max_lock_risk}"
                    ),
                    lock_risk=lock_risk,
                    risk_tier=risk_tier,
                    matched_rules=matched_rules,
                )

        if lock_risk > active_policy.max_lock_risk_score:
            return self._block(
                stmt=stmt,
                active_policy=active_policy,
                reason_code=ShieldReasonCode.ERR_GLOBAL_LOCK_RISK_EXCEEDED,
                reason=(
                    f"lock risk {lock_risk} exceeds global ceiling "
                    f"{active_policy.max_lock_risk_score}"
                ),
                lock_risk=lock_risk,
                risk_tier=risk_tier,
                matched_rules=matched_rules,
            )

        return ShieldVerdict(
            action=ShieldAction.ALLOW,
            reason_code=ShieldReasonCode.OK_APPROVED,
            reason="statement satisfies active table policy and lock-risk limits",
            stmt_index=stmt.stmt_index,
            statement_kind=stmt.kind.value,
            target_tables=stmt.target_tables,
            lock_risk_score=lock_risk,
            risk_tier=risk_tier,
            evaluated_policy_version=active_policy.policy_version,
            statement_policy_version=stmt.policy_version,
            early_emit_eligible=early_eligible,
            matched_rules=matched_rules,
        )

    def _block(
        self,
        *,
        stmt: ParsedStatement,
        active_policy: PolicySnapshot,
        reason_code: ShieldReasonCode,
        reason: str,
        lock_risk: int,
        risk_tier: RiskTier,
        matched_rules: tuple[str, ...],
    ) -> ShieldVerdict:
        return ShieldVerdict(
            action=ShieldAction.BLOCK,
            reason_code=reason_code,
            reason=reason,
            stmt_index=stmt.stmt_index,
            statement_kind=stmt.kind.value,
            target_tables=stmt.target_tables,
            lock_risk_score=lock_risk,
            risk_tier=risk_tier,
            evaluated_policy_version=active_policy.policy_version,
            statement_policy_version=stmt.policy_version,
            early_emit_eligible=False,
            matched_rules=matched_rules,
        )

    @staticmethod
    def _classify_tier(lock_risk: int) -> RiskTier:
        if lock_risk >= 80:
            return RiskTier.CRITICAL
        if lock_risk >= 50:
            return RiskTier.HIGH
        if lock_risk >= 20:
            return RiskTier.MEDIUM
        return RiskTier.LOW

    @classmethod
    def tier_name_for_score(cls, lock_risk_score: int) -> str:
        """Return the canonical risk-tier name for a persisted lock-risk score."""
        return cls._classify_tier(lock_risk_score).value
