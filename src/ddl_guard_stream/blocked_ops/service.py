"""Quarantine manager, SQL injection detector, and deterministic stream resync."""

from __future__ import annotations

import re

from ..change_fsm.contracts import ParsedStatement, StatementKind, TruncatedStatementEvent
from ..sql_scanner.contracts import LexicalFault, SqlToken, TokenKind
from ..table_shield.contracts import ShieldVerdict
from .contracts import (
    QuarantineCategory,
    QuarantineEntry,
    QuarantineErrorCode,
    ResyncReport,
    SecurityFinding,
)

_SENSITIVE_CATALOG_TABLES = frozenset(
    {
        "pg_shadow",
        "pg_authid",
        "pg_roles",
        "mysql.user",
        "information_schema.tables",
        "information_schema.columns",
    }
)

_SIDE_CHANNEL_FUNCS = frozenset(
    {
        "PG_SLEEP",
        "SLEEP",
        "BENCHMARK",
        "LOAD_FILE",
        "XP_CMDSHELL",
    }
)

_RESYNC_ANCHOR_RE = re.compile(
    rb"(?:\r?\n)(-- @plan_id=|(?:SELECT|INSERT|UPDATE|DELETE|BEGIN|COMMIT|ROLLBACK)\b)",
    re.IGNORECASE,
)


class BlockedOpsQuarantine:
    """Isolates hostile, policy-violating, and malformed SQL artifacts cleanly."""

    def __init__(self) -> None:
        self._entries_by_ticket: dict[str, list[QuarantineEntry]] = {}

    def inspect_injection(self, stmt: ParsedStatement) -> SecurityFinding | None:
        """Scan parsed token sequence for SQL injection and side-channel patterns."""
        tokens = stmt.tokens
        if not tokens:
            return None

        finding = self._check_tautology(tokens)
        if finding is not None:
            return finding

        finding = self._check_union_and_catalog(stmt, tokens)
        if finding is not None:
            return finding

        finding = self._check_side_channels(tokens)
        if finding is not None:
            return finding

        return None

    def quarantine_lexical_fault(
        self,
        *,
        ticket_id: str,
        plan_id: str,
        stmt_index: int,
        policy_version: int,
        fault: LexicalFault,
    ) -> QuarantineEntry:
        """Isolate an unclosed quote/comment/dollar-block or UTF-8 fault."""
        entry = QuarantineEntry(
            ticket_id=ticket_id,
            plan_id=plan_id,
            stmt_index=stmt_index,
            category=QuarantineCategory.LEXICAL_FAULT,
            error_code=fault.code.value,
            reason=fault.message,
            statement_kind="LEXICAL_ERROR",
            target_tables=(),
            lock_risk_score=100,
            policy_version=policy_version,
            sql_excerpt=fault.excerpt[:200],
            byte_start=fault.byte_start,
            byte_end=fault.byte_end,
            poison_isolated=True,
        )
        self._store(entry)
        return entry

    def quarantine_truncated_statement(
        self,
        *,
        ticket_id: str,
        event: TruncatedStatementEvent,
    ) -> QuarantineEntry:
        """Isolate an unterminated statement left at EOF."""
        entry = QuarantineEntry(
            ticket_id=ticket_id,
            plan_id=event.plan_id,
            stmt_index=event.stmt_index,
            category=QuarantineCategory.TRUNCATED_EOF,
            error_code=QuarantineErrorCode.ERR_TRUNCATED_STATEMENT_EOF.value,
            reason=event.reason,
            statement_kind=event.kind.value,
            target_tables=event.target_tables,
            lock_risk_score=80,
            policy_version=event.policy_version,
            sql_excerpt=event.sql_excerpt[:200],
            byte_start=event.byte_start,
            byte_end=event.byte_end,
            poison_isolated=True,
        )
        self._store(entry)
        return entry

    def quarantine_policy_verdict(
        self,
        *,
        ticket_id: str,
        stmt: ParsedStatement,
        verdict: ShieldVerdict,
    ) -> QuarantineEntry:
        """Isolate a statement blocked by table_shield policy rules."""
        entry = QuarantineEntry(
            ticket_id=ticket_id,
            plan_id=stmt.plan_id,
            stmt_index=stmt.stmt_index,
            category=QuarantineCategory.POLICY_BLOCK,
            error_code=verdict.reason_code.value,
            reason=verdict.reason,
            statement_kind=stmt.kind.value,
            target_tables=stmt.target_tables,
            lock_risk_score=verdict.lock_risk_score,
            policy_version=verdict.evaluated_policy_version,
            sql_excerpt=stmt.sql_text[:200],
            byte_start=stmt.byte_start,
            byte_end=stmt.byte_end,
            poison_isolated=True,
        )
        self._store(entry)
        return entry

    def quarantine_security_finding(
        self,
        *,
        ticket_id: str,
        stmt: ParsedStatement,
        finding: SecurityFinding,
        policy_version: int,
    ) -> QuarantineEntry:
        """Isolate a statement flagged by SQL injection pattern screening."""
        entry = QuarantineEntry(
            ticket_id=ticket_id,
            plan_id=stmt.plan_id,
            stmt_index=stmt.stmt_index,
            category=QuarantineCategory.SQL_INJECTION,
            error_code=finding.code.value,
            reason=finding.reason,
            statement_kind=stmt.kind.value,
            target_tables=stmt.target_tables,
            lock_risk_score=100,
            policy_version=policy_version,
            sql_excerpt=stmt.sql_text[:200],
            byte_start=stmt.byte_start,
            byte_end=stmt.byte_end,
            poison_isolated=True,
        )
        self._store(entry)
        return entry

    def quarantine_catalog_rejection(
        self,
        *,
        ticket_id: str,
        stmt: ParsedStatement,
        error_code: str,
        reason: str,
        policy_version: int,
    ) -> QuarantineEntry:
        """Isolate a statement rejected at catalog commit time (e.g. stale version)."""
        entry = QuarantineEntry(
            ticket_id=ticket_id,
            plan_id=stmt.plan_id,
            stmt_index=stmt.stmt_index,
            category=QuarantineCategory.CATALOG_REJECT,
            error_code=error_code,
            reason=reason,
            statement_kind=stmt.kind.value,
            target_tables=stmt.target_tables,
            lock_risk_score=90,
            policy_version=policy_version,
            sql_excerpt=stmt.sql_text[:200],
            byte_start=stmt.byte_start,
            byte_end=stmt.byte_end,
            poison_isolated=True,
        )
        self._store(entry)
        return entry

    def resync_raw_tail(self, raw_bytes: bytes) -> ResyncReport:
        """Scan past a corrupted SQL fragment to the next clean statement or plan header."""
        if not raw_bytes:
            return ResyncReport(
                recovered=False,
                skipped_bytes=0,
                anchor_kind="empty",
                remaining_bytes=b"",
            )
        match = _RESYNC_ANCHOR_RE.search(raw_bytes)
        if match is not None:
            anchor_offset = match.start(1)
            anchor_label = (
                "plan_header"
                if raw_bytes[anchor_offset : anchor_offset + 12].startswith(b"-- @plan_id=")
                else "statement_keyword"
            )
            return ResyncReport(
                recovered=True,
                skipped_bytes=anchor_offset,
                anchor_kind=anchor_label,
                remaining_bytes=raw_bytes[anchor_offset:],
            )

        semi_pos = raw_bytes.find(b";")
        if semi_pos != -1 and semi_pos + 1 < len(raw_bytes):
            return ResyncReport(
                recovered=True,
                skipped_bytes=semi_pos + 1,
                anchor_kind="semicolon_boundary",
                remaining_bytes=raw_bytes[semi_pos + 1 :],
            )

        return ResyncReport(
            recovered=False,
            skipped_bytes=len(raw_bytes),
            anchor_kind="eof_discard",
            remaining_bytes=b"",
        )

    def list_entries(self, ticket_id: str) -> list[QuarantineEntry]:
        return list(self._entries_by_ticket.get(ticket_id, ()))

    def error_code_counts(self, ticket_id: str | None = None) -> dict[str, int]:
        counts: dict[str, int] = {}
        if ticket_id is not None:
            source = self._entries_by_ticket.get(ticket_id, ())
            for item in source:
                counts[item.error_code] = counts.get(item.error_code, 0) + 1
            return counts
        for entries in self._entries_by_ticket.values():
            for item in entries:
                counts[item.error_code] = counts.get(item.error_code, 0) + 1
        return counts

    def _store(self, entry: QuarantineEntry) -> None:
        self._entries_by_ticket.setdefault(entry.ticket_id, []).append(entry)

    @staticmethod
    def _check_tautology(tokens: tuple[SqlToken, ...]) -> SecurityFinding | None:
        n = len(tokens)
        for idx, tok in enumerate(tokens):
            if tok.kind == TokenKind.WORD and tok.upper_lexeme == "OR":
                if idx + 1 < n and tokens[idx + 1].upper_lexeme == "TRUE":
                    return SecurityFinding(
                        code=QuarantineErrorCode.ERR_SQLI_TAUTOLOGY,
                        reason="boolean tautology OR TRUE detected in predicate",
                        matched_pattern="OR TRUE",
                    )
                if idx + 3 < n and tokens[idx + 2].lexeme == "=":
                    lhs = tokens[idx + 1]
                    rhs = tokens[idx + 3]
                    if (
                        lhs.kind in (TokenKind.NUMBER, TokenKind.SINGLE_STRING)
                        and lhs.kind == rhs.kind
                        and lhs.lexeme == rhs.lexeme
                    ):
                        pattern = f"OR {lhs.lexeme}={rhs.lexeme}"
                        return SecurityFinding(
                            code=QuarantineErrorCode.ERR_SQLI_TAUTOLOGY,
                            reason=f"tautology predicate {pattern} detected",
                            matched_pattern=pattern,
                        )
        return None

    @staticmethod
    def _check_union_and_catalog(
        stmt: ParsedStatement,
        tokens: tuple[SqlToken, ...],
    ) -> SecurityFinding | None:
        lowered_tables = {tbl.lower() for tbl in stmt.target_tables}
        hit_catalog = lowered_tables & _SENSITIVE_CATALOG_TABLES
        if hit_catalog:
            target = sorted(hit_catalog)[0]
            return SecurityFinding(
                code=QuarantineErrorCode.ERR_SQLI_SYSTEM_CATALOG_PROBE,
                reason=f"access to sensitive system catalog {target} is prohibited",
                matched_pattern=target,
            )

        n = len(tokens)
        for idx, tok in enumerate(tokens):
            if tok.kind == TokenKind.WORD and tok.upper_lexeme == "UNION":
                nxt = idx + 1
                if nxt < n and tokens[nxt].upper_lexeme == "ALL":
                    nxt += 1
                if nxt < n and tokens[nxt].upper_lexeme == "SELECT":
                    if stmt.kind != StatementKind.SELECT or stmt.has_where_clause:
                        return SecurityFinding(
                            code=QuarantineErrorCode.ERR_SQLI_UNION_PROBE,
                            reason="UNION SELECT smuggling pattern detected after predicate or write",
                            matched_pattern="UNION SELECT",
                        )
        return None

    @staticmethod
    def _check_side_channels(tokens: tuple[SqlToken, ...]) -> SecurityFinding | None:
        n = len(tokens)
        for idx, tok in enumerate(tokens):
            up = tok.upper_lexeme
            if tok.kind == TokenKind.WORD and up in _SIDE_CHANNEL_FUNCS:
                if idx + 1 < n and tokens[idx + 1].lexeme == "(":
                    return SecurityFinding(
                        code=QuarantineErrorCode.ERR_SQLI_SIDE_CHANNEL,
                        reason=f"forbidden side-channel function {up}() detected",
                        matched_pattern=f"{up}()",
                    )
            if tok.kind == TokenKind.WORD and up == "INTO" and idx + 1 < n:
                if tokens[idx + 1].upper_lexeme in ("OUTFILE", "DUMPFILE"):
                    return SecurityFinding(
                        code=QuarantineErrorCode.ERR_SQLI_SIDE_CHANNEL,
                        reason="file exfiltration clause INTO OUTFILE/DUMPFILE detected",
                        matched_pattern=f"INTO {tokens[idx + 1].upper_lexeme}",
                    )
            if tok.kind == TokenKind.WORD and up == "PROGRAM" and idx >= 1:
                if tokens[idx - 1].upper_lexeme == "TO":
                    return SecurityFinding(
                        code=QuarantineErrorCode.ERR_SQLI_SIDE_CHANNEL,
                        reason="command execution clause TO PROGRAM detected",
                        matched_pattern="TO PROGRAM",
                    )
        return None
