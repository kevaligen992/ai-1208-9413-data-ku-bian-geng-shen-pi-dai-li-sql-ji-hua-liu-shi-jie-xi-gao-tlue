"""SQL execution plan state machine parsing headers, tables, and transactions."""

from __future__ import annotations

import hashlib
import re

from ..dba_catalog.contracts import PolicySnapshot
from ..sql_scanner.contracts import SqlToken, TokenKind
from .contracts import (
    FsmFeedResult,
    InFlightStatement,
    ParsedStatement,
    PlanHeaderMetadata,
    StatementKind,
    TruncatedStatementEvent,
)

_HEADER_TAG_RE = re.compile(r"^--\s*@([a-zA-Z0-9_]+)\s*=\s*([^\r\n;]+)")

_PRIMARY_KIND_MAP: dict[str, StatementKind] = {
    "SELECT": StatementKind.SELECT,
    "INSERT": StatementKind.INSERT,
    "UPDATE": StatementKind.UPDATE,
    "DELETE": StatementKind.DELETE,
    "ALTER": StatementKind.ALTER,
    "DROP": StatementKind.DROP,
    "TRUNCATE": StatementKind.TRUNCATE,
    "CREATE": StatementKind.CREATE,
    "BEGIN": StatementKind.BEGIN,
    "COMMIT": StatementKind.COMMIT,
    "ROLLBACK": StatementKind.ROLLBACK,
    "SAVEPOINT": StatementKind.SAVEPOINT,
    "SET": StatementKind.SET,
}

_CLAUSE_STOPS = frozenset(
    {
        "WHERE",
        "SET",
        "VALUES",
        "ON",
        "USING",
        "GROUP",
        "ORDER",
        "LIMIT",
        "HAVING",
        "UNION",
        "INTERSECT",
        "EXCEPT",
        "RETURNING",
        "AS",
        "INNER",
        "LEFT",
        "RIGHT",
        "FULL",
        "CROSS",
        "JOIN",
        "ADD",
        "DROP",
        "ALTER",
        "RENAME",
    }
)


class ChangePlanFsm:
    """Stateful SQL execution plan parser tracking metadata, tables, and TX nesting."""

    def __init__(
        self,
        *,
        plan_id: str = "",
        environment: str = "production",
        policy_version: int = 1,
        ticket_revision: int = 1,
    ) -> None:
        self._plan_id = plan_id
        self._environment = environment
        self._declared_policy_version: int | None = None
        self._ticket_ref = ""
        self._author = ""
        self._extra_meta: dict[str, str] = {}
        self._policy_version = policy_version
        self._ticket_revision = ticket_revision
        self._tx_depth = 0
        self._savepoint_depth = 0
        self._stmt_index = 0
        self._current_tokens: list[SqlToken] = []

    @property
    def tx_depth(self) -> int:
        return self._tx_depth

    @property
    def header(self) -> PlanHeaderMetadata:
        return PlanHeaderMetadata(
            plan_id=self._plan_id,
            environment=self._environment,
            declared_policy_version=self._declared_policy_version,
            ticket_ref=self._ticket_ref,
            author=self._author,
            extra=dict(self._extra_meta),
        )

    def sync_policy_context(
        self,
        policy: PolicySnapshot,
        *,
        ticket_revision: int | None = None,
    ) -> None:
        """Bind active catalog policy version and ticket revision into the FSM."""
        self._policy_version = policy.policy_version
        if ticket_revision is not None:
            self._ticket_revision = ticket_revision

    def set_policy_version(self, policy_version: int, ticket_revision: int | None = None) -> None:
        """Update bound policy version explicitly."""
        self._policy_version = policy_version
        if ticket_revision is not None:
            self._ticket_revision = ticket_revision

    def feed_tokens(
        self,
        tokens: tuple[SqlToken, ...] | list[SqlToken],
        *,
        eof: bool = False,
    ) -> FsmFeedResult:
        """Advance execution-plan FSM across a batch of lexical tokens."""
        emitted: list[ParsedStatement] = []
        truncated: list[TruncatedStatementEvent] = []

        for tok in tokens:
            if tok.kind == TokenKind.LINE_COMMENT:
                self._parse_header_comment(tok.lexeme)
                continue
            if tok.kind == TokenKind.BLOCK_COMMENT:
                continue
            if tok.kind == TokenKind.SEMICOLON:
                if self._current_tokens:
                    stmt = self._finalize_statement(tok.byte_end)
                    emitted.append(stmt)
                    self._current_tokens.clear()
                continue
            self._current_tokens.append(tok)

        if eof and self._current_tokens:
            truncated.append(self._build_truncated_event())
            self._current_tokens.clear()

        return FsmFeedResult(
            statements=tuple(emitted),
            truncated=tuple(truncated),
            header=self.header,
            tx_depth=self._tx_depth,
            in_flight=self.peek_in_flight(),
        )

    def discard_in_flight(self) -> int:
        """Drop current unterminated statement tokens during quarantine resync."""
        dropped = len(self._current_tokens)
        self._current_tokens.clear()
        return dropped

    def peek_in_flight(self) -> InFlightStatement | None:
        """Inspect currently buffered unterminated statement without consuming it."""
        if not self._current_tokens:
            return None
        kind = self._classify_statement(self._current_tokens)
        tables = self._extract_target_tables(kind, self._current_tokens)
        return InFlightStatement(
            stmt_index=self._stmt_index,
            kind=kind,
            target_tables=tables,
            token_count=len(self._current_tokens),
            byte_start=self._current_tokens[0].byte_start,
            byte_end=self._current_tokens[-1].byte_end,
            sql_preview=self._render_sql(self._current_tokens)[:200],
        )

    def _parse_header_comment(self, comment_text: str) -> None:
        match = _HEADER_TAG_RE.match(comment_text.strip())
        if not match:
            return
        key = match.group(1).strip().lower()
        value = match.group(2).strip()
        if key == "plan_id":
            self._plan_id = value
        elif key == "env":
            self._environment = value
        elif key == "policy_version":
            try:
                self._declared_policy_version = int(value)
            except ValueError:
                self._extra_meta[key] = value
        elif key == "ticket":
            self._ticket_ref = value
        elif key == "author":
            self._author = value
        else:
            self._extra_meta[key] = value

    def _finalize_statement(self, end_byte: int) -> ParsedStatement:
        tokens = tuple(self._current_tokens)
        kind = self._classify_statement(tokens)
        target_tables = self._extract_target_tables(kind, tokens)
        has_where = self._detect_where_clause(tokens)
        has_dollar = any(t.kind == TokenKind.DOLLAR_STRING for t in tokens)

        tx_before = self._tx_depth
        anomalies: list[str] = []
        if kind == StatementKind.BEGIN:
            self._tx_depth += 1
        elif kind == StatementKind.SAVEPOINT:
            if self._tx_depth == 0:
                anomalies.append("SAVEPOINT_OUTSIDE_TX")
            else:
                self._savepoint_depth += 1
        elif kind == StatementKind.COMMIT:
            if self._tx_depth == 0:
                anomalies.append("COMMIT_WITHOUT_BEGIN")
            else:
                self._tx_depth -= 1
                if self._tx_depth == 0:
                    self._savepoint_depth = 0
        elif kind == StatementKind.ROLLBACK:
            is_rollback_to = len(tokens) >= 2 and tokens[1].upper_lexeme == "TO"
            if is_rollback_to:
                if self._savepoint_depth > 0:
                    self._savepoint_depth -= 1
                else:
                    anomalies.append("ROLLBACK_TO_WITHOUT_SAVEPOINT")
            else:
                if self._tx_depth == 0:
                    anomalies.append("ROLLBACK_WITHOUT_BEGIN")
                else:
                    self._tx_depth -= 1
                    if self._tx_depth == 0:
                        self._savepoint_depth = 0

        sql_text = f"{self._render_sql(tokens)};"
        stmt_sha = hashlib.sha256(sql_text.encode("utf-8")).hexdigest()
        stmt = ParsedStatement(
            stmt_index=self._stmt_index,
            plan_id=self._plan_id,
            kind=kind,
            target_tables=target_tables,
            has_where_clause=has_where,
            has_dollar_body=has_dollar,
            tx_depth_before=tx_before,
            tx_depth_after=self._tx_depth,
            policy_version=self._policy_version,
            declared_policy_version=self._declared_policy_version,
            ticket_revision=self._ticket_revision,
            sql_text=sql_text,
            stmt_sha256=stmt_sha,
            byte_start=tokens[0].byte_start,
            byte_end=end_byte,
            tokens=tokens,
            anomalies=tuple(anomalies),
        )
        self._stmt_index += 1
        return stmt

    def _build_truncated_event(self) -> TruncatedStatementEvent:
        tokens = tuple(self._current_tokens)
        kind = self._classify_statement(tokens)
        tables = self._extract_target_tables(kind, tokens)
        event = TruncatedStatementEvent(
            stmt_index=self._stmt_index,
            plan_id=self._plan_id,
            kind=kind,
            target_tables=tables,
            sql_excerpt=self._render_sql(tokens)[:240],
            byte_start=tokens[0].byte_start,
            byte_end=tokens[-1].byte_end,
            policy_version=self._policy_version,
            reason="unterminated SQL statement missing trailing semicolon at EOF",
        )
        self._stmt_index += 1
        return event

    @staticmethod
    def _classify_statement(tokens: tuple[SqlToken, ...] | list[SqlToken]) -> StatementKind:
        if not tokens:
            return StatementKind.UNKNOWN
        first = tokens[0].upper_lexeme
        if first == "START" and len(tokens) >= 2 and tokens[1].upper_lexeme == "TRANSACTION":
            return StatementKind.BEGIN
        if first == "WITH":
            depth = 0
            for idx in range(1, len(tokens)):
                lex = tokens[idx].upper_lexeme
                if lex == "(":
                    depth += 1
                elif lex == ")":
                    depth = max(0, depth - 1)
                elif depth == 0 and lex in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                    return _PRIMARY_KIND_MAP[lex]
            return StatementKind.SELECT
        return _PRIMARY_KIND_MAP.get(first, StatementKind.UNKNOWN)

    @classmethod
    def _extract_target_tables(
        cls,
        kind: StatementKind,
        tokens: tuple[SqlToken, ...] | list[SqlToken],
    ) -> tuple[str, ...]:
        tables: list[str] = []
        n = len(tokens)

        def add_table(name: str) -> None:
            clean = name.strip()
            if clean and clean not in tables:
                tables.append(clean)

        if kind == StatementKind.INSERT:
            idx = 1
            if idx < n and tokens[idx].upper_lexeme == "INTO":
                idx += 1
            name, _ = cls._read_qualified_ident(tokens, idx)
            add_table(name)
        elif kind == StatementKind.UPDATE:
            idx = 1
            if idx < n and tokens[idx].upper_lexeme == "ONLY":
                idx += 1
            name, _ = cls._read_qualified_ident(tokens, idx)
            add_table(name)
        elif kind == StatementKind.DELETE:
            idx = 1
            if idx < n and tokens[idx].upper_lexeme == "FROM":
                idx += 1
            if idx < n and tokens[idx].upper_lexeme == "ONLY":
                idx += 1
            name, _ = cls._read_qualified_ident(tokens, idx)
            add_table(name)
        elif kind in (StatementKind.ALTER, StatementKind.DROP):
            idx = 1
            if idx < n and tokens[idx].upper_lexeme in ("TABLE", "VIEW", "INDEX", "MATERIALIZED"):
                if tokens[idx].upper_lexeme == "MATERIALIZED" and idx + 1 < n:
                    idx += 2
                else:
                    idx += 1
            if idx + 1 < n and tokens[idx].upper_lexeme == "IF" and tokens[idx + 1].upper_lexeme == "EXISTS":
                idx += 2
            if idx < n and tokens[idx].upper_lexeme == "ONLY":
                idx += 1
            name, _ = cls._read_qualified_ident(tokens, idx)
            add_table(name)
        elif kind == StatementKind.TRUNCATE:
            idx = 1
            if idx < n and tokens[idx].upper_lexeme == "TABLE":
                idx += 1
            if idx < n and tokens[idx].upper_lexeme == "ONLY":
                idx += 1
            name, _ = cls._read_qualified_ident(tokens, idx)
            add_table(name)
        elif kind == StatementKind.CREATE:
            idx = 1
            while idx < n and tokens[idx].upper_lexeme in ("OR", "REPLACE", "TEMP", "TEMPORARY", "UNIQUE"):
                idx += 1
            if idx < n and tokens[idx].upper_lexeme == "TABLE":
                idx += 1
                if (
                    idx + 2 < n
                    and tokens[idx].upper_lexeme == "IF"
                    and tokens[idx + 1].upper_lexeme == "NOT"
                    and tokens[idx + 2].upper_lexeme == "EXISTS"
                ):
                    idx += 3
                name, _ = cls._read_qualified_ident(tokens, idx)
                add_table(name)
            elif idx < n and tokens[idx].upper_lexeme == "INDEX":
                for scan in range(idx + 1, n):
                    if tokens[scan].upper_lexeme == "ON":
                        name, _ = cls._read_qualified_ident(tokens, scan + 1)
                        add_table(name)
                        break

        for idx, tok in enumerate(tokens):
            up = tok.upper_lexeme
            if up in ("FROM", "JOIN"):
                nxt = idx + 1
                if nxt < n and tokens[nxt].upper_lexeme == "ONLY":
                    nxt += 1
                if nxt < n and tokens[nxt].lexeme != "(":
                    name, _ = cls._read_qualified_ident(tokens, nxt)
                    add_table(name)

        return tuple(tables)

    @staticmethod
    def _read_qualified_ident(
        tokens: tuple[SqlToken, ...] | list[SqlToken],
        start: int,
    ) -> tuple[str, int]:
        n = len(tokens)
        if start >= n:
            return "", start
        tok = tokens[start]
        if tok.kind not in (TokenKind.WORD, TokenKind.DOUBLE_IDENT):
            return "", start
        if tok.kind == TokenKind.WORD and tok.upper_lexeme in _CLAUSE_STOPS:
            return "", start

        parts = [ChangePlanFsm._strip_ident_quotes(tok.lexeme)]
        idx = start + 1
        while idx + 1 < n and tokens[idx].lexeme == ".":
            nxt = tokens[idx + 1]
            if nxt.kind not in (TokenKind.WORD, TokenKind.DOUBLE_IDENT):
                break
            parts.append(ChangePlanFsm._strip_ident_quotes(nxt.lexeme))
            idx += 2
        return ".".join(parts), idx

    @staticmethod
    def _strip_ident_quotes(raw: str) -> str:
        if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
            return raw[1:-1].replace('""', '"')
        return raw

    @staticmethod
    def _detect_where_clause(tokens: tuple[SqlToken, ...] | list[SqlToken]) -> bool:
        depth = 0
        for tok in tokens:
            if tok.lexeme == "(":
                depth += 1
            elif tok.lexeme == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and tok.kind == TokenKind.WORD and tok.upper_lexeme == "WHERE":
                return True
        return False

    @staticmethod
    def _render_sql(tokens: tuple[SqlToken, ...] | list[SqlToken]) -> str:
        parts: list[str] = []
        for idx, tok in enumerate(tokens):
            if idx == 0:
                parts.append(tok.lexeme)
                continue
            prev = tokens[idx - 1]
            no_space_before = tok.lexeme in (",", ")", ".") or (
                tok.lexeme == "(" and prev.kind == TokenKind.WORD and prev.upper_lexeme not in _CLAUSE_STOPS
            )
            no_space_after = prev.lexeme in ("(", ".")
            if no_space_before or no_space_after:
                parts.append(tok.lexeme)
            else:
                parts.append(f" {tok.lexeme}")
        return "".join(parts)
