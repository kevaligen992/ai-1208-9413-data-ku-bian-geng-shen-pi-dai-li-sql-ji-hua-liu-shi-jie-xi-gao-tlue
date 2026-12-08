"""Data contracts for incremental SQL tokenization across arbitrary byte splits."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class TokenKind(str, Enum):
    """Lexical categories emitted by the incremental SQL scanner."""

    WORD = "WORD"
    NUMBER = "NUMBER"
    SINGLE_STRING = "SINGLE_STRING"
    DOUBLE_IDENT = "DOUBLE_IDENT"
    DOLLAR_STRING = "DOLLAR_STRING"
    LINE_COMMENT = "LINE_COMMENT"
    BLOCK_COMMENT = "BLOCK_COMMENT"
    SEMICOLON = "SEMICOLON"
    PUNCTUATION = "PUNCTUATION"
    OPERATOR = "OPERATOR"


class ScannerMode(str, Enum):
    """Internal DFA states of the incremental SQL scanner."""

    NORMAL = "NORMAL"
    WORD = "WORD"
    NUMBER = "NUMBER"
    PENDING_DASH = "PENDING_DASH"
    PENDING_SLASH = "PENDING_SLASH"
    LINE_COMMENT = "LINE_COMMENT"
    BLOCK_COMMENT = "BLOCK_COMMENT"
    SINGLE_QUOTE = "SINGLE_QUOTE"
    SINGLE_QUOTE_MAYBE_END = "SINGLE_QUOTE_MAYBE_END"
    DOUBLE_QUOTE = "DOUBLE_QUOTE"
    DOUBLE_QUOTE_MAYBE_END = "DOUBLE_QUOTE_MAYBE_END"
    PENDING_DOLLAR_TAG = "PENDING_DOLLAR_TAG"
    DOLLAR_QUOTE = "DOLLAR_QUOTE"


class LexicalErrorCode(str, Enum):
    """Typed lexical fault codes detected at EOF or malformed boundaries."""

    ERR_UNCLOSED_SINGLE_QUOTE = "ERR_UNCLOSED_SINGLE_QUOTE"
    ERR_UNCLOSED_DOUBLE_QUOTE = "ERR_UNCLOSED_DOUBLE_QUOTE"
    ERR_UNCLOSED_BLOCK_COMMENT = "ERR_UNCLOSED_BLOCK_COMMENT"
    ERR_UNCLOSED_DOLLAR_QUOTE = "ERR_UNCLOSED_DOLLAR_QUOTE"
    ERR_MALFORMED_UTF8 = "ERR_MALFORMED_UTF8"


@dataclass(frozen=True)
class SqlToken:
    """Single SQL token anchored to exact byte and line/column positions."""

    kind: TokenKind
    lexeme: str
    byte_start: int
    byte_end: int
    line: int
    column: int

    @property
    def upper_lexeme(self) -> str:
        return self.lexeme.upper()

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind.value,
            "lexeme": self.lexeme,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "line": self.line,
            "column": self.column,
        }


@dataclass(frozen=True)
class LexicalFault:
    """Typed lexical fault captured without crashing subsequent scanning."""

    code: LexicalErrorCode
    message: str
    byte_start: int
    byte_end: int
    line: int
    column: int
    excerpt: str

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code.value,
            "message": self.message,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "line": self.line,
            "column": self.column,
            "excerpt": self.excerpt,
        }


@dataclass(frozen=True)
class ScanBatchResult:
    """Incremental scan output for a single input byte chunk or EOF flush."""

    tokens: tuple[SqlToken, ...]
    faults: tuple[LexicalFault, ...]
    mode: ScannerMode
    block_comment_depth: int
    bytes_processed: int
    bom_stripped: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "token_count": len(self.tokens),
            "fault_count": len(self.faults),
            "mode": self.mode.value,
            "block_comment_depth": self.block_comment_depth,
            "bytes_processed": self.bytes_processed,
            "bom_stripped": self.bom_stripped,
        }
