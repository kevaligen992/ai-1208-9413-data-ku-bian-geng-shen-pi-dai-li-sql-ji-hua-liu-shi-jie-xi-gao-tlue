"""Contracts for incremental UTF-8 decoding with byte and codepoint offset maps."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class UtfErrorCode(str, Enum):
    """Diagnostic codes emitted during incremental UTF-8 decoding."""

    ERR_INVALID_UTF8_BYTE = "ERR_INVALID_UTF8_BYTE"
    ERR_UNEXPECTED_CONTINUATION = "ERR_UNEXPECTED_CONTINUATION"
    ERR_OVERLONG_UTF8 = "ERR_OVERLONG_UTF8"
    ERR_SURROGATE_CODEPOINT = "ERR_SURROGATE_CODEPOINT"
    ERR_CODEPOINT_OUT_OF_RANGE = "ERR_CODEPOINT_OUT_OF_RANGE"
    ERR_TRUNCATED_UTF8_EOF = "ERR_TRUNCATED_UTF8_EOF"


@dataclass(frozen=True)
class UtfDecodeDiagnostic:
    """Single malformed UTF-8 byte sequence record."""

    code: UtfErrorCode
    byte_offset: int
    codepoint_offset: int
    raw_hex: str
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code.value,
            "byte_offset": self.byte_offset,
            "codepoint_offset": self.codepoint_offset,
            "raw_hex": self.raw_hex,
            "message": self.message,
        }


@dataclass(frozen=True)
class DecodedSpan:
    """Single decoded Unicode character paired with exact stream offsets."""

    char: str
    byte_start: int
    byte_end: int
    codepoint_index: int
    line: int
    column: int

    @property
    def byte_length(self) -> int:
        return self.byte_end - self.byte_start


@dataclass(frozen=True)
class UtfStitchResult:
    """Output emitted from feeding a byte chunk or finalizing EOF."""

    text: str
    spans: tuple[DecodedSpan, ...]
    diagnostics: tuple[UtfDecodeDiagnostic, ...]
    bom_stripped: bool
    bytes_consumed: int
    pending_bytes: int
    total_bytes_processed: int
    total_codepoints_emitted: int

    def to_dict(self) -> dict[str, object]:
        return {
            "text_length": len(self.text),
            "span_count": len(self.spans),
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "bom_stripped": self.bom_stripped,
            "bytes_consumed": self.bytes_consumed,
            "pending_bytes": self.pending_bytes,
            "total_bytes_processed": self.total_bytes_processed,
            "total_codepoints_emitted": self.total_codepoints_emitted,
        }


@dataclass
class UtfStitchState:
    """Serializable checkpoint of the incremental UTF-8 decoder."""

    total_bytes_received: int = 0
    total_bytes_committed: int = 0
    total_codepoints: int = 0
    line: int = 1
    column: int = 1
    bom_resolved: bool = False
    bom_stripped: bool = False
    pending_hex: str = ""
    diagnostic_count: int = 0
    last_char_was_cr: bool = False
    notes: list[str] = field(default_factory=list)
