"""Chunk-invariant incremental SQL lexical scanner built on utf_stitch."""

from __future__ import annotations

from ..utf_stitch.contracts import DecodedSpan
from ..utf_stitch.service import IncrementalUtf8Decoder
from .contracts import (
    LexicalErrorCode,
    LexicalFault,
    ScanBatchResult,
    ScannerMode,
    SqlToken,
    TokenKind,
)

_PUNCTUATION = frozenset({"(", ")", ",", ".", "[", "]"})
_MAX_DOLLAR_TAG_LEN = 32


class IncrementalSqlScanner:
    """Deterministic character-driven SQL lexer invariant to byte chunk boundaries."""

    def __init__(self, *, strip_bom: bool = True) -> None:
        self._decoder = IncrementalUtf8Decoder(strip_bom=strip_bom, replace_invalid=True)
        self._mode = ScannerMode.NORMAL
        self._buf: list[str] = []
        self._tok_byte_start = 0
        self._tok_byte_end = 0
        self._tok_line = 1
        self._tok_col = 1
        self._number_has_dot = False
        self._block_depth = 0
        self._block_prev_char = ""
        self._dollar_tag = ""
        self._dollar_pending_spans: list[DecodedSpan] = []

    @property
    def mode(self) -> ScannerMode:
        return self._mode

    @property
    def block_comment_depth(self) -> int:
        return self._block_depth

    def feed_bytes(self, chunk: bytes, *, eof: bool = False) -> ScanBatchResult:
        """Decode raw bytes and incrementally emit completed SQL tokens."""
        decoded = self._decoder.feed(chunk, eof=eof)
        tokens: list[SqlToken] = []
        faults: list[LexicalFault] = []

        for diag in decoded.diagnostics:
            faults.append(
                LexicalFault(
                    code=LexicalErrorCode.ERR_MALFORMED_UTF8,
                    message=diag.message,
                    byte_start=diag.byte_offset,
                    byte_end=diag.byte_offset + max(1, len(diag.raw_hex) // 2),
                    line=1,
                    column=1,
                    excerpt=diag.raw_hex,
                )
            )

        for span in decoded.spans:
            self._step_span(span, tokens)

        if eof:
            self._finalize_eof(tokens, faults)

        return ScanBatchResult(
            tokens=tuple(tokens),
            faults=tuple(faults),
            mode=self._mode,
            block_comment_depth=self._block_depth,
            bytes_processed=decoded.total_bytes_processed,
            bom_stripped=decoded.bom_stripped,
        )

    def feed_text(self, text: str, *, eof: bool = False) -> ScanBatchResult:
        """Convenience wrapper accepting str by encoding as UTF-8."""
        return self.feed_bytes(text.encode("utf-8"), eof=eof)

    def reset_to_normal(self) -> None:
        """Force lexical state back to NORMAL after external quarantine resync."""
        self._mode = ScannerMode.NORMAL
        self._buf.clear()
        self._number_has_dot = False
        self._block_depth = 0
        self._block_prev_char = ""
        self._dollar_tag = ""
        self._dollar_pending_spans.clear()

    def _step_span(self, span: DecodedSpan, out: list[SqlToken]) -> None:
        reprocess = True
        while reprocess:
            reprocess = False
            ch = span.char
            mode = self._mode

            if mode == ScannerMode.NORMAL:
                self._handle_normal(span, out)
            elif mode == ScannerMode.WORD:
                if self._is_word_continue(ch):
                    self._buf.append(ch)
                    self._tok_byte_end = span.byte_end
                else:
                    self._emit(TokenKind.WORD, out)
                    self._mode = ScannerMode.NORMAL
                    reprocess = True
            elif mode == ScannerMode.NUMBER:
                if ch.isdigit() or (ch == "." and not self._number_has_dot):
                    if ch == ".":
                        self._number_has_dot = True
                    self._buf.append(ch)
                    self._tok_byte_end = span.byte_end
                else:
                    self._emit(TokenKind.NUMBER, out)
                    self._mode = ScannerMode.NORMAL
                    self._number_has_dot = False
                    reprocess = True
            elif mode == ScannerMode.PENDING_DASH:
                if ch == "-":
                    self._buf.append("-")
                    self._tok_byte_end = span.byte_end
                    self._mode = ScannerMode.LINE_COMMENT
                else:
                    self._emit(TokenKind.OPERATOR, out)
                    self._mode = ScannerMode.NORMAL
                    reprocess = True
            elif mode == ScannerMode.PENDING_SLASH:
                if ch == "*":
                    self._buf.append("*")
                    self._tok_byte_end = span.byte_end
                    self._mode = ScannerMode.BLOCK_COMMENT
                    self._block_depth = 1
                    self._block_prev_char = ""
                else:
                    self._emit(TokenKind.OPERATOR, out)
                    self._mode = ScannerMode.NORMAL
                    reprocess = True
            elif mode == ScannerMode.LINE_COMMENT:
                if ch in ("\n", "\r"):
                    self._emit(TokenKind.LINE_COMMENT, out)
                    self._mode = ScannerMode.NORMAL
                else:
                    self._buf.append(ch)
                    self._tok_byte_end = span.byte_end
            elif mode == ScannerMode.BLOCK_COMMENT:
                self._handle_block_comment(span, out)
            elif mode == ScannerMode.SINGLE_QUOTE:
                self._buf.append(ch)
                self._tok_byte_end = span.byte_end
                if ch == "'":
                    self._mode = ScannerMode.SINGLE_QUOTE_MAYBE_END
            elif mode == ScannerMode.SINGLE_QUOTE_MAYBE_END:
                if ch == "'":
                    self._buf.append(ch)
                    self._tok_byte_end = span.byte_end
                    self._mode = ScannerMode.SINGLE_QUOTE
                else:
                    self._emit(TokenKind.SINGLE_STRING, out)
                    self._mode = ScannerMode.NORMAL
                    reprocess = True
            elif mode == ScannerMode.DOUBLE_QUOTE:
                self._buf.append(ch)
                self._tok_byte_end = span.byte_end
                if ch == '"':
                    self._mode = ScannerMode.DOUBLE_QUOTE_MAYBE_END
            elif mode == ScannerMode.DOUBLE_QUOTE_MAYBE_END:
                if ch == '"':
                    self._buf.append(ch)
                    self._tok_byte_end = span.byte_end
                    self._mode = ScannerMode.DOUBLE_QUOTE
                else:
                    self._emit(TokenKind.DOUBLE_IDENT, out)
                    self._mode = ScannerMode.NORMAL
                    reprocess = True
            elif mode == ScannerMode.PENDING_DOLLAR_TAG:
                reprocess = self._handle_pending_dollar(span, out)
            elif mode == ScannerMode.DOLLAR_QUOTE:
                self._handle_dollar_quote(span, out)

    def _handle_normal(self, span: DecodedSpan, out: list[SqlToken]) -> None:
        ch = span.char
        if ch.isspace():
            return
        if ch == ";":
            out.append(
                SqlToken(
                    kind=TokenKind.SEMICOLON,
                    lexeme=";",
                    byte_start=span.byte_start,
                    byte_end=span.byte_end,
                    line=span.line,
                    column=span.column,
                )
            )
            return
        if ch == "-":
            self._start_token(span, ScannerMode.PENDING_DASH)
            return
        if ch == "/":
            self._start_token(span, ScannerMode.PENDING_SLASH)
            return
        if ch == "'":
            self._start_token(span, ScannerMode.SINGLE_QUOTE)
            return
        if ch == '"':
            self._start_token(span, ScannerMode.DOUBLE_QUOTE)
            return
        if ch == "$":
            self._start_token(span, ScannerMode.PENDING_DOLLAR_TAG)
            self._dollar_pending_spans = [span]
            return
        if self._is_word_start(ch):
            self._start_token(span, ScannerMode.WORD)
            return
        if ch.isdigit():
            self._number_has_dot = False
            self._start_token(span, ScannerMode.NUMBER)
            return
        if ch in _PUNCTUATION:
            out.append(
                SqlToken(
                    kind=TokenKind.PUNCTUATION,
                    lexeme=ch,
                    byte_start=span.byte_start,
                    byte_end=span.byte_end,
                    line=span.line,
                    column=span.column,
                )
            )
            return
        out.append(
            SqlToken(
                kind=TokenKind.OPERATOR,
                lexeme=ch,
                byte_start=span.byte_start,
                byte_end=span.byte_end,
                line=span.line,
                column=span.column,
            )
        )

    def _handle_block_comment(self, span: DecodedSpan, out: list[SqlToken]) -> None:
        ch = span.char
        self._buf.append(ch)
        self._tok_byte_end = span.byte_end
        if self._block_prev_char == "/" and ch == "*":
            self._block_depth += 1
            self._block_prev_char = ""
            return
        if self._block_prev_char == "*" and ch == "/":
            self._block_depth -= 1
            self._block_prev_char = ""
            if self._block_depth == 0:
                self._emit(TokenKind.BLOCK_COMMENT, out)
                self._mode = ScannerMode.NORMAL
            return
        self._block_prev_char = ch

    def _handle_pending_dollar(self, span: DecodedSpan, out: list[SqlToken]) -> bool:
        ch = span.char
        if ch == "$":
            self._buf.append("$")
            self._tok_byte_end = span.byte_end
            self._dollar_tag = "".join(self._buf)
            self._dollar_pending_spans.clear()
            self._mode = ScannerMode.DOLLAR_QUOTE
            return False

        tag_so_far_len = len(self._buf) - 1
        valid_tag_char = (
            (tag_so_far_len == 0 and (ch.isalpha() and ch.isascii() or ch == "_"))
            or (tag_so_far_len > 0 and ((ch.isalnum() and ch.isascii()) or ch == "_"))
        )
        if valid_tag_char and tag_so_far_len < _MAX_DOLLAR_TAG_LEN:
            self._buf.append(ch)
            self._tok_byte_end = span.byte_end
            self._dollar_pending_spans.append(span)
            return False

        self._flush_pending_dollar_as_regular(out)
        self._mode = ScannerMode.NORMAL
        return True

    def _flush_pending_dollar_as_regular(self, out: list[SqlToken]) -> None:
        spans = self._dollar_pending_spans
        if spans:
            first = spans[0]
            out.append(
                SqlToken(
                    kind=TokenKind.OPERATOR,
                    lexeme="$",
                    byte_start=first.byte_start,
                    byte_end=first.byte_end,
                    line=first.line,
                    column=first.column,
                )
            )
            if len(spans) > 1:
                rest = spans[1:]
                out.append(
                    SqlToken(
                        kind=TokenKind.WORD,
                        lexeme="".join(item.char for item in rest),
                        byte_start=rest[0].byte_start,
                        byte_end=rest[-1].byte_end,
                        line=rest[0].line,
                        column=rest[0].column,
                    )
                )
        self._buf.clear()
        self._dollar_pending_spans.clear()

    def _handle_dollar_quote(self, span: DecodedSpan, out: list[SqlToken]) -> None:
        self._buf.append(span.char)
        self._tok_byte_end = span.byte_end
        tag_len = len(self._dollar_tag)
        if len(self._buf) >= tag_len * 2:
            tail = "".join(self._buf[-tag_len:])
            if tail == self._dollar_tag:
                self._emit(TokenKind.DOLLAR_STRING, out)
                self._dollar_tag = ""
                self._mode = ScannerMode.NORMAL

    def _finalize_eof(self, out: list[SqlToken], faults: list[LexicalFault]) -> None:
        mode = self._mode
        if mode == ScannerMode.NORMAL:
            return
        if mode == ScannerMode.WORD:
            self._emit(TokenKind.WORD, out)
        elif mode == ScannerMode.NUMBER:
            self._emit(TokenKind.NUMBER, out)
            self._number_has_dot = False
        elif mode in (ScannerMode.PENDING_DASH, ScannerMode.PENDING_SLASH):
            self._emit(TokenKind.OPERATOR, out)
        elif mode == ScannerMode.LINE_COMMENT:
            self._emit(TokenKind.LINE_COMMENT, out)
        elif mode == ScannerMode.SINGLE_QUOTE_MAYBE_END:
            self._emit(TokenKind.SINGLE_STRING, out)
        elif mode == ScannerMode.DOUBLE_QUOTE_MAYBE_END:
            self._emit(TokenKind.DOUBLE_IDENT, out)
        elif mode == ScannerMode.PENDING_DOLLAR_TAG:
            self._flush_pending_dollar_as_regular(out)
        elif mode == ScannerMode.SINGLE_QUOTE:
            self._emit_fault(
                LexicalErrorCode.ERR_UNCLOSED_SINGLE_QUOTE,
                "unclosed single-quoted SQL string at EOF",
                faults,
            )
        elif mode == ScannerMode.DOUBLE_QUOTE:
            self._emit_fault(
                LexicalErrorCode.ERR_UNCLOSED_DOUBLE_QUOTE,
                "unclosed double-quoted SQL identifier at EOF",
                faults,
            )
        elif mode == ScannerMode.BLOCK_COMMENT:
            self._emit_fault(
                LexicalErrorCode.ERR_UNCLOSED_BLOCK_COMMENT,
                f"unclosed block comment (depth={self._block_depth}) at EOF",
                faults,
            )
        elif mode == ScannerMode.DOLLAR_QUOTE:
            self._emit_fault(
                LexicalErrorCode.ERR_UNCLOSED_DOLLAR_QUOTE,
                f"unclosed dollar-quoted block {self._dollar_tag} at EOF",
                faults,
            )
        self.reset_to_normal()

    def _start_token(self, span: DecodedSpan, mode: ScannerMode) -> None:
        self._mode = mode
        self._buf = [span.char]
        self._tok_byte_start = span.byte_start
        self._tok_byte_end = span.byte_end
        self._tok_line = span.line
        self._tok_col = span.column

    def _emit(self, kind: TokenKind, out: list[SqlToken]) -> None:
        out.append(
            SqlToken(
                kind=kind,
                lexeme="".join(self._buf),
                byte_start=self._tok_byte_start,
                byte_end=self._tok_byte_end,
                line=self._tok_line,
                column=self._tok_col,
            )
        )
        self._buf.clear()

    def _emit_fault(
        self,
        code: LexicalErrorCode,
        message: str,
        faults: list[LexicalFault],
    ) -> None:
        excerpt = "".join(self._buf)[:120]
        faults.append(
            LexicalFault(
                code=code,
                message=message,
                byte_start=self._tok_byte_start,
                byte_end=self._tok_byte_end,
                line=self._tok_line,
                column=self._tok_col,
                excerpt=excerpt,
            )
        )
        self._buf.clear()

    @staticmethod
    def _is_word_start(ch: str) -> bool:
        return ch.isalpha() or ch == "_"

    @staticmethod
    def _is_word_continue(ch: str) -> bool:
        return ch.isalnum() or ch == "_"
