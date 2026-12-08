"""Incremental UTF-8 and BOM decoder tracking exact byte and codepoint offsets."""

from __future__ import annotations

from .contracts import (
    DecodedSpan,
    UtfDecodeDiagnostic,
    UtfErrorCode,
    UtfStitchResult,
    UtfStitchState,
)

_UTF8_BOM = b"\xef\xbb\xbf"
_REPLACEMENT = "\ufffd"


class IncrementalUtf8Decoder:
    """Byte-incremental RFC 3629 UTF-8 decoder with BOM handling and span tracking."""

    def __init__(self, *, strip_bom: bool = True, replace_invalid: bool = True) -> None:
        self._strip_bom = strip_bom
        self._replace_invalid = replace_invalid
        self._pending = bytearray()
        self._pending_start_byte = 0
        self._total_bytes_received = 0
        self._total_codepoints = 0
        self._line = 1
        self._column = 1
        self._bom_resolved = not strip_bom
        self._bom_stripped = False
        self._diagnostic_count = 0
        self._last_char_was_cr = False

    def feed(self, chunk: bytes, *, eof: bool = False) -> UtfStitchResult:
        """Decode an incoming byte chunk while preserving partial multi-byte sequences."""
        if not isinstance(chunk, (bytes, bytearray)):
            raise TypeError("chunk must be bytes or bytearray")

        raw = bytes(chunk)
        if not self._pending:
            self._pending_start_byte = self._total_bytes_received
        self._pending.extend(raw)
        self._total_bytes_received += len(raw)

        spans: list[DecodedSpan] = []
        diagnostics: list[UtfDecodeDiagnostic] = []
        bom_stripped_now = False

        if not self._bom_resolved:
            bom_stripped_now = self._resolve_bom(eof=eof)
            if not self._bom_resolved:
                return UtfStitchResult(
                    text="",
                    spans=(),
                    diagnostics=(),
                    bom_stripped=False,
                    bytes_consumed=len(raw),
                    pending_bytes=len(self._pending),
                    total_bytes_processed=self._total_bytes_received,
                    total_codepoints_emitted=self._total_codepoints,
                )

        pos = 0
        buf = self._pending
        buf_len = len(buf)
        base_offset = self._pending_start_byte

        while pos < buf_len:
            b0 = buf[pos]
            if b0 < 0x80:
                char = chr(b0)
                spans.append(self._emit_char(char, base_offset + pos, base_offset + pos + 1))
                pos += 1
                continue

            expected_len = self._expected_length(b0)
            if expected_len == 0:
                code = (
                    UtfErrorCode.ERR_UNEXPECTED_CONTINUATION
                    if 0x80 <= b0 <= 0xBF
                    else UtfErrorCode.ERR_INVALID_UTF8_BYTE
                )
                diag = UtfDecodeDiagnostic(
                    code=code,
                    byte_offset=base_offset + pos,
                    codepoint_offset=self._total_codepoints,
                    raw_hex=f"{b0:02x}",
                    message=f"invalid UTF-8 lead byte 0x{b0:02x}",
                )
                diagnostics.append(diag)
                self._diagnostic_count += 1
                if self._replace_invalid:
                    spans.append(
                        self._emit_char(_REPLACEMENT, base_offset + pos, base_offset + pos + 1)
                    )
                pos += 1
                continue

            available = buf_len - pos
            if available < expected_len:
                if not self._prefix_is_valid_continuation(buf, pos, available):
                    bad_end = self._find_invalid_continuation_end(buf, pos, available)
                    bad_slice = bytes(buf[pos:bad_end])
                    diagnostics.append(
                        UtfDecodeDiagnostic(
                            code=UtfErrorCode.ERR_INVALID_UTF8_BYTE,
                            byte_offset=base_offset + pos,
                            codepoint_offset=self._total_codepoints,
                            raw_hex=bad_slice.hex(),
                            message="invalid continuation byte in partial multi-byte sequence",
                        )
                    )
                    self._diagnostic_count += 1
                    if self._replace_invalid:
                        spans.append(
                            self._emit_char(
                                _REPLACEMENT,
                                base_offset + pos,
                                base_offset + bad_end,
                            )
                        )
                    pos = bad_end
                    continue
                if eof:
                    bad_slice = bytes(buf[pos:buf_len])
                    diagnostics.append(
                        UtfDecodeDiagnostic(
                            code=UtfErrorCode.ERR_TRUNCATED_UTF8_EOF,
                            byte_offset=base_offset + pos,
                            codepoint_offset=self._total_codepoints,
                            raw_hex=bad_slice.hex(),
                            message=f"truncated {expected_len}-byte UTF-8 sequence at EOF",
                        )
                    )
                    self._diagnostic_count += 1
                    if self._replace_invalid:
                        spans.append(
                            self._emit_char(
                                _REPLACEMENT,
                                base_offset + pos,
                                base_offset + buf_len,
                            )
                        )
                    pos = buf_len
                break

            seq = bytes(buf[pos : pos + expected_len])
            codepoint, error_code, error_msg, advance = self._decode_sequence(seq)
            if error_code is not None:
                bad_slice = bytes(buf[pos : pos + advance])
                diagnostics.append(
                    UtfDecodeDiagnostic(
                        code=error_code,
                        byte_offset=base_offset + pos,
                        codepoint_offset=self._total_codepoints,
                        raw_hex=bad_slice.hex(),
                        message=error_msg,
                    )
                )
                self._diagnostic_count += 1
                if self._replace_invalid:
                    spans.append(
                        self._emit_char(
                            _REPLACEMENT,
                            base_offset + pos,
                            base_offset + pos + advance,
                        )
                    )
                pos += advance
                continue

            spans.append(
                self._emit_char(
                    chr(codepoint),
                    base_offset + pos,
                    base_offset + pos + expected_len,
                )
            )
            pos += expected_len

        remaining = bytes(buf[pos:])
        self._pending = bytearray(remaining)
        self._pending_start_byte = base_offset + pos

        text = "".join(span.char for span in spans)
        return UtfStitchResult(
            text=text,
            spans=tuple(spans),
            diagnostics=tuple(diagnostics),
            bom_stripped=bom_stripped_now,
            bytes_consumed=len(raw),
            pending_bytes=len(self._pending),
            total_bytes_processed=self._total_bytes_received,
            total_codepoints_emitted=self._total_codepoints,
        )

    def finalize(self) -> UtfStitchResult:
        """Flush any remaining partial sequence at EOF."""
        return self.feed(b"", eof=True)

    def snapshot(self) -> UtfStitchState:
        """Capture current decoder offset state."""
        return UtfStitchState(
            total_bytes_received=self._total_bytes_received,
            total_bytes_committed=self._total_bytes_received - len(self._pending),
            total_codepoints=self._total_codepoints,
            line=self._line,
            column=self._column,
            bom_resolved=self._bom_resolved,
            bom_stripped=self._bom_stripped,
            pending_hex=self._pending.hex(),
            diagnostic_count=self._diagnostic_count,
            last_char_was_cr=self._last_char_was_cr,
        )

    def _resolve_bom(self, *, eof: bool) -> bool:
        buf_len = len(self._pending)
        if buf_len == 0:
            if eof:
                self._bom_resolved = True
            return False

        check_len = min(buf_len, len(_UTF8_BOM))
        if bytes(self._pending[:check_len]) != _UTF8_BOM[:check_len]:
            self._bom_resolved = True
            return False

        if buf_len < len(_UTF8_BOM):
            if eof:
                self._bom_resolved = True
            return False

        del self._pending[: len(_UTF8_BOM)]
        self._pending_start_byte += len(_UTF8_BOM)
        self._bom_resolved = True
        self._bom_stripped = True
        return True

    def _emit_char(self, char: str, byte_start: int, byte_end: int) -> DecodedSpan:
        span = DecodedSpan(
            char=char,
            byte_start=byte_start,
            byte_end=byte_end,
            codepoint_index=self._total_codepoints,
            line=self._line,
            column=self._column,
        )
        self._total_codepoints += 1
        if char == "\n":
            if self._last_char_was_cr:
                self._last_char_was_cr = False
            else:
                self._line += 1
                self._column = 1
        elif char == "\r":
            self._line += 1
            self._column = 1
            self._last_char_was_cr = True
        else:
            self._last_char_was_cr = False
            self._column += 1
        return span

    @staticmethod
    def _expected_length(lead: int) -> int:
        if 0xC2 <= lead <= 0xDF:
            return 2
        if 0xE0 <= lead <= 0xEF:
            return 3
        if 0xF0 <= lead <= 0xF4:
            return 4
        return 0

    @staticmethod
    def _prefix_is_valid_continuation(buf: bytearray, pos: int, available: int) -> bool:
        for idx in range(1, available):
            if not (0x80 <= buf[pos + idx] <= 0xBF):
                return False
        return True

    @staticmethod
    def _find_invalid_continuation_end(buf: bytearray, pos: int, available: int) -> int:
        for idx in range(1, available):
            if not (0x80 <= buf[pos + idx] <= 0xBF):
                return pos + idx
        return pos + 1

    @staticmethod
    def _decode_sequence(seq: bytes) -> tuple[int, UtfErrorCode | None, str, int]:
        length = len(seq)
        for idx in range(1, length):
            if not (0x80 <= seq[idx] <= 0xBF):
                return (
                    0,
                    UtfErrorCode.ERR_INVALID_UTF8_BYTE,
                    f"invalid continuation byte 0x{seq[idx]:02x} at position {idx}",
                    idx,
                )

        if length == 2:
            cp = ((seq[0] & 0x1F) << 6) | (seq[1] & 0x3F)
            if cp < 0x80:
                return 0, UtfErrorCode.ERR_OVERLONG_UTF8, "overlong 2-byte UTF-8 sequence", 2
            return cp, None, "", 2

        if length == 3:
            cp = ((seq[0] & 0x0F) << 12) | ((seq[1] & 0x3F) << 6) | (seq[2] & 0x3F)
            if cp < 0x800:
                return 0, UtfErrorCode.ERR_OVERLONG_UTF8, "overlong 3-byte UTF-8 sequence", 3
            if 0xD800 <= cp <= 0xDFFF:
                return (
                    0,
                    UtfErrorCode.ERR_SURROGATE_CODEPOINT,
                    f"UTF-16 surrogate codepoint U+{cp:04X} forbidden in UTF-8",
                    3,
                )
            return cp, None, "", 3

        cp = (
            ((seq[0] & 0x07) << 18)
            | ((seq[1] & 0x3F) << 12)
            | ((seq[2] & 0x3F) << 6)
            | (seq[3] & 0x3F)
        )
        if cp < 0x10000:
            return 0, UtfErrorCode.ERR_OVERLONG_UTF8, "overlong 4-byte UTF-8 sequence", 4
        if cp > 0x10FFFF:
            return (
                0,
                UtfErrorCode.ERR_CODEPOINT_OUT_OF_RANGE,
                f"codepoint U+{cp:X} exceeds U+10FFFF",
                4,
            )
        return cp, None, "", 4
