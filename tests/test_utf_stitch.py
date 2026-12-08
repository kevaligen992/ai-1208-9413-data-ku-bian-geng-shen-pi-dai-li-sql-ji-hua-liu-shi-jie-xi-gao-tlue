"""Unit tests for the incremental UTF-8 and BOM decoder with offset tracking."""

from __future__ import annotations

import unittest

from ddl_guard_stream.utf_stitch import IncrementalUtf8Decoder, UtfErrorCode


class TestIncrementalUtf8Decoder(unittest.TestCase):
    def test_one_byte_split_cjk_and_emoji_equivalence(self) -> None:
        sample = 'SELECT "订单金额", \'备注🚀\' FROM orders_main;\n'
        raw = sample.encode("utf-8")

        whole_dec = IncrementalUtf8Decoder()
        whole_res = whole_dec.feed(raw, eof=True)

        byte_dec = IncrementalUtf8Decoder()
        chars: list[str] = []
        spans = []
        for idx, b in enumerate(raw):
            res = byte_dec.feed(bytes([b]), eof=(idx == len(raw) - 1))
            chars.append(res.text)
            spans.extend(res.spans)

        self.assertEqual("".join(chars), sample)
        self.assertEqual(whole_res.text, sample)
        self.assertEqual(tuple(spans), whole_res.spans)
        self.assertEqual(len(spans), len(sample))

    def test_split_utf8_bom_stripped_cleanly(self) -> None:
        raw = b"\xef\xbb\xbf" + "SELECT 订单;".encode("utf-8")
        dec = IncrementalUtf8Decoder(strip_bom=True)
        out = []
        bom_flags = []
        spans = []
        for idx, b in enumerate(raw):
            res = dec.feed(bytes([b]), eof=(idx == len(raw) - 1))
            out.append(res.text)
            bom_flags.append(res.bom_stripped)
            spans.extend(res.spans)

        self.assertEqual("".join(out), "SELECT 订单;")
        self.assertEqual(sum(1 for flag in bom_flags if flag), 1)
        self.assertEqual(spans[0].byte_start, 3)
        self.assertEqual(spans[0].codepoint_index, 0)

    def test_leading_ef_non_bom_cjk_punctuation_preserved(self) -> None:
        # Fullwidth comma '，' is 0xEF 0xBC 0x8C, sharing first byte 0xEF with UTF-8 BOM
        raw = "，订单".encode("utf-8")
        self.assertEqual(raw[0], 0xEF)
        dec = IncrementalUtf8Decoder(strip_bom=True)
        parts = [dec.feed(bytes([b]), eof=(i == len(raw) - 1)).text for i, b in enumerate(raw)]
        self.assertEqual("".join(parts), "，订单")
        self.assertFalse(dec.snapshot().bom_stripped)

    def test_invalid_overlong_and_surrogate_utf8_diagnostics(self) -> None:
        # Overlong 2-byte ASCII (0xC0 0xAF -> invalid lead), overlong 3-byte (0xE0 0x80 0xAF),
        # UTF-16 surrogate U+D800 (0xED 0xA0 0x80)
        payload = b"A\xe0\x80\xaf\xed\xa0\x80B"
        dec = IncrementalUtf8Decoder(strip_bom=False)
        res = dec.feed(payload, eof=True)
        codes = [d.code for d in res.diagnostics]
        self.assertIn(UtfErrorCode.ERR_OVERLONG_UTF8, codes)
        self.assertIn(UtfErrorCode.ERR_SURROGATE_CODEPOINT, codes)
        self.assertTrue(res.text.startswith("A"))
        self.assertTrue(res.text.endswith("B"))

    def test_truncated_multibyte_sequence_at_eof_emits_diagnostic(self) -> None:
        # '订' is 3 bytes (e8 ae a2); truncate after 2 bytes
        truncated = b"SELECT " + "订".encode("utf-8")[:2]
        dec = IncrementalUtf8Decoder()
        mid = dec.feed(truncated, eof=False)
        self.assertEqual(mid.pending_bytes, 2)
        end = dec.finalize()
        self.assertEqual(len(end.diagnostics), 1)
        self.assertEqual(end.diagnostics[0].code, UtfErrorCode.ERR_TRUNCATED_UTF8_EOF)
        self.assertEqual(end.text, "\ufffd")

    def test_crlf_line_and_column_tracking(self) -> None:
        dec = IncrementalUtf8Decoder()
        res = dec.feed(b"AB\r\nC\nD", eof=True)
        pos = [(s.char, s.line, s.column) for s in res.spans]
        self.assertEqual(pos[0], ("A", 1, 1))
        self.assertEqual(pos[1], ("B", 1, 2))
        self.assertEqual(pos[4], ("C", 2, 1))
        self.assertEqual(pos[6], ("D", 3, 1))


if __name__ == "__main__":
    unittest.main()
