"""Unit tests for the chunk-invariant incremental SQL lexical scanner."""

from __future__ import annotations

import unittest

from ddl_guard_stream.sql_scanner import (
    IncrementalSqlScanner,
    LexicalErrorCode,
    TokenKind,
)


class TestIncrementalSqlScanner(unittest.TestCase):
    def _scan_one_byte(self, raw: bytes):
        scanner = IncrementalSqlScanner(strip_bom=True)
        tokens = []
        faults = []
        for idx, b in enumerate(raw):
            res = scanner.feed_bytes(bytes([b]), eof=(idx == len(raw) - 1))
            tokens.extend(res.tokens)
            faults.extend(res.faults)
        return tuple(tokens), tuple(faults)

    def test_semicolons_inside_comments_quotes_and_dollar_bodies_do_not_split(self) -> None:
        sql = (
            "-- comment;with;semicolons\n"
            "/* block /* nested; */ ; outer */\n"
            "SELECT 'a;b''c;d', \"col;name\", $tag$x;y;z$tag$ FROM orders_main;\n"
        ).encode("utf-8")

        whole_scanner = IncrementalSqlScanner()
        whole = whole_scanner.feed_bytes(sql, eof=True)
        byte_tokens, byte_faults = self._scan_one_byte(sql)

        self.assertEqual(whole.faults, ())
        self.assertEqual(byte_faults, ())
        self.assertEqual(whole.tokens, byte_tokens)
        semis = [t for t in whole.tokens if t.kind == TokenKind.SEMICOLON]
        self.assertEqual(len(semis), 1)
        self.assertTrue(any(t.kind == TokenKind.DOLLAR_STRING for t in whole.tokens))

    def test_nested_block_comment_slash_star_slash_boundary(self) -> None:
        # /*/*/ opens depth 1 then opens depth 2, leaving depth 2 unclosed at EOF
        sql = b"SELECT 1; /*/*/ SELECT 2;"
        tokens, faults = self._scan_one_byte(sql)
        self.assertEqual(len([t for t in tokens if t.kind == TokenKind.SEMICOLON]), 1)
        self.assertEqual(len(faults), 1)
        self.assertEqual(faults[0].code, LexicalErrorCode.ERR_UNCLOSED_BLOCK_COMMENT)

    def test_escaped_single_and_double_quotes_across_splits(self) -> None:
        sql = "SELECT 'it''s''ok', \"订单\"\"表\" FROM orders_main;".encode("utf-8")
        whole = IncrementalSqlScanner().feed_bytes(sql, eof=True)
        byte_tokens, byte_faults = self._scan_one_byte(sql)
        self.assertEqual(byte_faults, ())
        self.assertEqual(whole.tokens, byte_tokens)
        strings = [t.lexeme for t in byte_tokens if t.kind == TokenKind.SINGLE_STRING]
        idents = [t.lexeme for t in byte_tokens if t.kind == TokenKind.DOUBLE_IDENT]
        self.assertEqual(strings, ["'it''s''ok'"])
        self.assertEqual(idents, ['"订单""表"'])

    def test_anonymous_and_tagged_dollar_quotes_and_positional_params(self) -> None:
        sql = b"SELECT $1, $$$$, $fn$BEGIN RETURN 1; END;$fn$;"
        whole = IncrementalSqlScanner().feed_bytes(sql, eof=True)
        byte_tokens, byte_faults = self._scan_one_byte(sql)
        self.assertEqual(byte_faults, ())
        self.assertEqual(whole.tokens, byte_tokens)
        dollars = [t.lexeme for t in byte_tokens if t.kind == TokenKind.DOLLAR_STRING]
        self.assertEqual(dollars, ["$$$$", "$fn$BEGIN RETURN 1; END;$fn$"])

    def test_unclosed_single_quote_and_dollar_quote_faults(self) -> None:
        _, f1 = self._scan_one_byte(b"SELECT 'unterminated")
        self.assertEqual(len(f1), 1)
        self.assertEqual(f1[0].code, LexicalErrorCode.ERR_UNCLOSED_SINGLE_QUOTE)

        _, f2 = self._scan_one_byte(b"CREATE FUNCTION f() AS $body$ SELECT 1;")
        self.assertEqual(len(f2), 1)
        self.assertEqual(f2[0].code, LexicalErrorCode.ERR_UNCLOSED_DOLLAR_QUOTE)

    def test_minus_and_slash_operators_not_confused_with_comments(self) -> None:
        sql = b"SELECT a - b / c FROM orders_main;"
        whole = IncrementalSqlScanner().feed_bytes(sql, eof=True)
        byte_tokens, _ = self._scan_one_byte(sql)
        self.assertEqual(whole.tokens, byte_tokens)
        ops = [t.lexeme for t in byte_tokens if t.kind == TokenKind.OPERATOR]
        self.assertEqual(ops, ["-", "/"])


if __name__ == "__main__":
    unittest.main()
