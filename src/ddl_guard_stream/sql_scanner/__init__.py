"""Public facade for the chunk-invariant incremental SQL lexical scanner."""

from .contracts import (
    LexicalErrorCode,
    LexicalFault,
    ScanBatchResult,
    ScannerMode,
    SqlToken,
    TokenKind,
)
from .service import IncrementalSqlScanner

__all__ = [
    "IncrementalSqlScanner",
    "LexicalErrorCode",
    "LexicalFault",
    "ScanBatchResult",
    "ScannerMode",
    "SqlToken",
    "TokenKind",
]
