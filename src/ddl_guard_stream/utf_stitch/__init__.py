"""Public facade for the incremental UTF-8 and BOM decoder with offset tracking."""

from .contracts import (
    DecodedSpan,
    UtfDecodeDiagnostic,
    UtfErrorCode,
    UtfStitchResult,
    UtfStitchState,
)
from .service import IncrementalUtf8Decoder

__all__ = [
    "DecodedSpan",
    "IncrementalUtf8Decoder",
    "UtfDecodeDiagnostic",
    "UtfErrorCode",
    "UtfStitchResult",
    "UtfStitchState",
]
