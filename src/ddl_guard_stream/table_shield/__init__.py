"""Public facade for table-level write permissions, buffering, and lock-risk policy."""

from .contracts import (
    BufferingDecision,
    BufferingMode,
    RiskTier,
    ShieldAction,
    ShieldReasonCode,
    ShieldVerdict,
)
from .service import TableWriteShield

__all__ = [
    "BufferingDecision",
    "BufferingMode",
    "RiskTier",
    "ShieldAction",
    "ShieldReasonCode",
    "ShieldVerdict",
    "TableWriteShield",
]
