"""Data contracts and typed errors for bounded SQL plan stream intake."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class IntakeErrorCode(str, Enum):
    """Typed error codes produced by the bounded stream intake queue."""

    ERR_UNKNOWN_TICKET = "ERR_UNKNOWN_TICKET"
    ERR_TICKET_ALREADY_OPEN = "ERR_TICKET_ALREADY_OPEN"
    ERR_TICKET_CLOSED = "ERR_TICKET_CLOSED"
    ERR_CHUNK_TOO_LARGE = "ERR_CHUNK_TOO_LARGE"
    ERR_QUEUE_OVERFLOW = "ERR_QUEUE_OVERFLOW"
    ERR_SEQUENCE_MISMATCH = "ERR_SEQUENCE_MISMATCH"
    ERR_INVALID_LIMITS = "ERR_INVALID_LIMITS"


class BackpressureSignal(str, Enum):
    """Queue pressure levels surfaced to upstream callers."""

    NORMAL = "normal"
    HIGH_WATERMARK = "high_watermark"
    SATURATED = "saturated"


class StreamIntakeError(Exception):
    """Typed exception raised when stream intake constraints are violated."""

    def __init__(self, code: IntakeErrorCode, message: str, ticket_id: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.ticket_id = ticket_id

    def to_dict(self) -> dict[str, str]:
        return {
            "error_code": self.code.value,
            "message": self.message,
            "ticket_id": self.ticket_id,
        }


@dataclass(frozen=True)
class StreamLimits:
    """Memory and queue depth caps enforced per ticket stream."""

    max_queue_bytes: int = 65536
    max_chunk_bytes: int = 16384
    max_pending_chunks: int = 256
    high_watermark_ratio: float = 0.75

    def validate(self) -> None:
        if self.max_queue_bytes <= 0:
            raise StreamIntakeError(
                IntakeErrorCode.ERR_INVALID_LIMITS,
                "max_queue_bytes must be positive",
            )
        if self.max_chunk_bytes <= 0 or self.max_chunk_bytes > self.max_queue_bytes:
            raise StreamIntakeError(
                IntakeErrorCode.ERR_INVALID_LIMITS,
                "max_chunk_bytes must be in (0, max_queue_bytes]",
            )
        if self.max_pending_chunks <= 0:
            raise StreamIntakeError(
                IntakeErrorCode.ERR_INVALID_LIMITS,
                "max_pending_chunks must be positive",
            )
        if not (0.1 <= self.high_watermark_ratio <= 0.99):
            raise StreamIntakeError(
                IntakeErrorCode.ERR_INVALID_LIMITS,
                "high_watermark_ratio must be within [0.1, 0.99]",
            )


@dataclass(frozen=True)
class ChunkEnvelope:
    """Immutable raw chunk frame buffered for a specific change ticket."""

    ticket_id: str
    seq: int
    payload: bytes
    eof: bool = False
    received_byte_offset: int = 0

    @property
    def byte_length(self) -> int:
        return len(self.payload)


@dataclass(frozen=True)
class QueueMetrics:
    """Snapshot of queue utilization and backpressure counters."""

    ticket_id: str
    queued_bytes: int
    queued_chunks: int
    peak_queued_bytes: int
    total_enqueued_bytes: int
    total_dequeued_bytes: int
    total_chunks_accepted: int
    total_chunks_rejected: int
    high_watermark_hits: int
    next_expected_seq: int
    eof_received: bool
    signal: BackpressureSignal

    def to_dict(self) -> dict[str, object]:
        return {
            "ticket_id": self.ticket_id,
            "queued_bytes": self.queued_bytes,
            "queued_chunks": self.queued_chunks,
            "peak_queued_bytes": self.peak_queued_bytes,
            "total_enqueued_bytes": self.total_enqueued_bytes,
            "total_dequeued_bytes": self.total_dequeued_bytes,
            "total_chunks_accepted": self.total_chunks_accepted,
            "total_chunks_rejected": self.total_chunks_rejected,
            "high_watermark_hits": self.high_watermark_hits,
            "next_expected_seq": self.next_expected_seq,
            "eof_received": self.eof_received,
            "signal": self.signal.value,
        }


@dataclass
class TicketQueueState:
    """Mutable internal queue state for a single DBA change ticket."""

    ticket_id: str
    environment: str
    queued_bytes: int = 0
    peak_queued_bytes: int = 0
    total_enqueued_bytes: int = 0
    total_dequeued_bytes: int = 0
    total_chunks_accepted: int = 0
    total_chunks_rejected: int = 0
    high_watermark_hits: int = 0
    next_expected_seq: int = 0
    eof_received: bool = False
    closed: bool = False
    tags: dict[str, str] = field(default_factory=dict)
