"""Bounded multi-ticket SQL plan stream intake with backpressure control."""

from __future__ import annotations

from collections import deque
import threading
from typing import Iterable

from .contracts import (
    BackpressureSignal,
    ChunkEnvelope,
    IntakeErrorCode,
    QueueMetrics,
    StreamIntakeError,
    StreamLimits,
    TicketQueueState,
)


class PlanStreamIntake:
    """Thread-safe bounded byte queue router for concurrent DBA change tickets."""

    def __init__(self, limits: StreamLimits | None = None) -> None:
        self._limits = limits or StreamLimits()
        self._limits.validate()
        self._lock = threading.RLock()
        self._states: dict[str, TicketQueueState] = {}
        self._queues: dict[str, deque[ChunkEnvelope]] = {}

    @property
    def limits(self) -> StreamLimits:
        return self._limits

    def open_ticket(
        self,
        ticket_id: str,
        environment: str = "production",
        tags: dict[str, str] | None = None,
    ) -> QueueMetrics:
        """Register a new ticket queue."""
        clean_id = ticket_id.strip()
        if not clean_id:
            raise StreamIntakeError(
                IntakeErrorCode.ERR_UNKNOWN_TICKET,
                "ticket_id must be non-empty",
                ticket_id=ticket_id,
            )
        with self._lock:
            if clean_id in self._states:
                raise StreamIntakeError(
                    IntakeErrorCode.ERR_TICKET_ALREADY_OPEN,
                    f"ticket {clean_id} is already registered",
                    ticket_id=clean_id,
                )
            state = TicketQueueState(
                ticket_id=clean_id,
                environment=environment.strip() or "production",
                tags=dict(tags or {}),
            )
            self._states[clean_id] = state
            self._queues[clean_id] = deque()
            return self._build_metrics(state, self._queues[clean_id])

    def has_ticket(self, ticket_id: str) -> bool:
        with self._lock:
            return ticket_id in self._states

    def align_sequence(
        self,
        ticket_id: str,
        *,
        next_expected_seq: int,
        eof_received: bool = False,
        closed: bool = False,
    ) -> QueueMetrics:
        """Align the in-memory sequence gate with the durable catalog checkpoint.

        Used after a process restart: the intake queue itself is ephemeral, while
        the SQLite chunk ledger owns the authoritative resume sequence.
        """
        with self._lock:
            state, queue = self._require_ticket(ticket_id)
            state.next_expected_seq = int(next_expected_seq)
            state.eof_received = bool(eof_received)
            state.closed = bool(closed)
            return self._build_metrics(state, queue)

    def list_tickets(self) -> list[str]:
        with self._lock:
            return sorted(self._states.keys())

    def enqueue(
        self,
        ticket_id: str,
        payload: bytes,
        *,
        seq: int | None = None,
        eof: bool = False,
    ) -> tuple[ChunkEnvelope, QueueMetrics]:
        """Push a raw byte chunk into a ticket's bounded queue."""
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes or bytearray")
        raw = bytes(payload)
        with self._lock:
            state, queue = self._require_ticket(ticket_id)
            if state.closed or state.eof_received:
                state.total_chunks_rejected += 1
                raise StreamIntakeError(
                    IntakeErrorCode.ERR_TICKET_CLOSED,
                    f"ticket {ticket_id} already received EOF or is closed",
                    ticket_id=ticket_id,
                )

            assigned_seq = state.next_expected_seq if seq is None else seq
            if assigned_seq != state.next_expected_seq:
                state.total_chunks_rejected += 1
                raise StreamIntakeError(
                    IntakeErrorCode.ERR_SEQUENCE_MISMATCH,
                    f"expected seq {state.next_expected_seq}, got {assigned_seq}",
                    ticket_id=ticket_id,
                )

            chunk_len = len(raw)
            if chunk_len > self._limits.max_chunk_bytes:
                state.total_chunks_rejected += 1
                raise StreamIntakeError(
                    IntakeErrorCode.ERR_CHUNK_TOO_LARGE,
                    f"chunk size {chunk_len} exceeds max_chunk_bytes {self._limits.max_chunk_bytes}",
                    ticket_id=ticket_id,
                )

            if (
                state.queued_bytes + chunk_len > self._limits.max_queue_bytes
                or len(queue) + 1 > self._limits.max_pending_chunks
            ):
                state.total_chunks_rejected += 1
                raise StreamIntakeError(
                    IntakeErrorCode.ERR_QUEUE_OVERFLOW,
                    f"queue capacity exceeded for ticket {ticket_id}",
                    ticket_id=ticket_id,
                )

            envelope = ChunkEnvelope(
                ticket_id=ticket_id,
                seq=assigned_seq,
                payload=raw,
                eof=eof,
                received_byte_offset=state.total_enqueued_bytes,
            )
            queue.append(envelope)
            state.queued_bytes += chunk_len
            if state.queued_bytes > state.peak_queued_bytes:
                state.peak_queued_bytes = state.queued_bytes
            state.total_enqueued_bytes += chunk_len
            state.total_chunks_accepted += 1
            state.next_expected_seq += 1
            if eof:
                state.eof_received = True

            signal = self._compute_signal(state, queue)
            if signal in (BackpressureSignal.HIGH_WATERMARK, BackpressureSignal.SATURATED):
                state.high_watermark_hits += 1

            return envelope, self._build_metrics(state, queue)

    def drain(self, ticket_id: str, max_chunks: int | None = None) -> list[ChunkEnvelope]:
        """Pop up to max_chunks envelopes in FIFO order."""
        with self._lock:
            state, queue = self._require_ticket(ticket_id)
            drained: list[ChunkEnvelope] = []
            limit = len(queue) if max_chunks is None else max(0, max_chunks)
            while queue and len(drained) < limit:
                env = queue.popleft()
                state.queued_bytes -= env.byte_length
                state.total_dequeued_bytes += env.byte_length
                drained.append(env)
            return drained

    def drain_bytes(self, ticket_id: str, max_bytes: int) -> list[ChunkEnvelope]:
        """Pop FIFO chunks up to a byte budget (always pops at least one if queued)."""
        if max_bytes <= 0:
            return []
        with self._lock:
            state, queue = self._require_ticket(ticket_id)
            drained: list[ChunkEnvelope] = []
            consumed = 0
            while queue:
                head = queue[0]
                if drained and consumed + head.byte_length > max_bytes:
                    break
                env = queue.popleft()
                state.queued_bytes -= env.byte_length
                state.total_dequeued_bytes += env.byte_length
                consumed += env.byte_length
                drained.append(env)
            return drained

    def close_ticket(self, ticket_id: str) -> QueueMetrics:
        """Mark ticket closed and return final metrics."""
        with self._lock:
            state, queue = self._require_ticket(ticket_id)
            state.closed = True
            return self._build_metrics(state, queue)

    def metrics(self, ticket_id: str) -> QueueMetrics:
        """Return live metrics snapshot for a ticket."""
        with self._lock:
            state, queue = self._require_ticket(ticket_id)
            return self._build_metrics(state, queue)

    def global_summary(self) -> dict[str, object]:
        """Aggregate queue utilization across all registered tickets."""
        with self._lock:
            total_queued_bytes = sum(st.queued_bytes for st in self._states.values())
            total_accepted = sum(st.total_chunks_accepted for st in self._states.values())
            total_rejected = sum(st.total_chunks_rejected for st in self._states.values())
            high_pressure_tickets = [
                tid
                for tid, st in self._states.items()
                if self._compute_signal(st, self._queues[tid]) != BackpressureSignal.NORMAL
            ]
            return {
                "active_tickets": len(self._states),
                "total_queued_bytes": total_queued_bytes,
                "total_chunks_accepted": total_accepted,
                "total_chunks_rejected": total_rejected,
                "high_pressure_tickets": sorted(high_pressure_tickets),
            }

    def split_for_intake(self, payload: bytes, chunk_size: int | None = None) -> Iterable[bytes]:
        """Split a large byte buffer into chunks honoring max_chunk_bytes."""
        step = min(chunk_size or self._limits.max_chunk_bytes, self._limits.max_chunk_bytes)
        if step <= 0:
            raise StreamIntakeError(
                IntakeErrorCode.ERR_INVALID_LIMITS,
                "chunk_size must be positive",
            )
        if not payload:
            yield b""
            return
        for idx in range(0, len(payload), step):
            yield payload[idx : idx + step]

    def _require_ticket(self, ticket_id: str) -> tuple[TicketQueueState, deque[ChunkEnvelope]]:
        if ticket_id not in self._states:
            raise StreamIntakeError(
                IntakeErrorCode.ERR_UNKNOWN_TICKET,
                f"ticket {ticket_id} is not open",
                ticket_id=ticket_id,
            )
        return self._states[ticket_id], self._queues[ticket_id]

    def _compute_signal(
        self,
        state: TicketQueueState,
        queue: deque[ChunkEnvelope],
    ) -> BackpressureSignal:
        byte_ratio = state.queued_bytes / float(self._limits.max_queue_bytes)
        chunk_ratio = len(queue) / float(self._limits.max_pending_chunks)
        peak_ratio = max(byte_ratio, chunk_ratio)
        if peak_ratio >= 0.98:
            return BackpressureSignal.SATURATED
        if peak_ratio >= self._limits.high_watermark_ratio:
            return BackpressureSignal.HIGH_WATERMARK
        return BackpressureSignal.NORMAL

    def _build_metrics(
        self,
        state: TicketQueueState,
        queue: deque[ChunkEnvelope],
    ) -> QueueMetrics:
        return QueueMetrics(
            ticket_id=state.ticket_id,
            queued_bytes=state.queued_bytes,
            queued_chunks=len(queue),
            peak_queued_bytes=state.peak_queued_bytes,
            total_enqueued_bytes=state.total_enqueued_bytes,
            total_dequeued_bytes=state.total_dequeued_bytes,
            total_chunks_accepted=state.total_chunks_accepted,
            total_chunks_rejected=state.total_chunks_rejected,
            high_watermark_hits=state.high_watermark_hits,
            next_expected_seq=state.next_expected_seq,
            eof_received=state.eof_received,
            signal=self._compute_signal(state, queue),
        )
