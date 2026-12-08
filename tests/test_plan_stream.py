"""Unit tests for the bounded multi-ticket SQL plan stream intake module."""

from __future__ import annotations

import unittest

from ddl_guard_stream.plan_stream import (
    BackpressureSignal,
    IntakeErrorCode,
    PlanStreamIntake,
    StreamIntakeError,
    StreamLimits,
)


class TestPlanStreamIntake(unittest.TestCase):
    def test_open_enqueue_and_fifo_drain(self) -> None:
        intake = PlanStreamIntake(StreamLimits(max_queue_bytes=1024, max_chunk_bytes=256))
        intake.open_ticket("T-100", environment="production")

        env0, m0 = intake.enqueue("T-100", b"BEGIN;\n", seq=0)
        env1, m1 = intake.enqueue("T-100", b"COMMIT;\n", seq=1, eof=True)

        self.assertEqual(env0.received_byte_offset, 0)
        self.assertEqual(env1.received_byte_offset, len(b"BEGIN;\n"))
        self.assertEqual(m0.queued_chunks, 1)
        self.assertTrue(m1.eof_received)

        drained = intake.drain("T-100")
        self.assertEqual([e.payload for e in drained], [b"BEGIN;\n", b"COMMIT;\n"])
        self.assertEqual(intake.metrics("T-100").queued_bytes, 0)

    def test_bounded_queue_overflow_and_backpressure_signal(self) -> None:
        intake = PlanStreamIntake(
            StreamLimits(
                max_queue_bytes=100,
                max_chunk_bytes=60,
                max_pending_chunks=10,
                high_watermark_ratio=0.70,
            )
        )
        intake.open_ticket("T-BP")

        _, m1 = intake.enqueue("T-BP", b"x" * 50, seq=0)
        self.assertEqual(m1.signal, BackpressureSignal.NORMAL)

        _, m2 = intake.enqueue("T-BP", b"y" * 30, seq=1)
        self.assertEqual(m2.signal, BackpressureSignal.HIGH_WATERMARK)
        self.assertGreaterEqual(m2.high_watermark_hits, 1)

        with self.assertRaises(StreamIntakeError) as ctx:
            intake.enqueue("T-BP", b"z" * 30, seq=2)
        self.assertEqual(ctx.exception.code, IntakeErrorCode.ERR_QUEUE_OVERFLOW)
        self.assertEqual(intake.metrics("T-BP").total_chunks_rejected, 1)

    def test_chunk_size_cap_rejected(self) -> None:
        intake = PlanStreamIntake(StreamLimits(max_queue_bytes=256, max_chunk_bytes=32))
        intake.open_ticket("T-BIG")
        with self.assertRaises(StreamIntakeError) as ctx:
            intake.enqueue("T-BIG", b"a" * 33, seq=0)
        self.assertEqual(ctx.exception.code, IntakeErrorCode.ERR_CHUNK_TOO_LARGE)

    def test_sequence_mismatch_and_closed_ticket_rejected(self) -> None:
        intake = PlanStreamIntake()
        intake.open_ticket("T-SEQ")
        with self.assertRaises(StreamIntakeError) as ctx:
            intake.enqueue("T-SEQ", b"SELECT 1;", seq=2)
        self.assertEqual(ctx.exception.code, IntakeErrorCode.ERR_SEQUENCE_MISMATCH)

        intake.enqueue("T-SEQ", b"SELECT 1;", seq=0, eof=True)
        with self.assertRaises(StreamIntakeError) as ctx_closed:
            intake.enqueue("T-SEQ", b"SELECT 2;", seq=1)
        self.assertEqual(ctx_closed.exception.code, IntakeErrorCode.ERR_TICKET_CLOSED)

    def test_drain_bytes_respects_budget_and_multi_ticket_isolation(self) -> None:
        intake = PlanStreamIntake(StreamLimits(max_queue_bytes=512, max_chunk_bytes=128))
        intake.open_ticket("T-A")
        intake.open_ticket("T-B")
        intake.enqueue("T-A", b"1234567890", seq=0)
        intake.enqueue("T-A", b"abcdefghij", seq=1)
        intake.enqueue("T-B", b"SELECT 1;", seq=0)

        part = intake.drain_bytes("T-A", max_bytes=12)
        self.assertEqual(len(part), 1)
        self.assertEqual(part[0].payload, b"1234567890")
        self.assertEqual(intake.metrics("T-A").queued_bytes, 10)
        self.assertEqual(intake.metrics("T-B").queued_bytes, 9)

        summary = intake.global_summary()
        self.assertEqual(summary["active_tickets"], 2)
        self.assertEqual(summary["total_queued_bytes"], 19)

    def test_invalid_limits_and_split_helper(self) -> None:
        with self.assertRaises(StreamIntakeError) as ctx:
            PlanStreamIntake(StreamLimits(max_queue_bytes=64, max_chunk_bytes=128))
        self.assertEqual(ctx.exception.code, IntakeErrorCode.ERR_INVALID_LIMITS)

        intake = PlanStreamIntake(StreamLimits(max_queue_bytes=64, max_chunk_bytes=16))
        pieces = list(intake.split_for_intake(b"0123456789abcdefghij", chunk_size=10))
        self.assertEqual(pieces, [b"0123456789", b"abcdefghij"])


if __name__ == "__main__":
    unittest.main()
