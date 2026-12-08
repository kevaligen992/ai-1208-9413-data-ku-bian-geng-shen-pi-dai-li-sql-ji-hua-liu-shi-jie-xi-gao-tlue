"""Data contracts for chunk equivalence, benchmark telemetry, and fuzz results."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ReplayOutcome:
    """Canonical digest of executing a SQL byte plan under a given chunking strategy."""

    strategy: str
    chunk_count: int
    statement_signatures: tuple[tuple[object, ...], ...]
    quarantine_signatures: tuple[tuple[object, ...], ...]
    approved_count: int
    blocked_count: int
    final_tx_depth: int

    def canonical_tuple(self) -> tuple[object, ...]:
        return (
            self.statement_signatures,
            self.quarantine_signatures,
            self.approved_count,
            self.blocked_count,
            self.final_tx_depth,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "strategy": self.strategy,
            "chunk_count": self.chunk_count,
            "approved_count": self.approved_count,
            "blocked_count": self.blocked_count,
            "final_tx_depth": self.final_tx_depth,
            "statement_count": len(self.statement_signatures),
            "quarantine_count": len(self.quarantine_signatures),
        }


@dataclass(frozen=True)
class EquivalenceReport:
    """Comparison across whole-plan, 1-byte, and random-cut chunk partitions."""

    equivalent: bool
    plan_bytes: int
    trials_executed: int
    whole_outcome: ReplayOutcome
    one_byte_outcome: ReplayOutcome
    mismatches: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "equivalent": self.equivalent,
            "plan_bytes": self.plan_bytes,
            "trials_executed": self.trials_executed,
            "whole": self.whole_outcome.to_dict(),
            "one_byte": self.one_byte_outcome.to_dict(),
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class BenchmarkReport:
    """Throughput, tail latency, and memory ceiling telemetry."""

    chunks_processed: int
    bytes_processed: int
    statements_processed: int
    approved_count: int
    blocked_count: int
    elapsed_ms: float
    chunks_per_sec: float
    statements_per_sec: float
    mb_per_sec: float
    p50_chunk_us: float
    p95_chunk_us: float
    max_chunk_us: float
    peak_memory_bytes: int
    current_memory_bytes: int
    bounded_memory_ok: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "chunks_processed": self.chunks_processed,
            "bytes_processed": self.bytes_processed,
            "statements_processed": self.statements_processed,
            "approved_count": self.approved_count,
            "blocked_count": self.blocked_count,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "chunks_per_sec": round(self.chunks_per_sec, 2),
            "statements_per_sec": round(self.statements_per_sec, 2),
            "mb_per_sec": round(self.mb_per_sec, 3),
            "p50_chunk_us": round(self.p50_chunk_us, 2),
            "p95_chunk_us": round(self.p95_chunk_us, 2),
            "max_chunk_us": round(self.max_chunk_us, 2),
            "peak_memory_bytes": self.peak_memory_bytes,
            "current_memory_bytes": self.current_memory_bytes,
            "bounded_memory_ok": self.bounded_memory_ok,
        }


@dataclass(frozen=True)
class FuzzReport:
    """Summary of adversarial SQL stream fuzzing and equivalence checks."""

    seed: int
    iterations: int
    equivalence_failures: int
    total_statements_evaluated: int
    total_approved: int
    total_quarantined: int
    resync_recoveries: int
    error_code_counts: dict[str, int] = field(default_factory=dict)
    passed: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "seed": self.seed,
            "iterations": self.iterations,
            "equivalence_failures": self.equivalence_failures,
            "total_statements_evaluated": self.total_statements_evaluated,
            "total_approved": self.total_approved,
            "total_quarantined": self.total_quarantined,
            "resync_recoveries": self.resync_recoveries,
            "error_code_counts": dict(sorted(self.error_code_counts.items())),
            "passed": self.passed,
        }
