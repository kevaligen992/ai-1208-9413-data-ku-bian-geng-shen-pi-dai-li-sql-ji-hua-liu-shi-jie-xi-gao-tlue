"""Public facade for the SQLite WAL DBA catalog and policy version store."""

from .contracts import (
    ApprovedChunkOutcome,
    ApprovedStatementRecord,
    BlockedOpRecord,
    CatalogError,
    CatalogErrorCode,
    ChunkCommitResult,
    CommitReceipt,
    PolicySnapshot,
    PolicyUpdateRequest,
    ProtectedTableRule,
    StoredChunk,
    TicketCheckpoint,
)
from .service import DbaCatalogStore

__all__ = [
    "ApprovedChunkOutcome",
    "ApprovedStatementRecord",
    "BlockedOpRecord",
    "CatalogError",
    "CatalogErrorCode",
    "ChunkCommitResult",
    "CommitReceipt",
    "DbaCatalogStore",
    "PolicySnapshot",
    "PolicyUpdateRequest",
    "ProtectedTableRule",
    "StoredChunk",
    "TicketCheckpoint",
]
