"""Public facade for the SQLite WAL DBA catalog and policy version store."""

from .contracts import (
    ApprovedStatementRecord,
    BlockedOpRecord,
    CatalogError,
    CatalogErrorCode,
    CommitReceipt,
    PolicySnapshot,
    PolicyUpdateRequest,
    ProtectedTableRule,
    TicketCheckpoint,
)
from .service import DbaCatalogStore

__all__ = [
    "ApprovedStatementRecord",
    "BlockedOpRecord",
    "CatalogError",
    "CatalogErrorCode",
    "CommitReceipt",
    "DbaCatalogStore",
    "PolicySnapshot",
    "PolicyUpdateRequest",
    "ProtectedTableRule",
    "TicketCheckpoint",
]
