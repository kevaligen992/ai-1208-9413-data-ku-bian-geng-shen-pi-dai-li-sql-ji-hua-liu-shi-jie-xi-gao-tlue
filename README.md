> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# ddl_guard_stream

Incremental SQL execution plan stream parser and high-risk table write guard for production database change approval proxies. Built strictly with the Python 3.11 standard library.

## Capabilities

- **Chunk-Invariant Streaming Parser**: Decodes UTF-8 byte streams (including BOM and multi-byte CJK identifiers/comments) across arbitrary chunk splits, including 1-byte boundaries.
- **SQL Lexical State Machine**: Handles `--` line comments, nested `/* ... */` block comments, single/double quoted strings with doubled escapes (`''`, `""`), `$tag$...$tag$` dollar-quoted bodies, and `;` statement boundaries without false splits.
- **Execution Plan FSM & Policy Shield**: Extracts metadata headers (`-- @plan_id=...`), classifies statements, resolves target tables, tracks transaction nesting, enforces table-level write permissions, DDL lock-risk ceilings, missing-`WHERE` mutation blocks, freeze windows, and policy-version validation.
- **Quarantine & Resynchronization**: Isolates unclosed comments/literals, truncated EOF statements, SQL injection patterns, and blocked high-risk writes without poisoning subsequent statements.
- **SQLite WAL Catalog**: Persists versioned table protection policies, optimistic-lock revisions, idempotent approved-statement commits, and per-ticket stream checkpoints.
- **Resumable Exactly-Once Upload**: A durable `ticket_chunks` ledger stores every confirmed shard's raw bytes, SHA-256, byte span, and cached receipt in the same atomic transaction as its approvals/quarantine entries and checkpoint advance. Retrying a committed `(ticket_id, seq)` — including concurrent retries — returns the same receipt without reprocessing (effects apply once). After a process restart the live UTF-8/lexer/FSM state is rebuilt by replaying the committed byte prefix, so a cut inside a half multi-byte character or an escaped/delimited sequence resumes with approvals identical to the whole-plan run. Per-ticket processing locks keep a long ticket from blocking short-ticket approvals (short-ticket P95 stays within the 50 ms budget under contention); the HTTP listen backlog is enlarged and HTTP/1.1 keep-alive is enabled to avoid accept-queue tail stalls.
- **Resume Reconciliation**: `GET /api/v1/tickets/<id>/statements` returns a `resume` manifest (`next_seq`, `next_byte_offset`, per-chunk hashes, `plan_sha256`); `POST /api/v1/tickets/<id>/reconcile` reconstructs the plan from the durable chunks and verifies the approved ledger matches the original text, order, indices, and byte spans.

## Quick Start

```bash
# Run unit tests
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v

# Run end-to-end demo
PYTHONPATH=src python3 -m ddl_guard_stream.cli demo

# Run performance & memory benchmark
PYTHONPATH=src python3 -m ddl_guard_stream.cli bench --chunks 1500

# Run adversarial SQL stream fuzzer & chunk-equivalence verifier
PYTHONPATH=src python3 -m ddl_guard_stream.cli fuzz --seed 42 --iterations 60

# Start HTTP API server
PYTHONPATH=src python3 -m ddl_guard_stream.cli serve --host 0.0.0.0 --port 8000
```

## Docker Deployment

```bash
docker compose up -d --build
curl -fsS http://127.0.0.1:18312/healthz
curl -fsS http://127.0.0.1:18312/routes
```

## HTTP API Routes

- `GET /healthz`: Liveness and catalog health check.
- `GET /routes`: Registered endpoint directory.
- `POST /api/v1/tickets`: Open a new change ticket stream bound to the active policy version.
- `POST /api/v1/tickets/<id>/chunks`: Feed raw or base64/UTF-8 SQL chunk bytes (with `seq` and optional `eof=true`). Sequence `seq` is the resumable offset: an already committed `seq` replays its cached receipt (`replayed=true`) and never duplicates effects; after restart, read `ticket.chunks_processed` / the `resume.next_seq` manifest and continue from that sequence.
- `GET /api/v1/tickets/<id>/statements`: Retrieve approved statements, blocked operations, ticket checkpoint state, and the durable `resume` manifest.
- `POST /api/v1/tickets/<id>/reconcile`: Replay the durable chunk bytes through the parser and reconcile them against the persisted approval ledger.
- `POST /api/v1/table-policies`: Publish a new versioned table-protection policy or toggle a freeze window using optimistic locking.
