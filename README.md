> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# ddl_guard_stream

Incremental SQL execution plan stream parser and high-risk table write guard for production database change approval proxies. Built strictly with the Python 3.11 standard library.

## Capabilities

- **Chunk-Invariant Streaming Parser**: Decodes UTF-8 byte streams (including BOM and multi-byte CJK identifiers/comments) across arbitrary chunk splits, including 1-byte boundaries.
- **SQL Lexical State Machine**: Handles `--` line comments, nested `/* ... */` block comments, single/double quoted strings with doubled escapes (`''`, `""`), `$tag$...$tag$` dollar-quoted bodies, and `;` statement boundaries without false splits.
- **Execution Plan FSM & Policy Shield**: Extracts metadata headers (`-- @plan_id=...`), classifies statements, resolves target tables, tracks transaction nesting, enforces table-level write permissions, DDL lock-risk ceilings, missing-`WHERE` mutation blocks, freeze windows, and policy-version validation.
- **Quarantine & Resynchronization**: Isolates unclosed comments/literals, truncated EOF statements, SQL injection patterns, and blocked high-risk writes without poisoning subsequent statements.
- **SQLite WAL Catalog**: Persists versioned table protection policies, optimistic-lock revisions, idempotent approved-statement commits, and per-ticket stream checkpoints.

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
- `POST /api/v1/tickets/<id>/chunks`: Feed raw or base64/UTF-8 SQL chunk bytes (with optional `eof=true`).
- `GET /api/v1/tickets/<id>/statements`: Retrieve approved statements, blocked operations, and ticket checkpoint state.
- `POST /api/v1/table-policies`: Publish a new versioned table-protection policy or toggle a freeze window using optimistic locking.
