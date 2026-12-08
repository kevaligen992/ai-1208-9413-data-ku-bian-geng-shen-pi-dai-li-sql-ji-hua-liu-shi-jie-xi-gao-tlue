# Design Overview

## Architecture

`ddl_guard_stream` decomposes production SQL change approval into eight physically separated domain modules wired in a strict directed acyclic graph:

1. `plan_stream`: Bounded per-ticket byte intake queues, sequence checks, chunk size enforcement, and backpressure telemetry.
2. `utf_stitch`: Incremental UTF-8 and BOM decoder tracking exact byte and Unicode codepoint offsets across split multi-byte characters.
3. `sql_scanner`: Incremental SQL lexer handling `--` line comments, nested `/* */` block comments, single/double quoted literals with doubled escape pairs, dollar-quoted bodies (`$$...$$` and `$tag$...$tag$`), and `;` terminators.
4. `change_fsm`: Execution-plan state machine parsing metadata headers (`-- @plan_id=...`, `-- @env=...`, `-- @policy_version=...`), classifying statements, extracting target tables, detecting `WHERE` clauses, and tracking `BEGIN`/`COMMIT`/`ROLLBACK` nesting depth.
5. `table_shield`: Buffering and evaluation policy deciding early-emit eligibility versus full-statement buffering, enforcing table write permissions, DDL lock-risk ceilings, missing-`WHERE` mutation blocks, freeze windows, and policy version alignment.
6. `blocked_ops`: Quarantine and resynchronization engine capturing unclosed lexical states, truncated EOF statements, SQL injection patterns, and rejected high-risk writes while keeping subsequent statements isolated.
7. `dba_catalog`: SQLite WAL catalog storing active table-protection policies, monotonic policy versions, optimistic-lock revisions, idempotent approved-statement commits, and ticket checkpoints.
8. `replay_suite`: Chunk-equivalence verifier (1-byte, random-cut, and whole-plan), throughput/P95/`tracemalloc` benchmark runner, and adversarial SQL stream fuzzer.

## Dependency DAG

```text
plan_stream    utf_stitch    dba_catalog
                    |             |
               sql_scanner        |
                    |             |
                change_fsm <------+
                    |             |
               table_shield <-----+
                    |             |
               blocked_ops <------+
                    |
               replay_suite
```

## Cross-Module Policy Version Propagation

1. `dba_catalog` owns the authoritative `PolicySnapshot` (`policy_version`, `revision`, `freeze_window_active`, `max_lock_risk_score`, `protected_tables`).
2. When a ticket is opened or receives chunks, `change_fsm` tags each parsed statement with the ticket's bound policy version and ticket revision.
3. `table_shield` evaluates each statement against the current `PolicySnapshot`. If a policy update or freeze window activates mid-stream, statements evaluated against stale versions or frozen windows are flagged with `ERR_STALE_POLICY_VERSION` or `ERR_FREEZE_WINDOW_ACTIVE`.
4. `blocked_ops` records quarantine entries for denied statements, and `dba_catalog` rejects stale-version or conflicting-revision commits via atomic SQLite transactions.
