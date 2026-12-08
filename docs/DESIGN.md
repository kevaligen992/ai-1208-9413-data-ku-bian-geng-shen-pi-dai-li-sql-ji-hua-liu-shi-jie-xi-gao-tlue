# Technical Specification

## Stream Framing and Lexical Guarantees

- **UTF-8 Continuity**: Multi-byte UTF-8 sequences (2, 3, or 4 bytes) and leading UTF-8 BOM (`0xEF 0xBB 0xBF`) split across chunk boundaries are buffered in `utf_stitch` until complete. Invalid byte sequences are replaced cleanly and recorded as diagnostic events without aborting the stream.
- **Statement Termination**: Only top-level `;` tokens outside line comments, nested block comments, single/double quoted literals, and dollar-quoted blocks terminate a SQL statement.
- **Nested Block Comments**: `sql_scanner` maintains an integer nesting depth for `/* ... */` blocks. A nested `/*` increments depth and `*/` decrements depth; code scanning resumes only when depth reaches zero.
- **Dollar-Quoted Bodies**: Supports both anonymous `$$...$$` and tagged `$tag$...$tag$` delimiters. Delimiters split across chunks are buffered using bounded lookahead.

## Safety and Policy Rules

- **Lock Risk Scoring**:
  - `SELECT`, `BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`: `0`
  - `INSERT`: `15`
  - `UPDATE` (with `WHERE`): `25`; `UPDATE` (without `WHERE`): `85`
  - `DELETE` (with `WHERE`): `30`; `DELETE` (without `WHERE`): `90`
  - `CREATE`: `35`
  - `ALTER`: `70`
  - `TRUNCATE`: `95`
  - `DROP`: `100`
- **Protected Tables**: Each protected table specifies `allowed_ops` and `max_lock_risk`. Operations outside `allowed_ops` or exceeding `max_lock_risk` are blocked.
- **Early-Emit vs Full-Statement Buffering**: Read-only `SELECT` statements may emit early only when configured and free of suspicious tokens; all mutations (`INSERT`, `UPDATE`, `DELETE`, `ALTER`, `DROP`, `TRUNCATE`) require full-statement buffering until `;` so trailing clauses (such as `WHERE` or subqueries) are verified completely before release.
- **Freeze Window**: When `freeze_window_active` is enabled on the catalog policy, all mutating statements are blocked regardless of table allowance.

## Persistence and Idempotency

- SQLite runs with `PRAGMA journal_mode=WAL` and `PRAGMA synchronous=NORMAL`.
- Policy updates require `expected_revision` matching the persisted revision; mismatches raise a typed conflict error.
- Approved statements are persisted with an idempotency key `(ticket_id, stmt_index, stmt_sha256)`. Replaying the same approved statement returns the existing commit receipt without duplicating rows.

## HTTP Contracts

- `POST /api/v1/tickets`: JSON body `{"ticket_id": "...", "environment": "production", "plan_id": "..."}` -> `201 Created`.
- `POST /api/v1/tickets/<id>/chunks`: JSON body `{"chunk": "...", "encoding": "utf-8"|"base64", "seq": 0, "eof": false}` -> `200 OK`.
- `GET /api/v1/tickets/<id>/statements`: Returns approved statements, quarantined operations, and ticket checkpoint metadata -> `200 OK`.
- `POST /api/v1/table-policies`: JSON body with `expected_revision`, `freeze_window_active`, `max_lock_risk_score`, `protected_tables` -> `200 OK` (or `409 Conflict` on stale revision).
