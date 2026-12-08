# `chronolog-db`

Deterministic stock SQLite with FTS5 and `sqlite-vec`, compiled to a static `sqlite-cas.wasm` (about 1.35 MB, digest in `wasm/manifest.json`) over a 4 KiB Merkle-paged `ContentAddressedStore` VFS.

## Highlights

- **Content-addressed database roots:** every `db.commit()` flushes only the modified 4 KiB pages into CAS (64-way fanout) and returns one 32-byte `dbRoot`. Rollback and suffix replay are pointer swaps. `diffMerklePageRoots` (`@chronolog/records`) compares two roots page by page, and `cas.createOverlay()` backs scratch branches.
- **Deterministic profile:**
  - `random()` and `randomblob()` are disabled.
  - `xCurrentTime` and `localtime` resolve to the signed operation's UTC `op_time()`.
  - `changes()` and `last_insert_rowid()` reset on every `openDb()`.
- **Introspection bound by the kernel:** scalar functions `actor()`, `op_id()`, `operation_id()`, `op_time()`, `tx_visibility()`, `chronolog_can(capability[, actor])`, `chronolog_topic(name)`, `chronolog_topic_last_op(name)`, `chronolog_op(op_id)`, `chronolog_author_last_op([author])` and `chronolog_topic_query(topic[, input_json])`, plus three eponymous read-only virtual tables:
  - `chronolog_tx(op_id, author, author_timestamp_ms, operation_id, visibility)`: the current transaction;
  - `chronolog_topics`: cross-topic reducer state;
  - `chronolog_history(seq, op_id, author, operation_id, author_timestamp_ms, visibility, outcome, rejection_code)`: local top-level query diagnostics; empty in reducers, assumption queries and nested queries.
  The `chronolog_*` namespace is reserved against user DDL and DML.
- **State-only guards:** `chronolog_op`, `chronolog_topic_last_op` and `chronolog_author_last_op` read the invocation's explicit execution-state CAS roots. They need no signed history stream. Lookups hydrate only the requested shared-map path; missing nodes suspend execution instead of appearing as SQL `NULL`. Reading `chronolog_topics.topic` does not load its revision column. Row revisions such as `_last_op_id`, audit tables and conflict rows remain ordinary application database state.
- **Fuel:** a progress handler charges the caller's shared `FuelMeter` one unit per 1,000 VDBE opcodes and per 32 KiB of page I/O, so SQL work is bounded by the same deterministic budget as the reducer that runs it.
- **Authorizer and `chronolog/rls`:** `mode: 'admin' | 'user' | 'readonly'` with optional `ddl` allowlists (`createTable`, `alterTable`, `dropTable`, `indexOn`, `createView`, `dropView`), `PRAGMA recursive_triggers = ON`, and `db.validateExpr()` for Postgres-style write RLS triggers.
- **Cloudflare Workers:** pass a pre-compiled `WebAssembly.Module` with `createSqliteCasDriver({ wasmModule })` to avoid runtime compilation.

Inside reducers the driver is reached through `chronolog:sqlite` (`openDb`) or the `chronolog/sql` standard module. Rebuild the WASM with `pnpm build:sqlite-cas`.
