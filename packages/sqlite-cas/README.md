# `chronolog-db`

Deterministic stock SQLite with FTS5 and `sqlite-vec`, compiled to a static `sqlite-cas.wasm` (about 1.33 MB, digest in `wasm/manifest.json`) over a 4 KiB Merkle-paged `ContentAddressedStore` VFS.

## Highlights

- **Content-addressed database roots:** every `db.commit()` flushes only the modified 4 KiB pages into CAS (64-way fanout) and returns one 32-byte `dbRoot`. Rollback and suffix replay are pointer swaps. `diffMerklePageRoots` (`@chronolog/records`) compares two roots page by page, and `cas.createOverlay()` backs scratch branches.
- **Deterministic profile:**
  - `random()` and `randomblob()` are disabled.
  - `xCurrentTime` and `localtime` resolve to the signed operation's UTC `op_time()`.
  - `changes()` and `last_insert_rowid()` reset on every `openDb()`.
- **Introspection bound by the kernel:** scalar functions `actor()`, `op_id()`, `operation_id()`, `op_time()`, `tx_visibility()`, `chronolog_can(word[, who[, at]])`, `chronolog_via_head(word[, who[, at]])`, `chronolog_in_circle(id[, who])`, `chronolog_topic(name)`, `chronolog_topic_last_op(name)`, `chronolog_author_last_op([author])` and `chronolog_topic_query(topic[, input_json])`, plus two eponymous read-only virtual tables:
  - `chronolog_tx(op_id, author, author_timestamp_ms, operation_id, visibility, fact_id)`: the current transaction. `fact_id` is the id the fold's last-write lookups (`chronolog_topic_last_op`, `chronolog_author_last_op`) name the write by once it is accepted: a page log's `tx.factId` (shared by every part of a multi-part write), or the operation id (`op_id`) when the caller passes no fact id;
  - `chronolog_topics`: cross-topic reducer state.
  `chronolog_can` and `chronolog_in_circle` answer as `ctx.can` and `ctx.inCircle` do: `who` is a principal id, absent or NULL the actor; `at` is a place as in `ctx.can`, absent or NULL the topic that runs. A `who` or `at` that is no text gets 0. `chronolog_via_head`, asked the same way, is the `head` that `ctx.via` tells, and NULL where there is no right or nobody lent it.
  `actor()` and `author` are the id of the writer's key (64 hex digits, `tx.author` in a reducer), never the key itself.
  The `chronolog_*` namespace is reserved against user DDL and DML.
- **Last writes:** `chronolog_topic_last_op` and `chronolog_author_last_op` answer from the heads the fold keeps, as `ctx.topicLastOpId` and `ctx.authorLastOpId` do. Reading `chronolog_topics.topic` does not load its revision column. Row revisions such as `_last_op_id`, audit tables and conflict rows are ordinary application data.
- **Fuel:** a progress handler charges the caller's shared `FuelMeter` one unit per 1,000 VDBE opcodes and per 32 KiB of page I/O, so SQL work is bounded by the same deterministic budget as the reducer that runs it.
- **Authorizer and `chronolog/rls`:** `mode: 'admin' | 'user' | 'readonly'` with optional `ddl` allowlists (`createTable`, `alterTable`, `dropTable`, `indexOn`, `createView`, `dropView`), `PRAGMA recursive_triggers = ON`, and `db.validateExpr()` for Postgres-style write RLS triggers.
- **Cloudflare Workers:** pass a pre-compiled `WebAssembly.Module` with `createSqliteCasDriver({ wasmModule })` to avoid runtime compilation. Sessions load the driver lazily through a `BuiltinRuntime` provider (`sqliteProvider({ module })` from `@chronolog/peer-session`), so a page or log that uses no SQL never loads it (docs/PERFORMANCE.md, "Lazy builtins").

Inside reducers the driver is reached through `chronolog:sqlite` (`openDb`) or the `chronolog/sql` standard module.

## Reproducible build and pinned toolchain

`sqlite-cas.wasm` is a Tier 1 WASM module: logs pin its hash (`DEFAULT_RUNTIME_MANIFEST` builtin `chronolog:sqlite`, `SQLITE_CAS_BUILTIN_ID`), so anyone must be able to rebuild the same bytes from source.

- **Toolchain:** Emscripten 4.0.16 (emscripten-releases commit `e68ea3dc5ca3eda4e2bba62359b033074e506925`), pinned in `tools/lib/emscripten-toolchain.ts`. `node tools/install-emscripten.ts [<absolute-cache-dir>]` fetches the official Linux x86_64 release archive, checks its SHA-256 (`c1ad0e92…7561`) before extracting it, and installs it under `$CHRONOLOG_EMSCRIPTEN_CACHE` (default `~/.cache/chronolog/emscripten`). No emsdk checkout, `latest` alias or global default is used. Other hosts are refused: their compilers are not qualified to produce the pinned bytes. The build uses the release's prebuilt sysroot with a frozen cache. 4.0.16 is the release that built the binary pinned before this pin existed, which it reproduces byte for byte.
- **Sources:** `c/chronolog_sqlite_cas.c` plus the vendored `vendor/` files, each pinned by SHA-256 in `tools/build-sqlite-cas.ts` (the build refuses any other bytes). `sqlite3.c` (FTS5, JSON1 and R*Tree included) is the SQLite 3.54.1 amalgamation regenerated with the `UPDATE/DELETE … LIMIT` parser. It differs from the release amalgamation only in `SQLITE_UDL_CAPABLE_PARSER` and inside `parse.c`. `sqlite-vec.c` is sqlite-vec v0.1.9 with local patches. `wasm/manifest.json` records the upstream archives and their digests.
- **Determinism:** the build copies the sources into a fresh temporary directory and compiles them by relative path, in a fixed link order. It maps that directory and the toolchain to fixed prefixes (`-ffile-prefix-map`, which implies `-fdebug-prefix-map` and `-fmacro-prefix-map`). It runs emcc in a scrubbed environment (no `EMCC_CFLAGS`, `EM_*` or `CC` from the caller) with `SOURCE_DATE_EPOCH=0`, `LC_ALL=C` and `TZ=UTC`, and it fails if the build directory appears in the output. The bytes do not depend on where the checkout or the cache sits.
- **No ambient host access:** the module imports only the Chronolog host functions `c/chronolog_sqlite_cas.c` declares (`js_cas_*`, `js_chronolog_*`, `js_ddl_authorize`, `js_progress`) and Emscripten's `emscripten_resize_heap`, which only grows the module's own memory. It imports no clock, randomness, environment, file system or syscall:
  - SQLite is built with `SQLITE_OS_OTHER`, so `os_unix.c` (syscalls, the host clock, `getenv`) is left out and the CAS VFS is the only VFS (`sqlite3_os_init`). Its `xCurrentTime`/`xCurrentTimeInt64` answer the operation's `op_time()` and its `xRandomness` is zero.
  - `-sFILESYSTEM=0` leaves out Emscripten's JavaScript file system and stdio.
  - `gmtime`/`localtime` are computed in C (Emscripten's are JavaScript imports), and `localtime` is UTC. There is no `tzset` and no environment.
  - A failed assert traps inside the module.

  `ALLOWED_IMPORTS` in `tools/build-sqlite-cas.ts` is the list: the build, `--check` and `--verify` parse the wasm's import section and fail on anything else, and `wasm/manifest.json` records the imports.
- **Commands:**
  - `pnpm build:sqlite-cas` rebuilds the module. It writes `wasm/sqlite-cas.{wasm,mjs}` and `wasm/manifest.json` (toolchain, source hashes, a digest over sources, flags and toolchain, and the output hashes) and updates both builtin-id pins.
  - `pnpm build:sqlite-cas --verify` rebuilds from source and fails unless the bytes match the committed ones. CI's `sqlite-cas.wasm reproducible build` workflow runs it.
  - `pnpm check:sqlite-cas` (part of `pnpm check:commit`) builds nothing. It fails when a source, flag or the toolchain changed since the manifest, when the committed wasm or glue do not match the manifest, or when a pin is stale.

Changing the toolchain, a flag or a source changes the builtin id that new logs pin, so a toolchain upgrade is a deliberate change with its own CHANGELOG entry.
