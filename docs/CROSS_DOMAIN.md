# Cross-Domain & Cross-Log Communication in Chronolog

> **Core design principle:** Keep shared-genesis multi-domain logs for shared authority, instant revocation, and unified session/transport lifecycle—and run **every** verified cross-domain and cross-log data exchange over the **same** `state-tree` + `shown` + `exports` + `out` + Plonky3 BLAKE3 STARK proof substrate.

---

## 1. Shared-Genesis Multi-Domain Logs vs. Separate Chronologs

Every domain in a Chronolog already has its own state tree ([STATE_TREE.md](STATE_TREE.md)), ordering lane, finality policy ([SOVEREIGN_DOMAINS.md](SOVEREIGN_DOMAINS.md)), privacy label ([CRDT_CONTRACT.md](CRDT_CONTRACT.md)), checkpoint, and `DomainFoldEngine`. When should an application use multiple domains inside one log versus separate Chronologs?

| Dimension | Multiple Domains in One Log (Shared Genesis) | Separate Chronologs (`shown`) |
|---|---|---|
| **Authority & Revocation** | One atomic `authority` domain: device revocation, bans, role/quorum changes apply across all domains with **zero relay lag** and no `age` window. Per-target hierarchy (`page` → the topic that begins the domain → the topics below it) and page-wide `handle`/Unix `uid` work natively. | Independent authorities linked via groups that an audience of the other fills (`{ log, audience }`) ([SHOWN.md](SHOWN.md)): requires seat-showing joins, relay (`hearFrom` / `LogService.tell`), and an `age` window before stale rights expire. |
| **Membership Privacy** | **Coupled if any domain is public:** *"One public domain opens the rights of all the others"* ([AUTHORITY_MODEL.md §11.1](AUTHORITY_MODEL.md#111-the-rule)). Safe when *all* domains are private (`keys:team` + `keys:exec`), or when a public roster is acceptable. | **Fully isolated:** public and private logs have completely separate membership lists, geneses, and keys. |
| **Paranoid / Sealed Pages** | Required for outer-host / inner-member authority splits ([PROOFS_BY_DESIGN.md §5.5](PROOFS_BY_DESIGN.md#55-paranoid-pages-rights-from-the-domain-inside--plan-to-be-agreed-with-a1d0)). | Cannot express outer/inner split under one `LogId`. |
| **Signers & Headers** | Shared `signers` steps; sibling `shown` needs no foreign genesis/step walk and no `source/<name>` tracking topic. | Independent signer chains; every cross-log `shown` verifies foreign steps. |
| **Session & UX** | One `LogId`, one URL, one `LogApplicationSession`, one hibernating socket, one WebRTC peer/signal fabric, one recovery flow, one `LogReadView`. | Separate `LogId`s, entrances, recovery flows, sockets, and explicit `hearFrom()` wiring. |
| **Independent Ownership** | Not supported (one constitution). | Required for independent mutable owners ([OWNER_SPACES.md](OWNER_SPACES.md)). |

**Boundary rule:**
- **1 domain:** Same privacy group **and** same finality policy (`DomainFoldEngine` already parallelizes independent facts up to 32-way, supports `template/*` dynamic topics, batch programs, atomic multi-topic writes, and `applies`).
- **Multiple domains in 1 log:** Same owner/governance and shared membership visibility, but distinct finality/ordering lanes or private sub-circles.
- **Separate Chronologs:** Independent owners/recovery, or public content alongside a private membership roster that must stay hidden from the public.

---

## 2. Tier 1: Unified Write-Side Verified Communication

Tier 1 keeps 100% of Chronolog's invariants: `flowRulePermitsRead`, blind-host `LogService` parity, independent checkpoints (`OwnBase` + published checkpoints), parallel `DomainFoldEngine` scheduling, and independent finality lanes.

### 2.1 Sibling-Domain `shown` (`of: ['self', domain]`) & `write` / `submit` `refs`

- **Sibling reads:** An entry in domain B may show verified rows from a sibling domain A of the same log using `of: ['self', domainA]`. A domain's name is that of the topic it begins at, `/` for the root.
- **Zero `source/<name>` serialization:** Because sibling domains share the log's own `authority` and `signers`, `['self', domainA]` verifies the compact `['votes', ...]` word directly against the log's own signer list at `authorityPosition` without maintaining or writing a `source/<name>` topic (implemented in both `@chronolog/state-tree/shown` and Rust `rust/core/shown`). Concurrent entries referencing sibling domains therefore **never serialize** in `DomainFoldEngine`'s parallel scheduler.
- **Ergonomic `write(..., { refs })` / `submit({ refs })` & reducer helpers:**
  - Callers pass `refs: [{ domain, path, fields?, once?, zk? }]` on either `app.write()` or `app.submit()`. Setting `fields: '*'` automatically expands every scalar leaf of an object at `path` (up to `MAX_SHOWN_ROWS`) into one shared Merkle witness—eliminating the map-count footgun when proving objects.
  - Reducers read structured objects directly via `ctx.shownRow({ domain, prefix, taken? })` and verified ZK predicates via `ctx.shownZk({ domain?, verifier?, shape?, anchorPath? })`.

### 2.2 State-Tree `exports` ([STATE_TREE.md §5](STATE_TREE.md#5-what-a-page-author-or-an-agent-notices))

- Bindings declare `config.exports` (`from`/`by`, `from`/`groupBy`, `from`/`order`/`last`, `query` + `by`/`order`/`last`, `fields` projection, `layout: 'record64'` for 64-byte state-tree `K_record` leaves, and `layout: 'balance16'` for 16-byte fixed-width `u96 LE || 0[4]` balance leaves).
- **Unlocks SQLite and ordered maps:** SQLite topics (`chronolog/sql`) commit a single opaque `cas:sha256-...` hash; `query` exports project bounded query rows into `export/<topic>/<name>` in the state tree so individual rows can be proved via `shown` (both cross-domain and cross-log).
- **Privacy membrane:** In private domains, `fields` isolates exported fields from private columns and neighbour keys.
- **Zero hot-path drag:** Exports are materialized **only** when computing a state root (checkpoint / `show` / `stateBefore`), never on speculative folds. One that comes from a topic's own state (`from`) is cached by that state, so an unchanged topic costs nothing. A `query` runs for each root: it may read other topics and rights, which can have changed though its own topic has not. Empty `export` maps are omitted from the state tree.

### 2.3 Asynchronous Cross-Domain & Cross-Log Outbox (`out`) + Auto-Courier

- **Emission:** A reducer returns `outbox: [{ to: { logId?, domain, topic }, slot, payload, amount?, kind?, asset?, sender?, receiver?, ends? }]`, and a command of `defineReducer` returns it beside its `state`: `{ state, outbox }`. The fold derives `<id> = effectId(factId, updateIndex, slot)` and commits `{ head (64B K_record), entry, source, author, payload, ends }` under `out/<receiverKey>/<id>` in the domain's state tree (exact 64-byte `head` layout per [PROOFS_BY_DESIGN.md §3.3](PROOFS_BY_DESIGN.md#33-messages-between-logs--a11b-ecosystem-session)).
- **Delivery & guard:** Receiving topics declare `takesOutboxFrom` on their binding config (mirroring `takesFrom` for `applies`, each `<whose>:<domain>/<topic>`: `self` or a log's id, the domain's name, and the topic's whole name or `*`. `'self:team/team/billing'` is the topic `team/billing` in the domain `team`, `'self://orders'` the topic `orders` in the root, `'self:///*'` all of the root). A receiver handles the delivery in its own `reduce` (`tx.intent === 'applyOutbox'`, `tx.payload.items`): `defineReducer` takes only named commands and refuses it (`invalid_invocation`). Delivery is an ordinary `applyOutbox` entry carrying verified `shown` proofs of `out/<receiverKey>/<id>` (`taker: ['topic', targetTopic]`), `source`, and the 64-byte `head` `K_record`. The fold enforces:
  1. `parseOutboxReceiverKey(receiverKey)` matches `(this.domain, topic)` and `(self | this.logId)` (`OUTBOX_TARGET_MISMATCH`),
  2. `source` matches `takesOutboxFrom` (`OUTBOX_NOT_TAKEN`),
  3. 1-to-1 bijection between shown rows and `input.items` with `BLAKE3(CBOR(item.payload)) === head[0..31]` (`OUTBOX_PAYLOAD_MISMATCH`). An item holds `id` and `payload`, and may hold `source` and `entry`, which have to be the row's own (`OUTBOX_ITEM_MISMATCH`), so a program may go by all of an item, and
  4. at-most-once delivery via `once` (`shown:taken`).
- **Ack GC:** Showing the receiver's final `once` mark back via `ackOutbox` removes the delivered row from `out/<receiverKey>/<id>`, keeping `out` small (under 1,000 open rows for fast ZK proofs). Private sending domains strictly verify against salt-derived dual-blind `once` marks (never falling back to public `onceMark`). A row whose `ends` is past can be taken by nobody, so `ackOutbox` removes it without a mark. The courier delivers no such row and takes it out with the next change, whoever it was for.
- **Stampede-free auto-courier (`outbox-courier.ts`) & observability:**
  - **Zero idle cost:** `out` is absent from the state tree when empty; `hasPendingOutbox()` allocates nothing and schedules no timers when every domain's `out` map is empty.
  - **Intra-log (each session):** author-first immediate delivery (`onlyOwn: true`) once settled, deterministic `courierJitterMs` fallback for other dual-key members (cancelling if the `once` mark arrives first), batched up to `MAX_OUTBOX_DELIVER_BATCH` (16 rows × 3 paths = 48 ≤ `MAX_SHOWN_ROWS` 64) per entry, plus automatic lazy `ackOutbox` GC. Each entry is tried on the device first (`simulateCommand`), so none is written that the receiver would refuse: of a batch the rows that it takes go without the others, and a refused row rests (1 minute, doubling to 1 hour, or until the receiving topic runs another program). `app.status.outbox` (`{ pending, ackDue, lastError }`) says how it stands. No option or call of an application's changes when.
  - **Public → Public (`LogService.deliverPublicOutbox`):** primary `LogService` reads published public checkpoints via `@chronolog/state-tree` `stateParts` (zero QuickJS, zero private keys) and delivers pending public outbox rows automatically on `publishCheckpoint` (backup hosts back off by `OTHER_HOST_TELLS_MS`).
  - **Cross-log (`hearFrom`):** `appB.hearFrom(appA)` automatically runs the same `deliverPendingOutbox(appA, { to: appB })` and `ackDeliveredOutbox(appA, { to: appB })` alongside authority seat/release propagation.

---

## 3. Tier 2: Cross-Domain Read-Only `query()` & `view.sqlJoin()`

- **Cross-domain `query()` (`ctx.domain(name)`):** `query()` never mutates state roots or affects consensus. When a log has multiple domains, `query()` invocations receive `ctx.domain(name)` exposing `{ topic(t), query(t, input) }` strictly governed by `flowRulePermitsRead(readerLabel, targetLabel)`:
  - `public` → `public`: allowed.
  - `private(G)` → `public` or `private(G)`: allowed.
  - `public` → `private(*)` and `private(G1)` → `private(G2)`: refused (`DOMAIN_READ_FORBIDDEN`), never faulting in private CAS nodes (blind-host safe).
  - `reduce()` never receives `ctx.domain`—write-path isolation remains strict.
- **Read-only cross-domain SQLite joins (`app.sqlJoin` / `LogReadView.sqlJoin`):** For applications holding keys to multiple SQLite-backed domains (e.g. a dashboard joining `orders` with `team/billing`), `app.sqlJoin({ ord: 'orders', bill: 'team/billing' }, 'SELECT ... FROM ord.items JOIN bill.invoices ...', params)` (or `view.sqlJoin(...)` inside a pinned `readView` / `createLiveView`) mounts each domain's committed SQLite snapshot into an ephemeral read-only `sqlite-cas.wasm` instance backed by a per-session LRU `SqlJoinCache` keyed on sorted `(alias, domain, topic, dbRoot)` tuples (`app.sqlJoinCacheStats()`). Runs identically on Node, Browsers, and Cloudflare Workers with zero write-path coupling.

---

## 4. Cross-Domain & Cross-Log Proofs (Open & ZK)

Agreement ("signers committed root $R$") always stays **outside** ZK (ML-DSA-65 signatures checked once per root and cached). Statements *under* root $R$ use either:
- **Open Merkle witnesses (`proof: Uint8Array`):** ~0.01 ms verify, 0.7–1.3 KB, blinded salts in private domains.
- **Zero-Knowledge Plonky3 BLAKE3 STARKs (`proof: ['zk', verifierName, statement, starkBytes, anchorPath, anchorWitness, anchorSalt]`):** verified via the log's `proof` registry (`zk-shown`, pinned to `zk-seat.wasm`, lazily loaded only when used; parity in both `@chronolog/state-tree/shown` and Rust `rust/core/shown`).
  - Supports all six compiled shapes in `@chronolog/zk-seat`:
    - **List-backed 64-byte `K_record` shapes:** `Seat` (`kind=0`, `proveSeat`), `Message` (`kind=1`, `proveMessage` over private blinded 64B `encodeMessageHead` lists), `Total` (`kind=2`, `proveTotal` over 64B `encodeTotalEntry` running-total lists), and `Lasting` (`kind=3`, `proveSeat({ mode: 'lasting' })`), backed by `extractRecordListWitness` / `extractAnchorSalt`.
    - **Padded map-path shapes (`Kind::Map` anchor, zero list export needed):** `MapMessage` (`kind=4`, `proveMapMessage` directly over private `out/<receiver>` maps via `extractMapMessageWitness`, hiding both `<id>` and its map depth up to 52 levels while verifying `head` inside the 6-key row map) and `Balance` (`kind=5`, `proveBalance` directly over private 17-byte fixed-width `layout: 'balance16'` / `encodeBalanceValue(amount)` balance maps via `extractMapPathWitness`, proving `balance >= leastBalance` over $\mathbb{Z}$ up to 55 map levels).
  - **Dual-blind nullifier unity for private `out/<receiver>/<id>` ([PROOFS_BY_DESIGN.md §3.3](PROOFS_BY_DESIGN.md#33-messages-between-logs--a11b-ecosystem-session)):** Both open `shown` delivery (`applyOutbox`) and hidden ZK `Shape::MapMessage` claims derive the identical `once` mark `BLAKE3_KEYED(K_TAG, rowSalt || outboxPurposeContext(taker, [log, domain], ['out', receiver]))` stored under `ever/...`, so a private outbox row can never be double-spent across open and ZK channels—and `ackOutbox` GC prunes rows consumed through either path.
  - Ergonomic session builders: `app.proveBalanceRef({ domain, path, key, least, purpose })` and `app.proveOutboxRef({ domain, receiver, rowId, taker, leastAmount, kind, to, purpose })` return ready-to-pass `LogRef`s for `app.write(..., { refs })` / `app.submit({ refs })`; low-level `app.showZk(domain, { anchorPath, statement, stark, verifier?, taker? })` remains available for `Seat` / `Total` / custom verifiers.
  - A statement about a time (all but `Total` and `Balance`) counts up to 10 minutes after its `validAtMinute`, by the entry's date (`shown:old`). `Total` and `Balance` have no mark, so a row of theirs can't be taken: `once` with them is refused (`shown:form`).
  - A program can ask for a seasoned seat, so that nobody votes twice by renewing a secret or joining late: `ctx.shownZk(...)` has `secretBeforeMinute` and `memberSinceMaxMinute` (`secret_before_minute` and `member_since_max_minute` in Rust) from the statement of a `Seat` or `Lasting`. For seats from before the minute `T`, refuse the entry unless the `shape` is one of these two and neither number is greater than `T`. Where the prover wasn't asked it is `4294967295`, which such a check refuses. In other shapes both are 0 and say nothing.
  - Extracts the 32-byte nullifier `mark` into `once` (`shown:taken` on replay) and never persists ~330 KB raw STARK bytes in domain state.
