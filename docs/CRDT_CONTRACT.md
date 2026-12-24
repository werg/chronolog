# Chronolog Interpretation and State Contract

## 1. Core Model: Exact Input Cut and Pinned Programs

A log is identified by `logId`, the hash over the parts of its genesis (`genesisLogId`, [the signed entry](ENTRY_FORMAT.md) section 2), so no genesis field can be swapped under the same id. A fork of a domain (`LogSession.fork`) is described in [forking a page log](FORKS.md).

A fold commits an exact set of retained original signed entries and the pinned reducer programs bound to its topics; application code receives immutable context through `ctx` (`ctx.topic()`, `ctx.query()`). A domain folds its facts in canonical order, `(authorTime, factId)` ascending, so peers, hosts, relays and transport receipts cannot change the result; a late earlier fact triggers deterministic replay of the affected suffix, and physical caches and arrival order do not change it. Original signed entries have no `parents` hash-links. Kernel signature, ownership, visibility and transactional boundaries stay mandatory for every program.

An authoring device stamps each op (unless its caller passes `authorTimestampMs`) after the newest of: its own previous op, the entries of the domain it holds, what the signers have closed, and the authority entries it holds. A fresh write therefore follows the known admission or grant it relies on, even when the admitting device's clock ran ahead. Materialization preserves every original signed fact and command identity. A later authority change can alter outcomes; it never creates, retimestamps, or resubmits an authored command. A rejected write that precedes its admission remains rejected and inspectable. After reviewing that result, the caller may explicitly submit a new intent with a new operation ID; this fresh submission uses the current authoring floor.

### One owner and one executable application definition

Each log provides one atomic application owner, identified as `application`. On a page log its reducer topics are grouped into domains. A fact belongs to one domain: it updates only that domain's topics, atomically (any other topic is `UNKNOWN_TOPIC_IN_DOMAIN`), and reads only them. At most one domain is marked default (`DOMAIN_RECORD_INVALID` otherwise): it takes writes that name no domain. Each domain has its own content label (public or one key group), folds in authored order `(authorTime, factId)` and has its own finality policy, so one domain can become final while another keeps accepting offline edits ([finality](FINALITY.md), [sovereign domains](SOVEREIGN_DOMAINS.md)). Separate logs provide independent mutable owners. See [independent owners](OWNER_SPACES.md).

Application programs expose named commands and queries with executable input schemas. Signed command input is `{ command, arguments }`; query input is `{ query, arguments }`. `defineReducer` and the standard `componentProgram` adapter validate this contract inside the pinned VM. Standard program exports use that ABI, while explicitly named `*Component` exports provide reusable internal logic. Host bindings compile the same declarative schemas and never supply a second implementation of application rules. Unknown names, malformed schemas and undeclared object fields fail explicitly. A diagnostic null query may inspect component state where the program permits it.

Every application and control invocation receives the same immutable signed transaction metadata, including `tx.updates`; component reduction also receives its zero-based `tx.updateIndex`. On a page log `tx.opId` is the id of this one command. The fold makes it from the author, their request and what the entry asks for ([entry format, section 3](ENTRY_FORMAT.md)), so nobody can write another's. Two commands of one write have two, and it stays when a late write is signed again. Use it to name what a command makes. `tx.operationId` is the name the author gave the request, which anybody can choose. `tx.factId` is the id of the signed entry, shared by every part of a multi-part write, and the only thing to compare for "made by this very write"; what another topic made comes by `applies`, with `tx.from`: the fold's last writes (`ctx.topicLastOpId`, `ctx.authorLastOpId`, SQL `chronolog_topic_last_op`, `chronolog_author_last_op`) name facts, so a program compares them with `tx.factId`, or in SQL with `chronolog_tx.fact_id`. Inside a write they give the state before it. A component observes the working state produced by earlier updates in that transaction through `ctx.topic` and `ctx.query`; it can require a particular reviewed update and validate its exact payload before acting. Rejection rolls back all component writes and new effect intentions from that operation.

### Requests, outcomes and effect intentions

`ctx.effectId(slot)` gives command code a stable id for what it sets off: a hash of the entry's id, the command's place in the entry and
the slot. A slot is a text of 1 to 128 characters; any other one rejects the write. A query has no entry, so it can't ask for one.

A retry is an entry of its own with the same request. What may happen only once needs `once` with an end, which the domain counts
once ([the signed format](ENTRY_FORMAT.md#3-one-id-one-signature)). Replay never signs a write anew.

A rejected operation produces no application writes or new effects.

An effect's id stays the same after retries of its delivery and lost acknowledgments, since it comes from the entry. An external destination
still needs its own idempotency or reconciliation contract for irreversible effects. An app that calls out by itself
uses the request's id with its `ends` against doubles (`once`): a write signed anew has another entry and other effect ids.

### Signatures

Every application signature (operations, records, attestations, checkpoints, hidden authors' tags,
signals and reducer checks) uses **ML-DSA-65**, accepted by one FIPS 204 external verification
rule in `@chronolog/protocol`: `verifyMLDSA65Sync` and its async wrapper `verifyMLDSA65`.
Public keys must be exactly 1,952 bytes and signatures exactly 3,309 bytes. The fixed FIPS context
is `chronolog/ML-DSA-65/v1`; each record additionally signs its existing purpose/domain and
canonical payload. No algorithm negotiation or classical signature acceptance exists.

A check has two answers, and both are the same on every device. If this device could not carry it out (no memory for the
module, no stack left), there is none: `HostFaultError`. Whoever records an outcome or refuses something for good lets it
through (`throwHostFault`), and the same check is made again later. A signature on which the module traps is refused, once a
fresh instance has trapped on it too, so nobody can stop a device with one.

Signing is hedged with fresh secure randomness. Persisted operations and retries retain their
original signed bytes; operation IDs still hash their canonical core, and replay verifies the
same immutable facts. Keys serialize as 32-byte private generation seeds; opaque in-memory key
handles own copies of the seed and expanded key. `destroySigningPrivateKey` erases those copies.
Results are deterministic and cached under a fixed-size digest of key, signature and message.
Native OpenSSL differential tests cross-check both signing directions, exact seed derivation,
context separation and rejection. See [the post-quantum design](POST_QUANTUM_CRYPTOGRAPHY.md).

## 2. Public and Private Labels

A page log's domains are `public` or private: a private domain's label names its key group, and
its facts travel as `EncryptedFactEnvelope`s sealed under the group's epoch key. The flow rule
(`flowRulePermitsRead` in `@chronolog/kernel`) lets a fold in label `L` read only `public` and `L`,
so a group's state never depends on the keys of another group, and every replica holding a
label's keys folds that label to the same state.

The service is an ordinary participant holding only the `public` label (`LogService.heldLabels`).
It folds public domains as every replica does, and stores, orders and serves private domains'
envelopes without opening them. There is no separate blind-host mode or control-topic replay.

**Guarantee:** a replica holding the `public` label and the same public facts as a full replica
derives the same public fold, authority and bindings. Public evidence never finalizes or reads a
private domain's facts.

## 3. Hash-Pinned Packages, Scoped Import Maps & Pure WASM

A topic's binding (`bindTopic`, a fact of the authority domain) names its program:
- `module`: an import alias or a `cas:sha256-<64-hex>` reference, with an optional `exportName` and `config`.
- `imports`: map of bare module specifiers to `cas:sha256-<64-hex>` hashes in CAS (either single-file leaf modules or `chronolog-pkg/v1` Merkle-DAG packages).

The JS engine and the Chronolog host semantics are pinned (`quickjs-ng@0.32.0-chronolog.4`), as are the builtins (`chronolog:crypto`, `chronolog:cas`, `chronolog:sqlite`, `chronolog:wasm`). Runtime semantics are never inferred from an outer package version.

Execution invariants:
- Fresh `QuickJSContext` per `reduce()`, `query()`, `describe()` and `derive()` invocation with deep-frozen inputs (`state`, `tx`, `ctx.config`, `ctx.topic()` and `ctx.query()` results). `ctx.logId` is the log ID for log-bound calls and `null` for standalone derivations. Nested topic queries run against the invocation's visible working state, including earlier updates of the same transaction.
- Reducer decisions depend on explicit state and operation input. No callback can consult a hidden historical index: `ctx.topicLastOpId`, `ctx.authorLastOpId` and `ctx.authorLastOpTime` answer from the heads the fold keeps in its state, and SQL and signed assumptions ask the same heads. Nested queries see only the visible state. A state that is still in storage ends the attempt; it is loaded and the call runs again.
- JSON crosses the VM boundary as *views* (`packages/materializer/src/vm-json-bridge.ts`): a large container is a frozen Proxy filled by one host call on first touch, and an object view answers single-key reads (`get`, `in`, `hasOwnProperty`) one key at a time, so an invocation pays for what it reads. A view behaves as deep-frozen plain data (keys, order, values, `Array.isArray`, `Object.isFrozen`), with one difference: a key read on an object view before any whole-object operation reports `configurable: true`. Results leave through the same bridge: a view the reducer returns (or embeds) crosses as a reference and the host reuses its own object, so a new state shares every untouched subtree and only new containers cross, are validated, and are hashed. Outputs are validated as before (plain data, finite numbers, no `undefined` array elements, `normalizeJsonValue` depth 32 and 1,000,000 values, counting referenced subtrees). View ids are per occurrence, so whether host state shares subtrees or holds equal copies never changes what a reducer sees or is charged.
- Fuel counts QuickJS interrupt ticks, host bridge calls and bytes, metered WASM instructions, SQLite steps and page reads, and the JSON transfer meter: every byte of a view fill or result export plus 64 bytes per container crossing the boundary, at 32 KiB per fuel unit.
- Non-deterministic globals (`Date`, `performance`, `Math.random`, `Intl`, `WeakRef`, `FinalizationRegistry`) are stripped in the determinism prelude (while preserving `BigInt`), and deterministic fuel metering (`limits.maxFuel`) rejects runaway loops uniformly as `vm:fuel_exhausted`.
- A key named `__proto__` is data like any other. The prelude removes the accessor of that name from `Object.prototype`, so `copy[key] = value` and `Object.assign` set it as the copy's own field. Use `Object.getPrototypeOf` for a prototype; `{ __proto__: base }` still sets one.
- **Fuel budget.** There is ONE budget per fact part (`reduce`, `describe`), shared by its nested `ctx.query()` calls, host bridges, SQLite and WASM; there are no per-call or per-query caps. A page log takes it from the fact's domain: its `DomainRecord.factFuel` (default `DEFAULT_FACT_FUEL` = 1,000,000, at most `MAX_FACT_FUEL` = 100,000,000), set per domain in `createLog({ domains })`. The fold caps it at the cost schedule's per-fact ceiling and caps a fact's parts together at its per-fact ceiling (`FACT_FUEL_EXCEEDED`); a command may lower its own budget with `fuel`.
- **Choosing budgets.** Fuel is a per-fact ceiling every replica pays. It accounts for the pinned program and host work; it is not a wall-clock duration guarantee. Measure the actual workload before raising a domain's `factFuel`; reads (`query`) have their own budget (`queryFuel`).

  A call runs synchronously on the replica's kernel thread (the browser owner Worker, the Node agent's event loop) and does not yield inside the call, so while one runs that replica answers no queries, syncs nothing and fires no timers; the kernel yields only between operations. Logs whose writers are not trusted to spend replicas' CPU (open-write or `openAdmission` logs, public pages anyone can append to) and logs replicated on constrained devices should set a lower `maxFuel` (for example 20,000, after measuring their pinned workload) or meter their application bindings with `{ mode: 'metered', max }`.
- **Unmetered invocations, the watchdog and quarantine.** An unmetered invocation keeps the deterministic memory limit and stack budget and has no fuel limit; a LOCAL wall-clock watchdog (`unmeteredWatchdogMs`, default 30 s, consensus calls only) stops one that hangs (`ReducerStuckError`). That is never an outcome.
- **Warm QuickJS memory images & nested-query memoization (`packages/materializer/src/quickjs-images.ts`, `quickjs-sandbox.ts`).** Every JS reducer (standard `$*` control modules and application modules alike) runs in the single QuickJS-NG WASM engine; there are no host-JS jets. After Phase-1 module compilation and evaluation, the clean QuickJS linear memory image is snapshotted and restored on later calls with the same fuel, memory and stack semantics. A pure nested query (a `ctx.query()` that read nothing beyond its arguments) replays its recorded result. Both replay the meter charges they recorded (`FuelMeter.record` / `replay`): every `UsageVector` counter, the units under the calling meter's cost schedule, and exhaustion on the same charge, so a call's usage, fuel and exhaustion point are a function of the call, never of a replica's caches (a page log's fold charges that usage to the fact's meter). Neither key holds the budget. The sandbox measures the heap at fixed interrupt-tick counts of each context, not at positions of the shared meter. A call reports usage on every outcome, including one that ends in Phase 1. `fuel-usage-invariance.property.test.ts` holds cold, warm, memoized, worker and mixed replicas to identical results, usage, fold meters and state roots at random budgets. `ctx.can()` answers from the log's authority grants and runs no program. `nestedQueryMemo: false` turns the memo off.
- Recursion depth is limited deterministically: QuickJS checks a fixed stack budget against its own WASM shadow stack (identical on every engine; a host-native overflow is latched and ends the call uncatchably), and the WASM instrumenter injects a call-depth counter that traps at a fixed `maxCallDepth`. Both surface as `vm:stack_exhausted`.
- `chronolog-pkg/v1` packages enforce scoped dependency resolution (eliminating diamond conflicts), package-local `./`/`../` relative imports, and per-package `builtins` capability attenuation.
- Pure WASM reducers (`runtime: 'wasm-pure'`, `chronolog-wasm/v1` ABI) and `chronolog:wasm` libraries reject non-`chronolog` host imports and cache compiled `WebAssembly.Module` instances per `cas:sha256-...` hash. A pure WASM reducer is handed `topics` with the states of the topics its entry names (its commands' and those of `expects`); a write that needs another one's state names it there. Its `query` sees its own topic's state alone.
- Missing CAS chunks, modules, packages, or SQLite pages trigger an **uncatchable host-level `MissingDependencyError`** that user JS `try/catch` cannot swallow; replay halts cleanly before that operation until the missing dependency arrives (from the host, a linked peer or another host of the log).
- External Chronolog logs are never live-queried; a page log goes by rows of another log's state that its signers signed ([SHOWN](SHOWN.md)).

## 4. Fold State and Checkpoints

A page log keeps no execution state beside its entries. Each domain's fold state (`DomainFoldEngine`) is a function of the facts of that domain, in its lane's order, and of the authority registers at each fact's position. A domain's signers commit to its fold by giving its root in their votes, and readers start from the checkpoints below.

### Settled-sequence domains

A domain that needs an order agreed by a committee, not the order its authors signed, uses the `settled-sequence` lane. A sequencer signs its batches, or Malachite (`bft-qc`) or Raft (`crash-quorum`) committees certify them, and every replica, members included, accepts a batch only through the verifier the domain binds ([sovereign domains](SOVEREIGN_DOMAINS.md#3-finality-verifiers), [consensus engines](CONSENSUS_ENGINES.md)). Reads come from the log; no engine serves a read. An engine's signing and delivery obligations live in its own durable step journal, never in rewindable application state: the journal is written before anything is sent, so a restart never signs twice, and restoring application state does not reset those obligations.

### Page-log checkpoints: readers start from them

On a page log (`LogSession`, `LogApplicationSession`), a reader starts each domain from the newest checkpoint whose root enough of the log's signers voted for. It then fetches and folds only the facts after that checkpoint. This is the default, and it does not change in a refactor. A checkpoint (`exportCheckpoint`) consists of:
- the header, which is content of its own (in a private domain it is sealed): the root of the domain's state and where its top part lies (`StateRef`), the cut, and for the authority its registers;
- the top parts of the state, up to 96 KB (`FIRST_PARTS_BYTES`): a small state is there whole;
- the content of the programs the domain runs, so that a reader need not ask for it.

Only the header is new content. The checkpoint gives the names of the rest (`CheckpointParts`): parts of the state and programs lie at the service under their hashes anyway, programs since a binding named them. So a checkpoint sends what changed, and no program again. A new device gets all of it with the service's first answer, but for the standard programs that its store has already. A device that comes back gets no programs: it has them, and asks for a changed one in one request. A peer sends what it has of it with the checkpoint.

The state itself is a tree ([state tree](STATE_TREE.md)) whose parts lie at the service one by one, each under its hash. The publisher puts there what is new since the last one. A reader opens the state from its root: it loads the names of the topics and what it needs to judge the next fact, and a topic's state when somebody reads or changes it. Every part is checked against the root.

Content that a state names is not part of the checkpoint. Each part of the state leads to the content its own values name, as it does to the parts below it. So the root names only the top part, and the service knows what a state needs without knowing what it says. The publisher brings what the service lacks, and a reader fetches a node when something reads it. In a private domain, what the service has open for all members stays as it is. What a program wrote there lies at the service sealed node by node, and the part leads to the sealed copy. Only who opens the part learns which name belongs to which copy.

The signers sign the state's root in their votes (part `root`, [ENTRY_FORMAT.md](ENTRY_FORMAT.md) §11). A reader (`installCheckpoints`) accepts the checkpoint only if all of these hold:
- enough of the log's signers signed the root, by the log's steps from its genesis;
- the authority is final here up to the position the root was made at;
- the log is not paranoid (`approval_scope` `every`);
- the state is the one the root names: its first parts are there and match, and for the authority the registers come to that root.

After that, the authority view and the domain fold go on from the checkpoint, and the device store keeps the checkpoint for reopen. The trust is explicit and bounded. A reader trusts that the signers folded honestly, the same signers whose votes make the log final. A reader that wants independent computation replays from the genesis (`checkpoints: { trust: 'none' }`; Paranoid pages do this).

### A device starts from its own state

Opening a log must not take longer because the log got longer. So a device keeps a state of its own fold for each domain (`OwnBase`) and starts from that one the next time, exactly as another starts from a published checkpoint. It reads only the entries that follow it. Entries before it stay in the device's store.

- **Only what can't change any more goes into it:** every fact up to its time is final here, and so is the authority up to there. It leaves out the last 32 facts, so a list of the latest needs none from before. A new one is made after 64 more settled facts.
- **It is nobody else's word.** Read evidence goes on saying `local-replay`, and what a published checkpoint is asked (what it covers, whether a newer one is due) is still answered by the published one below it.
- **It gives way.** The device takes its history instead if the authority says something else about that time than it did, if a fact was withdrawn whose id it can't rule out, if a part of the state is gone from the store, or if an answer that was folded in proves false. It reads the entries from its own store and folds again from the start, or from the published checkpoint below.
- **Who asks for the past gets it.** `history()`, `snapshotAt()`, exports and forks read the older entries first (`holdEarlier`), which costs what reading them costs. Folding them again isn't needed, because what became of each was kept. The outcome of an own operation is found by its id alone.

### Page-log folds: a fault of the device never decides a fact

A page-log domain fold (`DomainFoldEngine.fold`) commits an outcome for a fact only when the outcome is a function of the log: the program's refusal (`ProgramRejectedError`, and the sandbox codes that are the program's own result: `reducer:crash`, `vm:stack_exhausted`, `vm:fuel_exhausted`, `vm:limit`, `vm:invalid_output`, `vm:invalid_reducer_return`, `vm:module_load_error`, `vm:module_rejected`, `vm:missing_method:*`, `execution:external_dependency`, `content:undeclared`; `isDeterministicSandboxCode`), fuel exhaustion, and the fold's own checks (authority, assumptions, postconditions). Anything else that fails while a fact is folded depends on the device: a content node it does not hold (`MissingDependencyError`, `CasMissingNodeError`), a crashed or out-of-memory runtime, a failed fetch, a local inconsistency (a bound program it lacks), an unexpected exception, or an unknown sandbox code. Then the fold stops before that fact (`FoldInterruptedError`, code `FOLD_INTERRUPTED`, `reason: 'missing-content' | 'host-fault'`, `missing` hashes): nothing of the fact or of the facts after it is committed, and the fact stays pending (facts after it that rest on nothing unfinished may show meanwhile, `ahead`). `LogSession` fetches the missing content from the log (`fetchContent`) and goes on; when it cannot, the domain waits (`LogSession.interruptedFolds`, `LogApplicationStatus.interruptedFolds`) and goes on by itself: at once when a missing node is written to its store, else after a wait (`FoldRetries`), and with the next open. A replica that lacks something therefore holds a prefix of what a replica that lacks nothing holds, and the same state once it gets past the fault. Checkpoints are taken only of a settled fold that reached the domain's tip, so never of an interrupted one; exported history is the verified signed history and does not depend on the fold. A program that detects such a fault itself raises the interruption (`throw new FoldInterruptedError({ reason: 'missing-content', missing: [hash] })`). The sandbox keeps the two apart at every host callback (topic reads, `chronolog:cas`, `chronolog:pages`, `chronolog:prolly`, `chronolog:sqlite`, `chronolog:wasm`, nested queries, module resolution, SQL host functions): an error the store or the host raises there (`HostFaultError`, code `HOST_FAULT`) is latched and ends the invocation through the same uncatchable interrupt as a missing node, so a program cannot catch it, and the invocation throws it instead of answering `reducer:crash` or `vm:module_load_error`; a program's own invalid argument stays the program's error. An out-of-memory is `vm:limit` only when the sandbox's measured heap is at or over the invocation's limit (`maxMemoryBytes`); below it the host could not grow memory, a host fault (QuickJS: the WASM memory's refused `grow`; `chronolog-wasm/v1` modules: an instrumented `memory.grow` that the host refused within the module's declared maximum traps with `__chronolog_grow_refused` set).

What a fact's program may read is a function of the facts, never of what a device holds (`ReducerInvocationInput.contentReads`). A write reads content its fact declares, and the nodes linked from what it reads: the fact's command inputs' references (`contentResourceHashes`: `cas:` references, blob and authored-content descriptors), the output and read set its execution claims name, and, through its binding, the binding's module, imports, `config` and initial state (`declaredContent`); content its state or the topics it reads reference; and content it produced. Reaching for anything else (a bare hash, a reference it built) is its deterministic `content:undeclared`, before any read and whatever the device holds; so is returning a state, or asking a derivation (`chronolog:derive`), that names such content, so every reference in state entered through a declaration. The service settles a public fact, and a `bind` authority fact, only when it holds the whole closure of the content the fact declares (`CONTENT_UNAVAILABLE` otherwise, naming the missing nodes; `LogSession` puts the declared content it holds before it submits, and sends what is named), so a missing node of a settled fact is always fetchable, or a real fault of the device: one writer naming content nobody publishes cannot stall a domain. A derivation run (started by `DerivationTable`, not by the reducer) reads what its request and descriptor name (and, for a descriptor that `queriesLog`, the asking reducer's topics, whose content the fold holds); a read outside that is a fault of the run (`FoldInterruptedError`), never its outcome, so an executing replica waits where a replica that trusted a claim goes on, and the two never fold differently. A run stores its output and read set as nodes that link the content they name (machine checkpoints), and a claim whose output node does not link what it names counts for nothing, so a replica that trusted a claim can fetch everything its state then references. A private entry's parts are sealed, so it names its content in the part `content`, which stays open ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §5): the content ids its parts bring in as the service stores them: the encrypted manifest root of each private content reference (`ContentReference.id`), never a plaintext hash. `LogSession.authorCommand` fills it from the private references its parts carry (`declarations`); a `cas:` reference may name plaintext, so a sealed write declares one only when its author names it (`authorCommand({ content })`), and a private program that opens an undeclared one gets `content:undeclared`. The entry's id covers the part and the author signs the id, so the service settles and every member folds on one declaration. The service enforces availability on it exactly as for a public fact, and a private program reads the declared ciphertext through the log's scoped CAS like any other node. Threat note: the clear list tells the service which ciphertext nodes a private write references (and, with a hidden author, links the write to those nodes); the service already learns most of that from when the nodes are uploaded, and it learns nothing of their plaintext.

A derivation descriptor the binding grants whose content is not JSON, or not an object, is the program's own error: `derive` throws `DERIVE_DESCRIPTOR_INVALID`. Any other descriptor this version cannot read (a format, profile, field or value it does not know) stops the fold, since a later version may run it; every later descriptor format is a JSON object too. So a new descriptor field needs no other mark.

### Reads: local, caught up and final

For page logs, `LogApplicationSession.query()` reads the current local fold.
Use `queryFinal()` for final state. A materialized result can still change
as facts arrive. See [first reads and writes](../packages/peer-session/README.md#first-reads-and-writes)
for the difference between local execution, catch-up and finality.

## 5. Key Groups and Post-Quantum HPKE

- A key group's public face is the authority register `groups` (`currentEpoch`, and per epoch its number and pseudonym hashes; `packages/peer-session/src/datalog-authority.ts`). A `group_epoch` authority fact starts an epoch: its signer needs `courier` on `keys:<group>` (or `write` to heal a stale group) and must read the group itself. An epoch is named by the commitment to its key, and the order of the log says which is the newest, so several can start at once. Their numbers follow from that order (a fork goes on with its parent's).
- The key reaches members as HPKE lockboxes (`storeLockboxes`, `fetchLockbox`), one per member and epoch. A lockbox names its suite (`hpke-mlkem768-aes256gcm`, the only one) and binds log, group, epoch and recipient.
- Removing a member starts a new epoch sealed only to those who remain; writes under earlier epochs stop.
- Each device holds a persistent ML-DSA-65 signing identity and one persistent post-quantum ML-KEM-768 `wrapKey`.
- Encrypted payloads use the single `hkdf-aes-256-gcm` suite (`packages/crypto/src/epoch.ts`): a random 192-bit salt, a per-payload AES-256-GCM subkey and IV derived with HKDF-SHA256 from the epoch key, and optional power-of-2 bucket padding (`paddingBucketBytes`).

## 6. Deterministic SQLite-CAS Profile & Write RLS (`chronolog:sqlite`, `chronolog/rls`)

`chronolog:sqlite` runs stock SQLite + FTS5 + `sqlite-vec` on a 4 KiB Merkle-paged `CAS` VFS (64-way fanout). Its `db.commit()` returns an explicit `cas:sha256-<hash>` reference; `openDb()` accepts that reference or null. Application state retains explicit content references and typed content descriptors, never arbitrary strings that happen to resemble hashes. Low-level storage drivers translate references to hash keys at their boundary.

The SQL execution profile provides:
- `actor()`, `op_id()`, `operation_id()`, `op_time()`, `tx_visibility()`, `chronolog_can()`, `chronolog_topic()`, `chronolog_topic_last_op()`, `chronolog_author_last_op()`, and `chronolog_topic_query()` plus read-only eponymous virtual tables `chronolog_tx` and `chronolog_topics` read the explicit invocation inputs. The last-write scalars answer as `ctx` does. SQL `_last_op_id` columns, conflict tables and application audit tables remain ordinary copied database state.
- `random()` and `randomblob()` are disabled; `datetime('now')` and `localtime` modifiers resolve deterministically to UTC `op_time()`; `changes()` and `last_insert_rowid()` reset at every `openDb()` boundary.
- `PRAGMA recursive_triggers = ON` is always active.
- **Content that rows name.** The log keeps the content that a topic's state names, and it doesn't look into tables. So say which columns hold references, and what stands in them is kept as
  long as a row names it:
  - `chronolog/sql`: `migrate` with `content: { photos: ['image'] }`. `null` for a table ends it. `exec` takes the same for a person's own tables.
  - `defineSqlReducer({ content: { photos: ['image'] }, … })` for a program of your own, or `withContent(db, state, columns, input)` before its `db.commit()`.
  - A cell holds a `cas:sha256-…` reference, a description of a file as JSON, or any text or JSON with such in it.
  - Content that is new there has to be declared by the write, so that everybody can get it: in a public domain what the input names is, in a private one name it in
    `submit({ updates, content: [id] })`. Otherwise the write ends as `content:undeclared`. Content of your own you store as private first, and the write brings sealed copies of it
    ([content you bring yourself](STATE_TREE.md#content-you-bring-into-a-private-domain)).
  - Give a renamed table its new name in `content` (`CONTENT_TABLE_RENAMED`). A table that is dropped lets go of its content.
  - **What stands in any other column is a text like any other, and the log doesn't keep the content for it.**
- Three execution modes enforced by SQLite's C authorizer:
  - `mode: 'admin'` — DDL, DML, and trigger management (trusted reducer logic).
  - `mode: 'user'` — DML (`INSERT`/`UPDATE`/`DELETE`/`SELECT`) plus optional `ddl` allowlist (`createTable`, `alterTable`, `dropTable`, `indexOn`, `createView`, `dropView`). Never allowed to touch `_*` internal tables or `_rls_*` triggers.
  - `mode: 'readonly'` — pure `SELECT` queries and `validateExpr()`.
- `chronolog/rls` (`applyRls`) validates every user write predicate through SQLite's `mode: 'readonly'` parser (forbidding semicolons, sub-writes, and injection) before wrapping it in `BEFORE INSERT/UPDATE/DELETE` triggers with `RAISE(ABORT, ...)`.

## 7. Authority, domains, registries and seals

A page log has one place that decides who may do what and how each domain behaves: its `authority` domain. Every rule below is an authority fact, folded in that domain's order, and a change takes effect for facts judged at or after its position. There is no admission topic, no admission module and no second permission system.

**Permissions.** A fact is admitted when its author holds the capability the fact needs on its target at the fact's authority position, plus dominance where the fact grants, revokes or seals. The log's rule set derives `subject_cap(Subject, Capability, Target, Until)` from grants, roles, groups and accounts, and one shared evaluator answers `can(principal, capability, target, at)` by lookup. The domain fold and the hosting service ask it; programs (`ctx.can`, SQL `chronolog_can()`), Tendriller's server and Chronolog OS's machine reducers ask the same evaluator ([authority model §3](AUTHORITY_MODEL.md#3-mapping-every-authority-relation); programs move onto it in step 5d). `ctx.can(cap, principal, target)` defaults the target to the program's topic (from step 5d). The answer enters the program's read set as `(cap, principal, target) → bool` at the pinned authority position, so replays and replicas agree. A grant, change or revocation of role R on target T needs `admit` on T plus every capability of R on T (dominance); revoking a device or banning a principal needs every capability the subject holds; adding a member to a group needs every capability the group holds. Expiry is judged by authority time (for the fold, the sequenced clock of the fact being judged; for programs, the pinned authority position's time), never by a wall clock, and is compared at lookup, never derived. Admission settings (`attested`, `approval`) decide only how keys bind to accounts, never what anyone may do; widening them needs `govern`, tightening needs `admit`. [The authority model](AUTHORITY_MODEL.md) defines principals, capabilities, roles, grants and the evaluator.

**Domains.** Each domain has a `DomainRecord`: its topics, its finality verifier binding, its privacy, and the interpreter and proof-verifier names it uses. The genesis holds the initial records. Afterwards `domain_finality` and `domain_privacy` rotate them; each needs `admin`, and each is refused once its seal (`finality`, `privacy`) is stated on the domain. A fact writes and reads only its own domain's topics (`UNKNOWN_TOPIC_IN_DOMAIN`). The lane is `authored-order` unless the finality policy certifies batches (`settled-sequence`). Who certifies them, and whether anybody does, changes only by a step of the log's signers (`SIGNERS_BY_STEP`), and the authority domain stays in authored order. See [sovereign domains](SOVEREIGN_DOMAINS.md#1-the-domain-declaration).

**Rule set.** `authority_rules` binds the log's Datalog rule set by CAS ref, with optional `authorize` and `post` hooks. `attestedAdmission` and `openAdmission` are the standard rule sets. A custom rule set carries its source inline and must pass the same analyzer as the standard ones: stratified negation, bounded recursion, the required output relations, seal immutability and the creator's ownership. A rule set the analyzer refuses is refused as a fact. Hooks run after the rules allow and can only narrow. A rotation is governed by the rules in force at the rotating fact's position. See [programmable authority](SOVEREIGN_DOMAINS.md#5-programmable-authority).

**Registries.** `registry_entry` facts name programs in the log's registries (`interpreter`, `proof`, `finality`, `rules`, `hook`): `name -> { ref, profile }`, kept per name from the entry's position on, so a rotation never changes what an earlier position resolved. A `rules` or `hook` entry carries its body inline (`PROGRAM_BODY_NOT_INLINE`), checked against its ref. Each entry needs `admin` and is frozen by sealing `registry:<name>` on `authority`. Interpreters, proof verifiers (observations, page-proof certificates, finality verifiers) and domains name programs only through these registries; see [registries](SOVEREIGN_DOMAINS.md#4-registries-declared-in-the-log).

**Seals.** A `seal` fact freezes one action on one resource for good: `bind` and `release` on a topic or branch; `finality` and `privacy` on a domain; `authority_rules` and `registry:<name>` on `authority`; `role` on a role name (its definition); `grants` on a target (no grant on it changes); `govern` on `page` (the whole authority). Sealing needs `seal` on the target plus dominance over what it freezes. A seal is never removed or weakened. A sealed log can still be read, written and folded; it only refuses the frozen change. A log that seals `authority_rules` freezes its constitution, and one that seals `govern` freezes all of its authority.
