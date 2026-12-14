# Forking a page log

`LogSession.fork(options)` branches one domain of a page log (the first domain unless `domain` names
another). The result carries a `DomainFoldEngine` holding the fork's state, a descriptor of the fork
and, for a fork that became a new log, the child's genesis.

```ts
const result = await session.fork({
  domain: 'app',
  scope: 'log',            // 'log' | { domain } | { topic }
  baseCut: 'settled',      // 'local' | 'settled'
  lifetime: 'persistent',  // 'in-memory' | 'local' | 'ephemeral' | 'persistent'
  following: 'none',       // 'none' | 'all' | { domain }
  forkMode: 'full-history',
})
result.childGenesis   // set when a persistent or ephemeral fork created a new log
```

## Local and settled cuts

- **`baseCut: 'local'`** forks the device's current engine for the domain: its exact local cut,
  provisional and unsynced writes included. It needs no service and no network. The descriptor is
  marked `provisional` and records the domain's final cut at the time (`parentThroughMs`).
- **`baseCut: 'settled'`** replays the domain's settled history on this device and starts the fork
  from that state. The state comes from this replay, never from a root a service names: a published
  checkpoint can be stale, of another height or wrong. When the parent's checkpoint is of the same
  state it shares the same content root, so nothing is copied. The fork binds the programs the
  domain had at genesis and the bindings in the authority's latest registers.

## Full-history and clean forks

A settled fork has a `forkMode`:

- **`full-history`** (the default) inherits the parent's group keys for every epoch this device
  holds (`inheritedGroupKeys`) and this member's pseudonym seeds for those epochs
  (`inheritedPseudonymSeeds`, passed to `setGroupKey`). Each inherited group continues at the
  parent's latest epoch with the parent's pseudonym list, so members can keep writing under the
  seeds they hold.
- **`clean-fork`** inherits no keys. With `cleanForkSql` it rebuilds a `chronolog/sql` database
  from the parent's root, keeping only `permittedTables` and `permittedContentRefs`
  (`@chronolog/derivations`' disclosure-scoped reconstruction), and the fork starts from the clean
  database root.

Either way the fork commits to how its starting state was made: a full-history fork names a
`fork-bootstrap` derivation over the parent log id, the parent's state root, its final cut and the
mode; a clean fork names the reconstruction's derivation over the source database root and the
tables it rebuilt.

## A fork as a new page log

With a service, a settled fork whose `lifetime` is `'persistent'` or `'ephemeral'` creates a new page
log (`createLog`). Its genesis:

- copies the parent's domains, its authority finality policy (the same signers, window and quorum)
  and its grants;
- carries an `origin` naming the parent log, the parent's final cut, the bootstrap derivation, the
  fork mode and, for a full-history fork, the inherited groups;
- opens the inherited groups at their parent epochs (`initialGroups`);
- asks the service to retain the shared state root (and a clean fork's permitted content), since
  retention follows references, not logs.
- is dated after every fact of its base (`origin.base`), even one of the same millisecond or from a
  parent clock ahead of the service's. Every base fact is then dated before the child, so the child
  refuses it as it refuses any fact dated before its genesis (`BEFORE_GENESIS`): a base fact the
  child folded into its initial bindings never enters it again, by a family import or by delivery.
  The service and every session refuse a copy's genesis dated at or before a base fact
  (`FORK_BASE_AFTER_GENESIS`).

The child is an ordinary page log from then on: its own facts, its own authority and its own
finality. A local fork, or a settled fork with lifetime `'in-memory'` or `'local'`, creates no log
and lives only in the returned engine.

## Fork families: following and merging

A fork that became a log belongs to its parent's fork family: `familyRootOf(genesis)` is the root
log a copy descends from (the log itself when it is no copy). A command fact authored with a
`family` target (`submission.target: 'family'`, or `writeTarget: 'family'` on the
`LogApplicationSession`) is valid in every log of the family; private domains never take family
writes (`FAMILY_WRITE_PRIVATE`), and authority facts are always targeted at their own log.

A family command has a home: the log it was written in. A copy names itself in the target
(`{ kind: 'family', rootLogId, logId }`, `familyTarget(genesis)`); a root write names only the root.
The command enters its home as itself. Every other log of the family takes it only as an
**import**, never as itself (`FAMILY_NOT_HOME`):

- An import is a fact a device of the receiving log signs now, `log`-targeted and public, whose one
  part (`{ kind: 'import', fact }`) carries the family command with its original signature. It is
  an ordinary fact of that log: it folds at the import's place, is listed, anchored and made final
  like any other, and a checkpoint covers it.
- A family command is final in its home before another log sees it, so it is at least a window
  old. Judged at its original author time it would be refused as late wherever the receiving log's
  signer had already passed that window. Judged at the import's place, it never is: a write final
  in one log of the family is never lost to another.
- The importer must write the command's topics as a member (`UNAUTHORIZED_IMPORT`). The command's
  author is judged as if it wrote here at the import's place: a member's write, a guest's counted
  toward the guest limits in the import's window, or refused (`UNAUTHORIZED_WRITE`).
- A command folds once per log, however many imports carry it: the fold keeps the ids of the
  commands it took as imports (`DomainFoldState.imported`, carried by checkpoints and committed in
  the state root once non-empty) and refuses any other import of one of them
  (`FAMILY_IMPORT_DUPLICATE`). A log never imports its own command (`FAMILY_IMPORT_OWN`) or one dated
  before its genesis (`BEFORE_GENESIS`).
- The fold enforces the two paths itself, knowing its log and family root: a family command taken
  as itself outside its home is refused (`FAMILY_NOT_HOME`), and so is an import of a command this
  log wrote (`FAMILY_IMPORT_OWN`), or of another family's (`FAMILY_IMPORT_TARGET`). A command it holds
  as itself is never applied again by an import, whatever reached it, and its own commands add
  nothing to its state.

Family facts move between logs this way:

- `familyFacts(after)` lists the family commands this device holds final, per public domain: its
  own, and those it imported, under the original fact id at the import's time.
  `fetchFamilyFacts(after)` also reaches before a domain's checkpoint by asking the service.
- `importFamilyFacts(facts, { admitAuthors })` signs one import per command and submits them, then
  syncs. Each result says what the receiving log decided: `ok` with the `importId` when it holds
  (or is still provisional), `known` when it held the command already, otherwise the refusal
  (`UNAUTHORIZED`, `quota`, `late` for a log's own command, `BEFORE_GENESIS`, ...). `admitAuthors`
  (an admin's choice, for example a copy keeping its parent's writers) first admits each author that
  does not write here as a member, as that role, authored now. Its imports are signed after it, so
  no window the receiving log's signer closes in between can separate them.
- `finalCommands` and `provisionalCommands` show an imported command at the import's place, by its
  author, with `imported: { factId, authorTimeMs, importerHex }` naming the original.
- Page-sequence statements (replay and proofs, [observations](PAGE_OBSERVATIONS.md#proof-evidence))
  cover imports the same way: the page core checks the imported command's signature, folds it at
  the import's place as its author's, once per log, and takes the family and creation time from
  the source's genesis node. A tally over a page that merged a copy back counts the copy's writes.

Following a parent and merging from a copy are both this: fetch the other log's family facts, then
import them. Importing syncs with the service; nothing waits for finality.

## What a fork does not do

- `following` on `fork()` is recorded in the descriptor; it does not stream the parent's facts into
  the child. Following is the explicit fetch and import above.
- A fork confers no authority in its parent, and the parent's later grants, revocations and seals
  do not reach the child.
- Log-targeted facts stay in their log. To use another log's result without importing its facts,
  share it as a verified [observation](PAGE_OBSERVATIONS.md).

For short-lived work over the real fold, `LogApplicationSession.branch()` opens a local or shared
branch whose entries reach the parent only when `branch.publish()` promotes them.
