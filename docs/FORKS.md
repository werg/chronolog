# Forking a page log

`LogSession.fork(options)` branches one domain of a page log: the one that `topic` is in, by default the
root's. The result carries a `DomainFoldEngine` holding the fork's state, a descriptor of the fork
and, for a fork that became a new log, the child's genesis.

```ts
const result = await session.fork({
  topic: 'games',
  lifetime: 'persistent',  // 'in-memory' | 'ephemeral' | 'persistent'
  forkMode: 'full-history',
})
result.childGenesis   // set when a persistent or ephemeral fork created a new log
```

## The base

A fork starts from what this device shows: the domain's final history and the writes on top of it.
The state comes from this device's own fold, never from a root a service names: a published
checkpoint can be stale, of another height or wrong. When the parent's checkpoint is of the same
state it shares the same content root, so nothing is copied. The descriptor records the final cut
(`parentThroughMs`) and whether the base holds writes beyond it (`provisional`). `at` starts the
fork from a past moment instead (`LogSession.branchBaseAt`).

## Full-history and clean forks

A fork has a `forkMode`:

- **`full-history`** (the default) inherits the parent's group keys for every epoch this device
  holds (`inheritedGroupKeys`) and this member's pseudonym seeds for those epochs
  (`inheritedPseudonymSeeds`). Each inherited group goes on under the parent's newest key with the
  parent's pseudonym list, so members can keep writing under the seeds they hold.
- **`clean-fork`** inherits no keys. With `cleanForkSql` it rebuilds a `chronolog/sql` database
  from the parent's root, keeping only `permittedTables` and `permittedContentRefs`
  (`@chronolog/derivations`' disclosure-scoped reconstruction), and the fork starts from the clean
  database root.

Either way the fork commits to how its starting state was made: a full-history fork names a
`fork-bootstrap` derivation over the parent log id, the parent's state root, its final cut and the
mode; a clean fork names the reconstruction's derivation over the source database root and the
tables it rebuilt.

## A fork as a new page log

With a service, a fork whose `lifetime` is `'persistent'` or `'ephemeral'` creates a new page
log (`createLog`). Its genesis:

- copies the parent's domains, its authority finality policy (the same signers, window and quorum)
  and its grants;
- carries an `origin` naming the parent log, the parent's final cut, the bootstrap derivation, the
  fork mode and, for a full-history fork, the inherited groups;
- opens the inherited groups under the parent's newest keys, with the numbers they had there (`initialGroups`);
- asks the service to retain the shared state root (and a clean fork's permitted content), since
  retention follows references, not logs.
- is dated after every fact of its base (`origin.base`), even one of the same millisecond or from a
  parent clock ahead of the service's. Every base fact is then dated before the child, so the child
  refuses it as it refuses any fact dated before its genesis (`BEFORE_GENESIS`): a base fact the
  child folded into its initial bindings never enters it again, by a family import or by delivery.
  The service and every session refuse a copy's genesis dated at or before a base fact
  (`FORK_BASE_AFTER_GENESIS`).

The child is an ordinary page log from then on: its own facts, its own authority and its own
finality. A fork with lifetime `'in-memory'`, or without a service, creates no log and lives only in
the returned engine.

## Fork families: following and merging

A fork that became a log belongs to its parent's fork family: `familyRootOf(genesis)` is the root
log a copy descends from (the log itself when it is no copy). A command entry offered to the family
(`submission.target: 'family'`, or `writeTarget: 'family'` on the `LogApplicationSession`) names
that root in its part `family` and may be taken over by every log of the family; private domains
never take family writes (`FAMILY_WRITE_PRIVATE`), and authority entries are never offered.

A family command has a home: the log it was written in, which its entry names like any other. It
enters its home as itself. Every other log of the family takes it only as an **import**, never as
itself (`ENTRY_ELSEWHERE`):

- An import is an entry a device of the receiving log signs now, public, whose part `entry` carries
  the family command with its original signature. It is an ordinary entry of that log: it folds at
  the import's place, is listed, voted on and made final like any other, and a checkpoint covers it.
- A family command is final in its home before another log sees it, so it is at least a window
  old. Judged at its original author time it would be refused as late wherever the receiving log's
  signer had already passed that window. Judged at the import's place, it never is: a write final
  in one log of the family is never lost to another.
- The importer must write the command's topics as a member (`UNAUTHORIZED_IMPORT`). The command's
  author is judged as if it wrote here at the import's place: a member's write, a guest's counted
  toward the domain's guest limits in the import's window, or refused (`UNAUTHORIZED_WRITE`).
- A command folds once per log, however many imports carry it: the fold keeps the ids of the
  commands it took as imports (`DomainFoldState.imported`, carried by checkpoints and committed in
  the state root once non-empty) and refuses any other import of one of them
  (`FAMILY_IMPORT_DUPLICATE`). A log never imports its own command (`FAMILY_IMPORT_OWN`) or one dated
  before its genesis (`BEFORE_GENESIS`).
- The fold checks imports itself, knowing its log and family root: it refuses an import of a command
  this log wrote (`FAMILY_IMPORT_OWN`) or of another family's (`FAMILY_IMPORT_TARGET`). A command it
  holds as itself is never applied again by an import, whatever reached it, and its own commands add
  nothing to its state.

Family commands move between logs this way:

- `familyFacts(after)` lists the final family entries (`{ entry, keys }`) this device holds, per public domain: its
  own, and those it imported, under the original id at the import's time.
  `fetchFamilyFacts(after)` also reaches before a domain's checkpoint by asking the service.
- `importFamilyFacts(domain, entries, { admitAuthors })` signs one import per command and submits them, then
  syncs. Each result says what the receiving log decided: `ok` with the `importId` when it holds
  (or is still provisional), `known` when it held the command already, otherwise the refusal
  (`UNAUTHORIZED`, `quota`, `late` for a log's own command, `BEFORE_GENESIS`, ...). `admitAuthors`
  (an admin's choice, for example a copy keeping its parent's writers) first admits each author that
  does not write here as a member, as that role, authored now. Its imports are signed after it, so
  no window the receiving log's signer closes in between can separate them.
- `finalCommands` and `provisionalCommands` show an imported command at the import's place, by its
  author, with `imported: { factId, authorTimeMs, importerHex }` naming the original.

Following a parent and merging from a copy are both this: fetch the other log's family facts, then
import them. Importing syncs with the service; nothing waits for finality.

## What a fork does not do

- A fork does not stream the parent's facts into the child. Following is the explicit fetch and
  import above.
- A fork confers no authority in its parent, and the parent's later grants, revocations and seals
  do not reach the child.
- Entries not offered to the family stay in their log. To use another log's result without importing its entries,
  show the row it stands in ([SHOWN](SHOWN.md)).

For short-lived work over the real fold, `LogApplicationSession.branch()` opens a local or shared
branch whose entries reach the parent only when `branch.publish()` promotes them.
