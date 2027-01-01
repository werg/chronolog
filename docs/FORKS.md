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

- **`full-history`** (the default) keeps all of the state. Where the fork becomes a log, each group
  whose key this device holds goes on there under a **new key** (`groupKeys`, by group: pass each to the
  child's `setGroupKey`, and seal it to whom you let in). So a member of the fork alone opens nothing
  that the parent seals, before or after the fork, and the parent needs no new key. Where a group's
  writers may hide their names, the creator gets a new pseudonym too (`pseudonymSeed`); the others get
  theirs with the group's next epoch. Circles stay with the people of the parent. `inheritedGroupKeys`
  are the parent's keys as this device holds them, for reading the parent's history: they are not for
  the fork's members.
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
- opens the groups that go on under their new keys, each numbered one after the parent's newest (`initialGroups`);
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
  toward the domain's guest limits in the import's window, or refused (`UNAUTHORIZED`, with the
  missing right in `lacks`).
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

A shared branch is a log of its own. `branch.admit(key, role)` lets a member of the parent in, with the keys
of its private domains, and then `joinBranch(branch.genesis)` opens it for them. Without a key they get
`BRANCH_DOMAIN_LOCKED`. Whoever joins folds the base from the parent and compares it with what each topic
of the branch begins with.

- **Of a public domain** the branch's rules say what each topic begins with (`bind`).
- **Of a private domain** the service reads those rules, so a sealed write says it first (`setReducer`), and
  the `bind` after it takes the topic over with its state. The branch has group keys of its own. The
  service learns the names of the topics, their programs and configs, as it does in the parent.
- A private domain with a batch program can't be shared so: that program takes over no topic that has a
  state already (`BRANCH_SHARED_PRIVATE`).
- Attachments that the parent sealed open with the parent's keys alone: read them there (`app.content`).
- Topics that members introduced come along with their reducers and owners, and those that a family
  (`account/*`) made with the family's program. Each is a write of its own, so a branch of a domain with
  thousands of them takes a while to open. Those that a batch program's family made stay behind.
