# Carrying sequencer-era page logs over to genesis v2

Production pages (Tendriller e4c8e7bf, Chronolog bdf636bb) are sequencer-era logs: genesis `v: 1` with a
`sequencerPublicKeyHex`, a random per-page sequencer key held by the page's Durable Object (DO), and facts and
statements stored in that DO namespace (storage revision 21). This revision opens only genesis v2 logs
(`GENESIS_INVALID` otherwise). The owner decided that no page restarts empty. The first owner or admin device
to open a page after the deploy carries it over, once and automatically. The page keeps its address, content,
members and keys. One Tendriller deploy ships batch5, ledger-cr and the carry-over together. Production stays
on e4c8e7bf until then.

This document is the design. The Chronolog side (snapshot format, import, genesis link) lives here. The
Tendriller side (host shell, exporter, Worker switch, routing, bundles, notice) lives in Tendriller.

## Shape

```
owner/admin device                             Worker (one deploy, keeps S21 DO namespace and D1)
 0. host carry-over shell (served by the        serves an uncarried page's entry to an owner or admin
    Worker, not the page's old in-log bundle)   as the shell; to everyone else, the old bundle, as today
 1. lazy bdf636bb chunk: replay the old         bdf636bb LogService over the S21 DO: the old protocol,
    outbox, open the old log, sync to head H    unchanged, for every uncarried page
    (sequencer statement S_H)
 2. stream the export into CAS roots,
    resumable, with quiet progress
 3. createLog v2 with carriedFrom; import;      new LogService stores the v2 log
    verify the v2 fold against the old head
 4. switch(oldId, expect H, newId) ─────────▶  DO transaction, evaluated by the bdf636bb service:
                                                the signer is owner or admin at H, the head is still
                                                H, and carriedFrom names (oldId, S_H) ⇒ freeze
                                                (LOG_MOVED newId), set LOG_KEY, tendrils.log_id and
                                                teams.home_log_id, and record oldId → newId
                                       ◀─────  ok | HEAD_MOVED | MOVED(newId')
 5. write the current release into the v2 log
    (Home bundle, template or rebuilt page)
```

## Decisions

- **The trigger is served by the host.** Homes and kit-built pages run the bundle stored in their own log,
  which bundles bdf636bb's client and knows nothing about carry-over.
  - When the Worker serves an uncarried page's entry to an owner or admin account (known from the session
    cookie), it serves a host carry-over shell instead: the current runtime, the lazy bdf636bb chunk, then
    the new page.
  - After the switch, everyone who opens the page, and every `LOG_MOVED` reload, lands on host code, never
    on the old in-log release.
- **Pages nobody has carried yet keep working unchanged.**
  - Until an owner or admin opens a page, every member keeps reading, writing, holding keys and using
    invites on the old protocol.
  - The Worker keeps bdf636bb's LogService and authority (not its browser parts) for DO-stored logs. It also
    keeps the old runtime assets that old bundles boot from (`/_tendril/runtime/<runtimeId>/wasm/*`), and
    every service method the oldest in-log bundle calls: POST JSON with no Accept header, GET `pullAfter`,
    the `signals` WebSocket and its 45 methods.
  - The client keeps the lazy bdf636bb chunk for opening such pages, not only for exporting them.
  - Any admin can carry a page over. A page with no owner or admin left stays on the old path and is listed
    in an operator report.
  - The Worker's size limit is checked early, since it bundles two Chronolog versions and their wasm.
- **Storage is kept.** The S21 DO namespace (old facts, statements, the per-page sequencer key) and the
  current D1 stay. Schema changes go only through D1 migrations. No storage revision 22 or fresh D1 ships
  before every page has carried over. Cleanups touch nothing but the Admission DO.
- **The exporter runs on the owner's or admin's device, not on the Worker.**
  - Private topics, group epoch keys and lockboxes are sealed to members. The service never held those
    keys, so only a member device can read private state and re-seal it under the new log's keys.
  - Only a device can sign the new genesis and admit members.
  - The device syncs from the DO through the old protocol, so the snapshot reflects the authoritative
    sequencer head, not whatever the device held locally.
  - The Worker does what only it can do. It holds the old sequencer key and the page record, so it makes the
    one atomic switch, evaluated by the bdf636bb service it already runs.
- **The outbox is read first.** The old outbox lives in the device's IndexedDB under bdf636bb's schema.
  - The first carry-over step reads it with the lazy chunk. Writes that never reached the DO are submitted
    to the old log before export, or replayed into the v2 log after the switch, as new facts with the same
    operation ids.
  - The new session neither opens, migrates nor wipes the old database before that is done. A write is never
    lost.
- **The export is streamed, resumable and safe to abandon.**
  - Topic states, content and the archive go into CAS roots chunk by chunk. No whole snapshot is held in
    memory.
  - Progress is checkpointed on the device, so a reload resumes, and a quiet progress note is shown.
  - A slow or memory-short device (a phone) gives up cleanly. Nothing is frozen before export, so giving up
    does no harm, and the next owner or admin open starts again.
- **Optimistic switch.**
  - The old log keeps taking writes during export. The switch succeeds only if the DO's head is still H.
    Otherwise it answers `HEAD_MOVED`, and the device exports again from the new head and retries.
  - An abandoned v2 log is referenced by nothing, and the Worker deletes it after a grace period.
- **Race safety and idempotence.**
  - The DO serializes switches. The first valid one wins; every later one gets `MOVED(newId)`, and that
    device follows the winner.
  - A page record already pointing at a v2 log whose `carriedFrom.logId` is this log is never exported
    again.
  - `importCarryOver` is keyed by the snapshot hash. Running it again on the same v2 log changes nothing.
- **Integrity is verified twice.**
  - Before the switch, the importing device folds the v2 log and checks it against the old head: the same
    members and roles, the same keyring principals, and the same content digest per topic (state digest
    after translation). A mismatch aborts the switch (`CARRY_OVER_MISMATCH`).
  - After the switch, every other member's device verifies `carriedFrom` on first open. It checks the
    archived old head with the old verifier (lazy chunk), and checks that the carried state matches the
    archive's final fold. It refuses a tampered carry-over (`CARRY_OVER_INVALID`) and stays on the frozen old
    log read-only rather than accept it.
- **Identities carry as they are.**
  - bdf636bb principals are already ML-DSA-65 and ML-KEM-768, derived from the same seed. Every member keeps
    its principal.
  - The importer re-admits each member with the same role, account and wrap key, and seals each new group
    epoch key to the carried wrap keys in this revision's lockbox format (v4).
  - A member device opens the v2 log and reads at once, with no re-join and no approval.
- **Keyrings keep their principals.**
  - Tendriller derives a keyring per log: `keyringIdentity(secret, logId)` salts with the logId. A carried
    log derives keyrings with salt `carriedFrom.logId`, its original id, so every existing keyring secret
    still yields an enrolled principal.
  - Re-enrolled by the importer: all scopes, `keyring:account|page|recovery|home|central` and
    `keyring:invite:<inviteId>`.
- **Invites keep working.** Old invite registers `{inviteId, role, maxUses, uses, expiresAtMs, revoked}`, their
  secret commitments and the `keyring:invite:*` enrollments are re-created in the v2 log. Old links resolve
  through the `oldId → newId` redirect. An invite whose secret commitment exists only off-log is listed for
  the owner to re-issue.
- **Content is carried as state, and history is archived.**
  - Old facts cannot be re-folded in a v2 log: they bind the old log id, sequencer-era signing domains and
    old fold rules.
  - The snapshot carries every topic's current state, decrypted on the device and re-sealed under the new
    keys, as `initialState`. Large states (SQL pages, file trees) travel as CAS roots.
  - Private content chunks bind the old log id in their AAD, so they are decrypted and re-encrypted. Public
    CAS nodes are hash-compatible and uploaded as they are.
  - History is the old log's `exportHistory` (`chronolog-log-history/v1`: facts, sequencer statements,
    authority chain). It is uploaded to the new CAS and pinned in `carriedFrom.archiveRoot`.
  - The old epoch keys are re-sealed (lockbox v4) in one archive-key blob per group, under the group's first
    v2 epoch key. Members can then open archived private history, and nobody gains a key they did not hold.
  - Tendriller's history view shows the archive read-only, below the new history, through the lazy chunk.
  - Under "never UX": the page reads the same, its history stays visible and verifiable, and nothing a member
    could see becomes invisible. The frozen DO copy also stays until removal.
- **The link is verifiable.**
  - The new genesis carries `carriedFrom: { logId, head, snapshotRoot, archiveRoot }`, which is hashed into
    the new log id.
  - `head` is the old sequencer statement S_H. It is signed by the old genesis's `sequencerPublicKeyHex`,
    and the old genesis hashes to `logId`.
  - The new log's creator is an owner or admin of the old log at S_H.
  - `carriedFrom` is opaque to this revision's fold. No old reader enters the core.
- **Releases are refreshed.** Every carried page gets a current bundle, written in step 5:
  - Home: the current home-bundle release, written as the steward writes it (`{{title}}` and
    `{{serviceOrigin}}` substitution, `HOME_SETUP`, the recovery-backup slot, the upstream watch).
  - Template pages: the host's current template release.
  - Custom-built pages: rebuilt from their in-log source where one exists. Otherwise the page carries over,
    and its owner is told clearly that it needs a republish.
  - The production inventory by release origin sizes that last group.
- **Addresses and Homes.**
  - The URL never names the log id. The page record moves inside the switch transaction, so URLs stay the
    same.
  - Old-id references (links, invites, Home delegation imports) resolve through `oldId → newId`.
  - Home carries over first: it holds the account recovery backup and the home-inbox key that private pages
    link to.
- **Removal.** The lazy bdf636bb chunk, the Worker's old service, the switch and redirects, the old runtime
  assets, `carriedFrom` handling and the frozen DO copies are removed at the next protocol break, once every
  production page has carried over. That is the same condition as `keyring_migrate`, and both go together
  (`TODO(carry-over)`). Storage revision 22 can come only after that.

## Snapshot (`chronolog-carry-over/v1`, canonical CBOR, streamed as CAS nodes)

```
{ format, source: { logId, genesis (CAS ref), head (S_H bytes) },
  authority: { members: [{ principal, role, accountId?, wrapKeyHex }],
               keyrings: [{ principal, scope, role }],         -- scope includes invite:<id> and central
               invites: [{ inviteId, role, maxUses, uses, expiresAtMs, revoked, secretCommitment }],
               openRoles, defaultJoinRole, ownerGrant, quorum?, orgGroupRoles, delegations,
               historyRetention, banned },
  domains: [{ domain, topics, privacy }],
  topics: [{ topic, domain, module, exportName, imports, builtins, config?, state | stateRoot, digest }],
  groups: [{ group, members, archiveKeys (lockbox v4, per old epoch) }],
  archiveRoot }
```

- The importer validates every field strictly: it rejects unknown keys and checks sizes against the existing
  `MAX_*` limits.
- Old authority vocabulary is mapped to this revision's: roles become grants, `account_role` becomes account
  grants, and so on. Persisted old forms are re-encoded by the exporter: derivation claims are tagged,
  mailbox keys and admission records take the current form. So the core keeps no reader for them.
- A topic whose program changed since bdf636bb is converted by Tendriller's per-program translator before
  import. A topic with no translator refuses the whole import (`CARRY_OVER_PROGRAM_UNKNOWN`), so nothing is
  half carried.

## Chronolog work

1. `DomainLogGenesis.carriedFrom?` (v2): hashed, validated as a shape, and opaque to the fold.
2. `importCarryOver(session, snapshotRoot)`, streaming from CAS. It writes batched authority facts in this
   order: admits, keyrings, invites, registers, bindings with `initialState`, group epochs with v4 lockboxes
   to the carried wrap keys, then the archive-key blobs. It is idempotent by snapshot hash.
3. `verifyCarryOver(session, expected)`: the post-import fold check (members, roles, keyrings, topic
   digests).
4. The snapshot codec, with strict decoding.
5. Tests, from Tendriller's production fixture (compat-production-logs dc06e228) exported through the lazy
   chunk, plus a fixture large enough to need CAS roots:
   - a member device opens the v2 log and reads public and private topics without re-joining;
   - a keyring unlocks on the carried log;
   - archived private history opens;
   - two imports with one winning switch converge;
   - running the import again changes nothing;
   - an export resumes after an interruption;
   - the verify step catches a mismatch;
   - another member's device refuses a tampered snapshot;
   - an import from a non-owner, an unknown program, or an unknown snapshot key is refused.
6. Mutations:
   - the import skips a member's wrap key;
   - the import accepts a non-owner creator;
   - the import ignores the snapshot hash (not idempotent);
   - the codec accepts an unknown key;
   - verify skips the topic digests.

The Tendriller side covers the host shell, the lazy chunk (outbox, opening, exporter, archive reader,
`carriedFrom` check), the Worker's old service and atomic switch, redirects, keyring salt, release refresh,
translators, notice, operator report, and the permanent CI gate. The gate runs the full user path on the real
Worker routes: a DO-stored production page from the shipping pin → owner opens → moved → a second member opens
→ reads and writes. It is regenerated from the shipping pin at every deploy, and no production deploy goes out
without it passing.
