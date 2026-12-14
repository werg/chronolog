# Carrying sequencer-era page logs over to genesis v2

Production pages (Tendriller e4c8e7bf, Chronolog bdf636bb) are sequencer-era logs: genesis `v: 1` with a
`sequencerPublicKeyHex`, a random per-page sequencer key held by the page's Durable Object (DO), and facts and
statements stored in that DO. This revision opens only genesis v2 logs (`GENESIS_INVALID` otherwise). The
owner decided that no page restarts empty. The first owner device to open a page after the deploy carries the
page over, once and automatically. The page keeps its address, content, members and keys.

This document is the design. The Chronolog side (snapshot format, import, genesis link) lives here. The
Tendriller side (exporter, Worker switch, routing, notice) lives in Tendriller.

## Shape

```
owner device (browser)                         Worker
 1. old module (bdf636bb, lazy) opens the       serves the old log from its DO, as today
    old log, syncs to head H (statement S_H)
 2. exports a snapshot: authority, topics
    (plain state), groups, archive
 3. createLog v2 with carriedFrom = { old id,   new service stores the v2 log
    S_H, snapshot root, archive root };
    importCarryOver(snapshot) writes the
    members, keyrings, bindings, keys
 4. switch(oldId, expect H, newId) ─────────▶  DO transaction: the signer is owner/admin at H,
                                                the head is still H, and carriedFrom names
                                                (oldId, S_H) ⇒ freeze the old log
                                                (LOG_MOVED newId), point the page record at
                                                newId, and record oldId → newId
                                       ◀─────  ok | HEAD_MOVED | MOVED(newId')
```

## Decisions

- **The exporter runs on the owner's device, not on the Worker.**
  - Private topics, group epoch keys and lockboxes are sealed to members. The service never held those
    keys, so only a member device can read private state and re-seal it under the new log's keys.
  - Only a device can sign the new genesis and admit members as the owner.
  - The device loads the old Chronolog (bdf636bb) as a separate lazy chunk, only for the carry-over. It syncs
    from the DO through the old service API, so the snapshot reflects the authoritative sequencer head, not
    whatever the device happened to hold locally.
  - The Worker does what only it can do. It holds the old sequencer key and the page record, so it makes the
    one atomic switch.
- **Optimistic switch, with no freeze before export.**
  - The old log keeps taking writes while the device exports.
  - The switch succeeds only if the DO's head is still the exported head H. Otherwise the DO answers
    `HEAD_MOVED`, and the device exports again from the new head and retries.
  - The page is never frozen by a device that fails halfway. An abandoned v2 log is referenced by nothing,
    and the Worker deletes it after a grace period.
- **Race safety and idempotence.**
  - The DO serializes switches. The first valid one wins; every later one gets `MOVED(newId)`, and that
    device follows the winner.
  - A device that finds a page record already pointing at a v2 log whose `carriedFrom.logId` is this log
    never exports again.
  - `importCarryOver` is keyed by the snapshot hash. Running it again on the same v2 log changes nothing.
- **Identities carry as they are.** bdf636bb principals are already ML-DSA-65 (signing) and ML-KEM-768 (wrap
  keys), derived from the same seed (HKDF info `…/ML-DSA-65`, `…/ML-KEM-768`). Every member keeps its
  principal. The importer re-admits each member with the same role, account and wrap key, and seals each new
  group epoch key to the carried wrap keys. A member device opens the v2 log and reads at once, with no
  re-join and no approval.
- **Content is carried as state, and history is archived.**
  - Old facts cannot be re-folded in a v2 log: they bind the old log id, sequencer-era signing domains and
    old fold rules.
  - The snapshot therefore carries every topic's current state, decrypted on the device and re-sealed under
    the new keys. The v2 log binds each topic with that state as `initialState`. Large states (SQL pages, file
    trees) travel as CAS roots whose blocks the device uploads, re-encrypted for private partitions.
  - History is the old log's `exportHistory` (`chronolog-log-history/v1`: facts, sequencer statements,
    authority chain). It is uploaded to the new CAS, and its root is pinned in `carriedFrom.archiveRoot`.
  - The old epoch keys are re-sealed in one archive-key blob per group, under the group's first v2 epoch key.
    Members can then open archived private history, and nobody gains a key they did not hold.
  - Tendriller's history view shows the archive read-only, below the new log's history, through the lazy old
    module.
  - Under "never UX": the page reads the same, its history stays visible and verifiable, and nothing a member
    could see becomes invisible. The frozen DO copy also stays until the removal condition.
- **The link is verifiable.**
  - The new genesis carries `carriedFrom: { logId, head, snapshotRoot, archiveRoot }`, which is hashed into
    the new log id like every genesis field.
  - `head` is the old sequencer statement S_H. It is signed by the old genesis's `sequencerPublicKeyHex`,
    and the old genesis hashes to `logId`.
  - The new log's creator must be an owner or admin of the old log at S_H.
  - Anyone holding the archive checks all of this with the old verifier. No old reader is added to this
    revision's core: `carriedFrom` is opaque to the fold.
- **Devices that are behind.**
  - A tab still running the old bundle gets `LOG_MOVED newId` from the DO on its next write or sync, and
    reloads.
  - A device with old outbox writes that never reached the DO (offline before the switch) replays them into
    the v2 log on its first open, as new facts with the same operation ids. The lazy old module reads the old
    device store, and the new session re-authors each write. A write is never lost.
- **Addresses and Homes.**
  - The page record (URL → log id) moves to the new id inside the switch transaction, so the URL stays the
    same.
  - Links and invites that name the old log id resolve through the `oldId → newId` redirect.
  - Pending invites are re-created in the v2 log when their format allows. Otherwise they are listed, so the
    owner can re-issue them.
  - A Home is a page log like any other and carries over on its owner's first open. Account keyrings carry as
    keyring enrollments in each page's snapshot, under their `keyring:<scope>` scope.
  - The carry-over writes the current Home bundle into the new Home log. That retires the old in-log
    bundle's service calls (JSON `getContent`, and the other calls R lists) for every carried Home.
- **Removal.** The lazy old module, the Worker's old service and DO switch, `carriedFrom` handling and the
  frozen DO copies are removed at the next protocol break, once every production page has carried over. That
  is the same condition as `keyring_migrate`, and both go together (`TODO(carry-over)`).

## Snapshot (`chronolog-carry-over/v1`, canonical CBOR)

```
{ format, source: { logId, genesis (CAS ref), head (S_H bytes) },
  authority: { members: [{ principal, role, accountId?, wrapKeyHex }], keyrings: [{ principal, scope, role }],
               openRoles, defaultJoinRole, ownerGrant, quorum?, orgGroupRoles, delegations, historyRetention,
               banned, invites },
  domains: [{ domain, topics, privacy }],
  topics: [{ topic, domain, module, exportName, imports, builtins, config?, state | stateRoot }],
  groups: [{ group, members, archiveKeys (sealed, per old epoch) }],
  archiveRoot }
```

The importer validates every field strictly: it rejects unknown keys and checks sizes against the existing
`MAX_*` limits. A topic whose program changed since bdf636bb is converted by Tendriller's per-program
translator before import, the same translators its re-pin needs. A topic with no translator refuses the whole
import (`CARRY_OVER_PROGRAM_UNKNOWN`), so nothing is half carried.

## Chronolog work

1. `DomainLogGenesis.carriedFrom?` (v2): hashed, validated as a shape, and opaque to the fold.
2. `importCarryOver(session, snapshot)`. It writes batched authority facts in this order: admits, keyrings,
   registers, bindings with `initialState`, group epochs with lockboxes to the carried wrap keys, then the
   archive-key blobs. It is idempotent by snapshot hash.
3. The snapshot codec, with strict decoding.
4. Tests, starting from Tendriller's production fixture (compat-production-logs dc06e228) exported through the
   old module:
   - a member device opens the v2 log and reads public and private topics without re-joining;
   - archived private history opens with the archive keys;
   - two imports with one winning switch converge;
   - running the import again changes nothing;
   - an import from a non-owner, a tampered head, an unknown program, or an unknown snapshot key is refused.
5. Mutations: the import skips a member's wrap key; the import accepts a non-owner creator; the import ignores
   the snapshot hash (not idempotent); the codec accepts an unknown key.

The Tendriller side covers the lazy old module (exporter, outbox replay, archive reader), the DO switch and
redirect, routing the two services, the quiet notice, the program translators, and the permanent CI gate: a
production page from the shipping pin opens, carried over, on the new pin.
