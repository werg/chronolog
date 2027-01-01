# Releases on a log

How Chronolog and what is built on it can be developed, tested and released on a log of its own, and how other logs get to
know of a release. Builds on [one authority model](AUTHORITY_MODEL.md), [what one log shows another](SHOWN.md),
[packages and derivations](PACKAGES_AND_DERIVATIONS.md) and [WASI processes](WASI_PROCESSES.md).

## Protected Git merges in the source topic

A repository is one topic bound to the `sourceRepo` export of `chronolog/source`. Bind the same program to other topics to give them independent commits and refs. The release channel's own
source repository is the topic named `source`. Keep the private administration interface on a separate log from publicly readable release evidence.
The log says which of them are guarded ([approvals](APPROVALS.md)): `setApproval({ origin, on: ['topic:source'] })`.

1. Push a candidate to a different branch. Resolve conflicts in Git and push the revised proposal there. Branches other than the default one take no approval.
2. Ask for the merge, a push of a commit that is there already:
   `{ action: 'push', ref: 'refs/heads/main', newSha, expectedOldSha, expectedRevision, cas: true }`. `expectedRevision` is the ref's `opId` (null: the branch is new). A move away and back changes it, even when the commit is the same again.
3. The approval window reads both commits, shows every file that differs, and signs the entry with the approver's passkey.
4. Each replica checks that signature and compares both refs. Without an approval a push to the default branch, its deletion and another default branch are refused (`source:approval_required`).

Whoever holds a device can't put another program under a guarded topic either. A release line that the log follows still brings its releases. An approval of a merge says nothing about publication: guard the page's branch too
(`branch:main`), and ask for both in one window.

## Hosted package releases

The [release workflow](../.github/workflows/release.yml) submits the eleven
npm archive hashes to the team authority from protected main. The matching
Tendriller build must pass staging before publication. The registry check
reports the same candidate back to the server. Retries reuse identical
archive bytes. Configure the public `RELEASE_CHANNELS` value in the main-only
`release` environment as described in
[release administration](https://github.com/werg/tendriller/blob/main/docs/RELEASE_ADMINISTRATION.md).
Review the pinned Tendriller verifier in both package workflows together.
The hosted service signs Chronolog exports directly and keeps source on GitHub.

## Application-managed release logs

The `@chronolog/pack` API creates a log with co-located source, builder,
package and release topics. Its release client stages entries, records build
claims and audits, and approves a candidate by ID. Once there are maintainers, a
change of the roster or of any other setting takes as many of them as a release:
each submits the same `configure`, and the last one that is needed makes it so.
The acts that ask for `bind` can be given a word of the app's own in its place, on each of these topics: `config: { policy: { word } }` ([who may](RIGHTS_IN_PROGRAMS.md#a-word-in-place-of-bind)).
Never put maintainers' secret keys into CI. Rebuild candidate evidence after a
change. Source protection and log membership have their own recovery steps.

A release stands in the log's state at `['topic', 'releases', 'streams', stream, key]`,
where `stream` is `channel/dev`, `channel/staging` or `channel/production`. Whoever is
to know of it gets its values with a short proof:

```ts
const notes = ['topic', 'releases', 'streams', 'channel/production', 'std/notes']
const shown = await releases.show('/', ['pkgRef', 'revoked', 'seq', 'version'].map(field => ({ path: [...notes, field], taker: null })))
```

The reader believes the signers of the release log's states, and nobody who hands the
row on ([SHOWN](SHOWN.md)). Its genesis says who they are and how many it takes.

A page whose bindings follow the line puts new releases in by itself ([SHOWN](SHOWN.md) §3). For that a release says all that a binding takes from it: `pkgRef`,
`exportName`, `imports`, the `builtins` and the interpreter it needs, and how it goes on from the state that is there. The program makes `code` of it, the
hash that the page compares. `yank` takes a `reason`, which the pages that run the release show their people.

`docs/RELEASE_ADMINISTRATION.md` in the Tendriller repository describes its host and kit
deployment checks.

## The log and its streams

One canonical `openRead` Chronolog log (pinned by genesis `logId`) places four coordinated topics
inside **one shared domain**, the log's root (public on public channels; read by one key group on
private org channels). Sharing a domain is required so one
write can read and change all four topics in a single settled fact:

1. **`source` (`chronolog/source`):**
   * `refs/heads/main` (development tip),
   * `refs/heads/staging` (release candidate / soak branch),
   * `refs/heads/production` (stable release branch),
   * `refs/tags/v*` (signed immutable release tags),
   * `refs/proposals/<id>` (on-log pull/merge proposals with review state),
   * `refs/releases/<channel>` (Git ref mirroring each channel’s live commit SHA),
   * `refs/notes/derivations` & `refs/notes/audits` (lossless Git notes linking commit SHAs to
     `drvRef`s and audit attestations).
2. **`builders` (`chronolog/builders`):** Trusted reproducible build deciders, staging verifiers,
   audit verdicts (`pass` / `fail` + reproducer traces), challenges, and sanctions.
3. **`packages` (`chronolog/registry`):** Versioned `chronolog-pkg/v1`, `chronolog-tree/v1`, WASI
   `/pkg/*` packages, and revocations.
4. **`releases` (`chronolog/release-channel`):** Channel promotion ledger, M-of-N maintainer
   approvals, soak criteria, advisory records, and the streams.

Its state holds three streams, and more where a project wants them (`channel/lts`, `channel/canary`):

| Stream | Trigger & Gate | Followed by |
| --- | --- | --- |
| **`channel/dev`** | Fast-moving: auto-published on green `main` CI derivation (`wasi-proc-v3` build + unit/conformance suite); single maintainer or CI decider | Dev workspaces, local testbeds, bleeding-edge opt-in logs |
| **`channel/staging`** | Release candidates: maintainer promotion of a green `main` commit + full cross-runtime conformance matrix (Node, browser Worker, workerd) + reproducible Tier-1/Tier-2 build claims | **Staging hosts** (e.g. Tendriller staging), staging CLI binaries (`tendril upgrade --channel staging`), chaos/soak runners, canary pages |
| **`channel/production`** | Main release cycle: **promoted by reference (zero rebuild!)** from a soaked `channel/staging` commit once (a) M-of-N maintainer `anchor-quorum` approves, (b) ≥2 independent reproducible builders agree on identical `treeRoot`/`sha256` hashes, and (c) designated staging verifiers report passing soak verdicts with zero un-pardoned `fail` audits | Everybody |

Promotion moves exact artifacts by their content hash and builds nothing again, so what was tested in staging is what ships. An
organization can have a release log of its own, public or private, that takes releases over from another one.

## Checks before production, and going back

Staging followers (staging hosts, chaos harnesses, canary workspaces, independent rebuilders) can
optionally write what they found (`kind: 'audit'`, `verdict: 'pass' | 'fail'`,
referencing the exact `drvRef` / `treeRoot` / `commitSha` + deterministic reproducer trace) back to
the Release Channel Log’s `builders` topic:

* Production promotion checks `builders` state deterministically: a staging candidate is
  `promotion-eligible` only when required builder parity (≥2 independent matching `build` claims)
  and required staging soak verdicts (`pass`, zero un-pardoned `fail`) are present on-log.
* **Schema-safe emergency rollback (`chronolog release yank <version> --to <known-good>`):**
  Publishes a new monotone entry `seq = N + 1` pointing back to `<known-good>` with
  `security: 'critical'` and marks `seq = N` `revoked: true`:
  * Every release entry records `stateSchemaVersion` and `compatibleSchemaVersions[]`.
  * Where `seq = N` already converted the state to a version that `<known-good>` cannot read, the entry has to
    bring a `migrationProgram` that converts it back.

## One entry for source, packages and releases

`source`, `builders`, `packages` and `releases` share the domain above. So one write can advance `source` (`refs/heads/staging` or `refs/heads/production`, and
`refs/releases/<channel>`), record the release in `packages`, and advance `releases`: `releases` sends the other two what they are to do in its `applies`, and
all three change in a single
settled fact, so the three never disagree.

## Programs beside a release

- **What is new for a page** (`chronolog/upgrade-planner`): a query program that takes the releases a log was shown and what runs there, and answers with
  one plan: what may come in, what still waits, what was changed here and needs a merge, notices, and a newer command-line program.
- **Merging a template that was changed here:** a pinned `wasi-proc-v3` derivation gets the common base, the page's own version and the new one, and
  merges line by line. A clean merge that passes its tests becomes a preview release. Anything else names the places in conflict.
- **Converting the state:** a release that needs another form of the state names a `migrationProgram`: a QuickJS module whose default object has
  `derive`, or a `wasi-proc-v3` command. It gets `{ state, fromSchemaVersion, toSchemaVersion, topicConfig }` and answers `{ passed: true, state }`.
  A test program (`testPkgRef`) can check the new state first. What happens with it stands in [SHOWN](SHOWN.md) §3.

## Programs outside a log

1. **Channel-aware outer-shell upgrades (`tendril upgrade`, `chronolog upgrade`, `home-bundle`):**
   * Both CLI binaries and host deployment pipelines pin the Release Channel genesis `logId` and
     select a stream (`channel/production` by default; `--channel staging` or `--channel dev` for
     staging/dev environments).
   * `tendril upgrade` verifies downloaded binary archives strictly against the quorum-settled
     `shell/tendril-cli/<platform>` `sha256` (backed by ≥2 independent builder claims), replacing
     raw HTTPS `SHA256SUMS` trust.
   * Staging Tendriller hosts automatically track `channel/staging` (and post signed soak audit
     verdicts); production Tendriller hosts track `channel/production`.
   * `home-bundle` automatic updates verify against `template/home`'s `manifestHash` and `treeRoot`
     from the Release Channel Log.

## Pushing Updates, Proof-Carrying Advisories, and Agentic Upgrades

Pulling from a release log alone is not enough when a flawed or vulnerable build is already deployed across installed replicas: a replica may not keep the release channel log open, may sit behind a peer mesh without direct release-server contact, or may be operated by an autonomous agent that needs structured machine-actionable instructions before changing live state.

### Proof-carrying update push envelopes (`chronolog-update-push/v1`)

Every release entry on `chronolog/release-channel` carries a canonical `entryHash`, and every advisory published via `publishAdvisory` carries a canonical `advisoryHash` alongside structured fields (`severity: 'critical' | 'security' | 'recommended' | 'info'`, `kind: 'release' | 'yank' | 'security-advisory' | 'rollback' | 'deprecation'`, `targetKey`, `affected: { key, versions, hashes, minSeq, maxSeq }`, `targetVersion`, `targetRef`, `rollbackTo`, `requiresMigration`, `actionHint`, `expiresAtMs`, `supersedes`).

Any device or tool with the release log open exports a compact, portable `UpdatePushBundle` (`ReleaseChannelClient.exportPushBundle` or `createUpdatePushBundle`):

```ts
const bundle = await channel.exportPushBundle({
  stream: 'channel/production',
  key: 'pkg/notes',
  includeCas: true, // optional inline CAS artifact closure for offline/P2P delivery
})
const wireBytes = await encodeUpdatePushBundle(bundle!)
```

The bundle pairs the structured release/advisory payload with one self-introducing `shown` proof from the release log's root domain `/` (covering `seq`, `revoked`, `security`, `publishedAtMs`, and `entryHash` or `advisoryHash`, plus `code`/`reason` for followed bindings). **There is zero trust in the courier**: any peer, relay, host, webhook, or agent can push `wireBytes` to an installed replica, and `verifyUpdatePushBundle(wireBytes, { channelLogId })` checks the quorum-signed proof directly against the pinned Release Channel genesis `logId`, verifies the whole payload against the `entryHash`/`advisoryHash` in the proof (a bundle whose proof leaves it out is refused), checks that `kind` is what the payload says, verifies every inline CAS node hash, and deterministically rejects forged, wrong-channel, unquorumed, expired, or stale/replayed (`seq <= lastSeenSeq`) bundles (`PUSH_CHANNEL_MISMATCH`, `PUSH_PROOF_INVALID`, `PUSH_QUORUM_INSUFFICIENT`, `PUSH_PAYLOAD_MISMATCH`, `PUSH_STALE_SEQ`, `PUSH_EXPIRED`, `PUSH_CAS_HASH_MISMATCH`). The CLI exposes the same verifier via `chronolog release verify-push --bundle <file.cbor> --channel-log-id <64-hex>`, and pairs verification with `buildAgenticUpgradePlan()` via `chronolog release plan-push --bundle <file.cbor> [--bundle ...] --channel-log-id <64-hex> [--installed <state.json>] [--allow-auto-apply]` (exiting `2` if any installed build is `halted-yanked`, `1` on verification failure, `0` otherwise).

### Active push delivery, peer gossip, and `watchUpdates`

Installed replicas and agents subscribe to one or more pinned release channels with `watchUpdates()` backed by a persistent `UpdateInbox`:

- **Live release channel sync (`releaseSessions`):** exports and ingests newly signed releases and advisories as soon as quorum signs them.
- **Peer-to-peer signal push (`signalSessions` + `pushUpdateOverSignals`):** receives proof-carrying `UpdatePushBundle`s pushed over `app.signals` (automatically chunking bundles larger than 32 KiB) so replicas with zero direct contact to the release server still learn of critical yanks and rollbacks immediately from any peer. Setting `gossip: true` forwards verified critical advisories and yanks across the peer mesh.
- **HTTP / custom poll fallback (`pollFetch` + `pollIntervalMs`)** and **direct injection (`watcher.ingest`)** for webhooks, host headers, and MCP tools.

`UpdateInbox` persists verified entries, bundles, monotonic per-key `seq` high-water marks, and `SourceRecord` signer-step state in a `BytesStore`, emitting typed `UpdateNotification` events tagged with `affectedInstalled` and `receivedVia`. A channel whose signers signed two states for one time counts for nothing from then on (`PUSH_SOURCE_ENDED`, also after a restart); `inbox.ended(channelLogId)` says why, and `inbox.trustAgain(channelLogId)` takes it again once somebody looked at it.

### Agentic upgrade planning and safe execution loop

`buildAgenticUpgradePlan()` connects verified `UpdateInbox` entries and advisories to a live `LogApplicationSession`'s bindings, seals, schemas, and `AgenticUpgradePolicy`:

| Classification | Meaning |
| --- | --- |
| `auto-apply-safe` | Compatible schema (or verified `migrationProgram`), unsealed, not detached, non-breaking or critical yank rollback. |
| `needs-approval` | Major version bump, custom/detached template needing 3-way merge, extra builtins required, or soaking release. |
| `blocked` | Sealed binding (`TRACK_BLOCKED_BY_SEAL`), missing schema migration, or interpreter mismatch. |
| `halted-yanked` | Installed build matches a revoked release or critical yank advisory with no safe automated replacement. |

Entries without a proof (`importedEntries`) are classified too, but only an explicit `approve: true` applies them.

Each plan includes structured `notifications` JSON (exact severity, urgency, verification root/entry/code hashes, `autoApplyPermitted`, and `nextCommands`) designed for coding and autonomous agents. `applyAgenticUpgrade()` enforces policy and runs a safe three-step execution loop:

1. **Isolated snapshot dry-run (`dryRunAgenticUpgrade`):** hydrates CAS artifacts into an ephemeral in-memory CAS, runs any `migrationProgram` (and `testPkgRef`) on the live topic's current state, binds the candidate reducer in an isolated in-memory log, and executes an optional `dryRunProbe`. Any failure aborts with `outcome: 'refused-dry-run'` while leaving the live log untouched.
2. **Atomic apply:** hydrates and publishes verified CAS artifacts and applies the upgrade (preferring the log's own `follows` + `shown` release-line rebind when applicable so non-admin writers and deterministic on-log state conversion work identically on every replica). An upgrade that converts state needs that line: an administrator's rebind leaves the state as it is, so there it is refused.
3. **Post-upgrade verification & automatic rollback:** runs `verifyPostUpgrade`; if it fails, automatically restores the pre-upgrade binding (unless the upgrade converted the state, which the program before couldn't read) and records the entire lifecycle as a persisted `UpgradeAuditRecord` (`readUpgradeAuditTrail`).
