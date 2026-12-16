# Sovereign updates: Chronolog-as-Git dev → staging → production, release channel logs, cross-log auto-updating, and on-log VM upgrades

This document describes the target architecture as of 2026-12-15. It is not a production deployment record.
Builds on [Sovereign domains](SOVEREIGN_DOMAINS.md), [One authority model](AUTHORITY_MODEL.md),
[Log templates](TEMPLATES.md), [Verified observations](PAGE_OBSERVATIONS.md),
[Peer-to-peer page logs](PAGE_PEERS.md), [Packages and derivations](PACKAGES_AND_DERIVATIONS.md),
[Derivations, claims, challenges and sanctions](DERIVATIONS.md), and
[Deterministic WASI processes](WASI_PROCESSES.md).

## Protected Git merges in the source topic

A repository is one topic bound to the `sourceRepo` export of
`chronolog/source`. Bind the same program to other topics to give them
independent commits, refs and approval policies. The release channel's own
source repository is the topic named `source`. Keep the private administration
interface on a separate log from publicly readable release evidence.

An administrator submits `{ action: 'protectMain', mode: 'dual', server, recovery }`
before accepting writes. The server is a distinct ML-DSA-65 public key in
lowercase hex. Dual control pins the enrolling device as the author. Server
mode (`mode: 'server'`) allows any otherwise authorized writer to present a
service approval. Without enrollment the ordinary branch policy applies.
Enrollment requires a distinct offline ML-DSA-65 recovery public key and fixes the mode.
A current administrator on the replacement device queries
`{ kind: 'recoveryReview', topic, owner, server, recovery }` with their own
public key and a fresh offline key. Independently check the log, topic, revision
and fingerprints. The current offline signer signs the UTF-8 message
`chronolog/source/recover/v1:` followed by the lowercase SHA-256 of the canonical
review body. Submit only `{ action: 'recoverMain', server, recovery, signature }`
from the reviewed device. This replaces the policy keys, consumes the revision
and invalidates prior receipts. It neither admits a new administrator nor
restores encrypted data. Keep a second enrolled administrator available. Separately
seal the topic's `bind` authority to prevent program replacement. A seal is
permanent. Preserve the keys and test recovery before choosing it.

1. Push a fast-forward candidate to a different branch. Resolve conflicts in
   Git and push the revised proposal there.
2. Query `{ kind: 'mergeReview', from: 'refs/heads/review', topic, author }`
   using the actual repository topic and submitting device key. Review the
   returned commits and tree. The message commits to the log, topic, policy
   revision, author, both ref revisions and content. A move away and back
   invalidates the review even when the commit hash matches.
3. The service authenticates confirmation of that exact message. It signs
   the UTF-8 bytes of `message + ':' + issued` with its pinned ML-DSA-65 key.
   The integer issuance time is in milliseconds. Each replica checks a
   five-minute interval against the operation's effective time. This bounds
   logical time. The service separately enforces a real-time challenge timeout.
4. Submit a single update to the topic with
   `{ action: 'mergeMain', ref: 'refs/heads/main', from, message, issued, signature }`.
   The signature is lowercase hex. The reducer reconstructs the message and
   checks both refs before persisting the fast-forward. Direct pushes,
   deletion and default branch changes are refused while protected.

Replicas trust the service to verify the second factor. A merge authorizes
the source change only. Page publication, authority changes, build attestations
and release promotion have separate policies. An agent should wait for the
settled outcome before initiating dependent work.

## What operators must provision

In owner-managed mode the creator configures `ownerCI` with its own public
key. A distinct writer is the sole builder, staging verifier and release
signer. The owner grants `bind` on `topic:release-export` only. This permits
that genesis signer to publish verified unrotated quorum cuts for staging and
production in the release domain. It grants no page administration. A fresh
log and independently distributed pins are required to replace that delegation.
This mode trusts CI to sign correct builds. It provides no independent second
build or human staging review. The default multi-party policy still requires
at least two builders.

The [release workflow](../.github/workflows/release.yml) packages the eleven
npm distributions and uploads a review manifest. The Tendriller team uses
separate Chronolog source logs for each product. Each publishes signed staging
and production views. In the protected `release` environment, selecting
`RELEASE_MODE=owner-ci` lets the pinned verifier stage the package manifest
on main with `CHRONOLOG_RELEASE_EXECUTOR`. Only the approved main commit may
advance delegated release refs. Tendriller CI verifies the combination on
staging and promotes the signed pair. The approval job checks both views against the
live staging service, its sealed Tendriller manifest and the exact local npm
archives. The publisher checks the archive digest before using npm OIDC.
Only byte-identical versions can be reused after a partial publish.

Follow [release administration](https://github.com/werg/tendriller/blob/main/docs/RELEASE_ADMINISTRATION.md#choose-the-release-policy)
to enroll both logs and review candidates in Team Home. Pin their public IDs
and RPC URLs in both repositories. Review the verifier checkout SHA separately
when upgrading release logic. Each release log needs an independently
distributed genesis ID and a reachable log service. Without delegation,
enroll maintainers with distinct signing devices, independent builders and
staging reviewers. Application subscriptions remain a separate step. The deployment operator should record the source log ID,
stream, cut time and view root alongside the exact artifact hashes.

The `@chronolog/pack` API creates a log with co-located source, builder,
package and release topics. Its release client stages entries, records build
claims and audits, and approves a candidate by ID. Authorizing an exported
view is a separate step. Each signer should derive the full ordered view from
its own replica, verify the artifact bytes and policy, and sign the same cut.
Collect detached signatures. Never consolidate maintainers' secret keys in CI.
After the initial maintainer roster is set, the reducer refuses another
`configure`. To replace a signer, submit `rotate` with a certificate for the
next authority sequence signed by the outgoing quorum. The roster size and
threshold stay fixed. Verify the complete chain against genesis and check
the current roster on each signing device. Rebuild candidate evidence after
rotation. Source protection and log membership have their own recovery steps.

Tendriller's `docs/RELEASE_ADMINISTRATION.md` describes its host and kit
deployment checks. A host binary or workspace upgrade does not subscribe
application reducers. To opt in, pin the correct artifact keys at creation,
run the follower below and check the page's actual rule and applied version.
Treat a missing publisher, rule, or running follower as an incomplete rollout.
For a first-party deployment, require all three before advertising automatic
updates. The examples below use caller-supplied log IDs.

## Using the tracking APIs in this repository

Create a page with an explicit source log ID. The creator signs the initial rule for
the track named `main`. Supplying `track: 'none'` or omitting the option leaves the log
independent. No official source ID is hardcoded. A track follows production by
default. Verifier rotation requires explicit inclusion of `verifier` in `scopes`.

```ts
const genesis = await createLog(host, {
  creator,
  domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
  track: { sourceLogId, keys: ['std/notes'], delayMs: 60_000 },
})
const page = await LogApplicationSession.open({ genesis, host, identity: creator, store: pageStore })
// Bind notes to its starting module before connecting. Include version and stateSchemaVersion
// in the binding config when the rule or release requires them.
const pool = new ChannelFollowerPool({ store: deviceChannelStore })
const connection = await pool.connectTrack(page, 'main', { host: releaseHost, paranoid: true })
try {
  await connection.refresh()
} finally {
  connection.release()
  await pool.close()
  await page.close()
}
```

Share the pool across pages and keep the connection open while following updates.
The connection checks the source immediately and periodically. Polling ignores external
hints. For manual delivery use `followTrack`, `checkNow` and `relayTo`. A caller that
already handles imports can call `activateMatureTracks(page, 'main')` after the page
advances its own finalized authority time. An unsigned clock reading cannot release a soak.

A private quorum channel uses a `targetPrivateDomain` and a source `privateGroupId`,
`privateEpoch` and `readEncrypted` callback. Use `sealChannelPayload` to prepare a
source checkpoint. Reserve `chronolog.track.<destination-group>` in the destination
domain. The first relay needs permission to bind the mailbox and declare the import.
Members use `readPrivateTrack` to verify its encrypted proofs against the public
commitment. Public authority sees the track configuration, including key selectors,
so use broad prefixes for sensitive names. Private proofs never update public bindings.
Private relay currently supports quorum cuts only.

A QuickJS migration exports a default object with a `derive` method. Its output CAS
node holds JSON with `passed: true` and `state`. WASI migrations write the same JSON
to standard output. An optional test program checks the new state before installation.
The track register describes the release selected by authority. Check
`page.session.interruptedFolds` before treating it as executable on this device.
Missing artifacts are retried on sync. A failed migration leaves the previous state
intact and stops the affected fold.

## 1. Goal and architectural thesis

Chronolog already makes **in-log** changes self-sovereign: a log can rebind topic reducers
(`rebindTopic`), seal bindings (`seal`), rotate finality verifiers, proof verifiers, authority rules,
and domain privacy, replicate rotated program bodies over WebRTC (`body-want`), store lossless Git
repositories (`chronolog/source`), and run deterministic compilers inside on-log `wasi-proc-v3`
reducers (`tendriller-page-build/v3-wasm`).

Today, however, **development, release promotion, update discovery, advisory propagation, and
outer-shell verification** remain split across host-trusted or manual pipelines:

| Layer | Today | What this design replaces it with |
| --- | --- | --- |
| Source development & release pipeline | GitHub repo + manual release scripts + host D1 changelog compilation | **Chronolog-as-Git** (`chronolog/source` + `git-remote-chronolog`) with branch-scoped authority, on-log CI derivations, and atomic `dev → staging → production` promotion on Chronolog itself (GitHub optional lossless mirror) |
| Software & security advisories | Host D1 `system_broadcasts` signed by host-managed keys refreshed from the same origin | Quorum-verified `advisory/*` entries in a **Release Channel Log** (`chronolog-release-view/v1`), verified via Prolly prefix/range proofs (no silent omission at a cut); D1 kept only for host-local operational notices |
| Outer-shell CLI / kit / `home-bundle` / host bundles | `tendril upgrade` trusts HTTPS `SHA256SUMS`; `home-bundle` requires an out-of-band `manifestHash` | Quorum-settled `shell/*` and `template/home` entries in the pinned Release Channel Log with ≥2 independent reproducible builder claims |
| Cross-log `import` cuts & verification | Single-signer `ExportedViewCut` (`creatorPublicKeyHex`); `import` only ingests `grants` (`chronolog-delegation-view/v1`) | Unified `ExportedViewCut` (`v: 2`) supporting **both** M-of-N `quorum` (1-of-1 for single-exporter views, with complete signed rotation transcripts) and `chronolog-release-observation/v1` (anchored replay or RISC Zero `page-proof/v1`) + **selective Prolly inclusion and prefix/range proofs** |
| Cross-log outbox & followers | `chronolog.outbox` rejects `to: '*'`; `PageFollower` uses ephemeral `MemoryBytesStore` and timer polling; `subscribeToForeignExport` has no live push loop | Broadcast `to: '*'` / `channel:<name>` outbox deliveries + shared, durable, checkpointed **`ChannelFollowerPool`** supporting public **and private (encrypted org)** channels with a strict confidentiality boundary, live push, Paranoid polling, and WebRTC cut gossip |
| Page updates & diverged merges | Fast-forward browser banner + manual CLI/agent handoff for diverged forks and migrations | **Default `policy: 'auto'` across all self-sovereign components** via governed, source-pinned `track` rules + in-VM `wasi-proc-v3` clean 3-way merges/rebuilds and locally instantiated `auto-drv` state migrations |
| Runtime SDK (`/_tendril/sdk/*`) | Host-served ES modules trusted by origin | CAS-pinned `pkg/tendriller-sdk` (`chronolog-tree/v1`), with host HTTP & Service Worker acting purely as untrusted byte caches |

**Core thesis:** Chronolog’s outer shell becomes a **minimal, boring, slow-moving hypervisor**
(crypto + QuickJS-NG + `wasi-proc-v3` + SQLite-CAS + storage + transport + pinned Release Channel
genesis `logId`). Everything above it—including **Chronolog’s own development, staging, production
releases, templates, WASI tools, SDKs, advisories, clean merges, and migrations**—lives on
Chronolog, propagates automatically across logs and peers, and verifies end-to-end without trusting
any host.

---

## 2. Sovereignty boundary: on-log vs. outer shell

| Layer | On-log (self-sovereign, auto-updatable) | Outer shell (minimal hypervisor, verified against Release Channel Log) |
| --- | --- | --- |
| **Source & release governance** | Canonical `chronolog/source` Git repo (`dev`/`main`, `staging`, `production`, `refs/proposals/*`, `refs/releases/*`, `refs/notes/*`), `chronolog/registry`, `$builders` derivations & claims, `channel/dev`, `channel/staging`, `channel/production` exported views | Optional bidirectional lossless GitHub mirror (`chronolog source mirror`) |
| **Code, tools, UI, SDK & advisories** | `std/*` reducer modules, `pkg/*` WASI tools & `/_tendril/sdk/*` trees, `template/*` UI releases & bindings, `verifier/*` finality/proof WASMs, `advisory/*` software advisories & deprecations | Ephemeral host-local operational notices (this host’s outage, maintenance window, billing/account notices) |
| **Builds, merges & migrations** | On-log `chronolog/upgrade-planner` query; `wasi-proc-v3` page builds, clean 3-way template merges onto preview branches, and locally instantiated `auto-drv` state migration derivations (`chronolog-drv/v2`) | Conflict resolution requiring human/agent judgment; reproducible native outer-shell binary builds (`tendril-<os>-<arch>`, Worker bundles) attested by ≥2 independent builders |
| **Execution & invariants** | Pinned reducers, finality verifiers, proof verifiers, authority rules & narrowing hooks | ML-DSA-65 / ML-KEM-768 / AES-GCM / SHA-256, QuickJS-NG, `wasi-proc-v3` host, SQLite-CAS, Worker key isolation, kernel safety invariants (`SOVEREIGN_DOMAINS.md` Principle 5) |
| **Transport & acceleration** | Declarative `import` + `track` authority state; WebRTC cut gossip & peer-mesh CAS serving for tracked cuts | WebRTC/ICE/TURN, HTTP/WS relays, R2/D1/IndexedDB storage, untrusted wake-up hints, CDN byte caches, custody/rate-limit/abuse gates |

### Hard safety invariants (unconditional, even with default `policy: 'auto'`)

1. **No silent governance takeover.** Default `track` never auto-rotates `authority_rules`, role
   definitions, or `domain_finality` committees unless a log’s `govern` holders explicitly opt in.
   Tracked source identity `(sourceLogId, domain, viewName, authPolicy)` is pinned by `govern` and
   cannot be redirected by `bind`.
2. **Local sovereignty always wins.** Any local `rebind`, local source commit, or `seal` on a
   tracked component immediately detaches that component from direct auto-apply (shifting it to
   in-VM preview merge or advisory mode; sealed targets are never modified).
3. **Monotonicity and rollback resistance.** Imported channel cuts (`cutTimeMs`, `authoritySeq`)
   and per-key release sequences (`seq`) never move backwards. Emergency rollbacks work by
   **monotonic roll-forward** (`seq + 1` pointing to the prior known-good artifacts with
   `security: 'critical'` and the bad `seq` marked `revoked: true`), gated on schema compatibility
   or a reverse migration program.
4. **Completeness at cut vs. global freshness.** Prefix subscriptions (`std/*`, `advisory/*`,
   `pkg/*`) are authenticated by **Prolly range proofs** against `cut.viewRoot`, so no host or
   relayer can omit an entry *at that cut*. Because a host can still withhold an entire newer cut
   (availability/eclipse), freshness is defended separately via multi-source discovery, WebRTC cut
   gossip, and explicit `channel_stale` reporting (§5.2, §5.5).
5. **Deterministic execution via fold interruption (never CAS-dependent divergence).** A tracked
   binding transition commits at its exact authority position on every replica. If a replica lacks
   the new cut’s CAS subgraph, its domain fold **interrupts cleanly** (`interruptedFolds` /
   `missingCasDependencies()`) until the bytes arrive—it **never** folds subsequent facts under the
   old reducer. Meanwhile, the UI / read layer (`createLiveView`, Service Worker) may continue
   serving its last complete snapshot with an explicit stale/updating indicator.
6. **Strict partition confidentiality.** Private Release Channel entries, proofs, and migrations
   never leak into public authority facts (§4.1).
7. **Paranoid silence.** Paranoid logs register zero host watches, send zero host hints, and verify
   the exact same channel cuts directly or over peers.

---

## 3. Chronolog-as-Git: development, staging, and production on Chronolog

Developing, staging, and shipping Chronolog itself (as well as Tendriller, official templates, and
third-party ecosystems) runs natively on **one canonical Source + Release Channel Log** per project
(plus optional downstream public or private Org Channel Logs).

### 3.1 Canonical log layout (Dev → Staging → Production)

One canonical `openRead` Chronolog log (pinned by genesis `logId`) places four coordinated topics
inside **one shared domain** (`domain: 'release'`, public on public channels; one shared private
key-group domain on private org channels). Sharing a domain is required so multi-topic `applyFrom`
facts can read and write all four topics atomically in a single settled fact:

1. **`source` (`chronolog/source`, upgraded — see §3.3):**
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
   approvals, soak criteria, advisory records, and the pure deterministic projection that computes
   the exported `chronolog-release-view/v1` entries directly from settled facts in `domain: 'release'`
   (no `chronolog:derive` or foreign imports inside the view projection itself, so
   `chronolog-release-observation/v1` replay and proof certificates can verify it cleanly).

From this single pinned `logId`, the log exports **three canonical `chronolog-release-view/v1`
streams** (plus optional custom streams such as `channel/lts` or `channel/canary`):

| Stream (`viewName`) | Trigger & Gate | Followed by |
| --- | --- | --- |
| **`channel/dev`** | Fast-moving: auto-published on green `main` CI derivation (`wasi-proc-v3` build + unit/conformance suite); single maintainer or CI decider; `delayMs: 0` | Dev workspaces, local testbeds, bleeding-edge opt-in logs |
| **`channel/staging`** | Release candidates: maintainer promotion of a green `main` commit + full cross-runtime conformance matrix (Node, browser Worker, workerd) + reproducible Tier-1/Tier-2 build claims; `delayMs: 0` | **Staging hosts** (e.g. Tendriller staging), staging CLI binaries (`tendril upgrade --channel staging`), chaos/soak runners, canary pages |
| **`channel/production`** | Main release cycle: **promoted by reference (zero rebuild!)** from a soaked `channel/staging` commit once (a) M-of-N maintainer `anchor-quorum` approves, (b) ≥2 independent reproducible builders agree on identical `treeRoot`/`sha256` hashes, and (c) designated staging verifiers report passing soak verdicts with zero un-pardoned `fail` audits | **All default production Chronologs**, production Tendriller hosts, production `tendril` binaries, agents, and browsers |

**Why three streams on one canonical `logId` works so well:**
* Switching any log, host, or CLI between `dev`, `staging`, and `production` changes **only**
  `viewName` (`channel/staging` ↔ `channel/production`)—guarded by `govern`—while keeping the exact
  same pinned `sourceLogId` and Git commit lineage.
* Promotion `dev → staging → production` moves **exact verified artifacts by content hash** (zero
  rebuild between staging and production), so what was tested in staging is bit-for-bit what ships
  to production.
* Organizations and downstream forks clone/fork the canonical log to run their own **public or
  private Org Channel Log** (`Official channel/production → Org channel/staging → Org channel/production → Team/Personal Page`),
  adding internal packages, org templates, or internal soak policies with the exact same mechanism.

```mermaid
flowchart LR
  DEV["Git Push to main\n(git-remote-chronolog)"] -->|"on-log wasi-proc-v3 CI\n+ derivation claim"| CDEV["channel/dev\n(dev workspaces)"]
  CDEV -->|"maintainer stage +\nconformance matrix"| CSTG["channel/staging\n(staging hosts, chaos, canaries)"]
  CSTG -->|"staging audit verdicts\n+ >=2 reproducible builders\n+ M-of-N quorum"| CPROD["channel/production\n(default auto-updating logs,\nprod hosts, CLI, browsers)"]
  CPROD -->|"optional multi-hop\n(public or encrypted)"| ORG["Org / Team Channel Log\n(private or public)"]
  ORG -->|"import + Prolly proofs + track"| PAGE["Downstream Pages & Agents"]
  CPROD -->|"import + Prolly proofs + track"| PAGE
```

### 3.2 Staging soak, audit verdicts, and schema-safe emergency rollback

Staging followers (staging hosts, chaos harnesses, canary workspaces, independent rebuilders) can
optionally publish signed `chronolog-attestation/v1` records (`kind: 'audit'`, `verdict: 'pass' | 'fail'`,
referencing the exact `drvRef` / `treeRoot` / `commitSha` + deterministic reproducer trace) back to
the Release Channel Log’s `builders` topic:

* Production promotion checks `builders` state deterministically: a staging candidate is
  `promotion-eligible` only when required builder parity (≥2 independent matching `build` claims)
  and required staging soak verdicts (`pass`, zero un-pardoned `fail`) are present on-log.
* **Schema-safe emergency rollback (`chronolog release yank <version> --to <known-good>`):**
  Publishes a new monotone entry `seq = N + 1` pointing back to `<known-good>` with
  `security: 'critical'` and marks `seq = N` `revoked: true`:
  * Every release entry records `stateSchemaVersion` and `compatibleSchemaVersions[]`.
  * If the downstream log’s current topic schema is listed in `compatibleSchemaVersions`, the
    roll-forward rollback applies automatically.
  * If `seq = N` already ran a forward state migration to a schema version not compatible with
    `<known-good>`, the rollback entry must supply a compatible reverse `migrationProgram` (§7.3)
    to auto-apply; otherwise the target log **holds** (`TRACK_ROLLBACK_MIGRATION_REQUIRED`) and
    alerts admins/agents for explicit intervention or pre-migration snapshot recovery.

### 3.3 Required upgrades to `chronolog/source` & Git tooling

To host Chronolog’s own monorepo (and Tendriller / templates / WASI tools) comfortably on
`chronolog/source`, ship these exact upgrades:

1. **Native `git-remote-chronolog` (shared core with `git-remote-tendril`):**
   * Lives in `@chronolog/pack` (and bundled as a multi-call entrypoint in the standalone CLI
     binary), supporting `chronolog://<logId>`, `chronolog+https://<host>/<logId>`, and
     `chronolog+peer://<logId>` (direct P2P Git fetch/push over the WebRTC mesh).
   * `git-remote-tendril` becomes a thin URL/workspace resolver over `git-remote-chronolog`.
2. **Branch-scoped authority in `chronolog/source` (`AUTHORITY_MODEL.md`):**
   * Replace the stale v2 `ctx.topic('$publications')` lookup in `packages/materializer/src/std/programs/source.mjs`
     with native `ctx.can('write', author, 'branch:' + branch)` and program capabilities
     (`source.push`, `source.force`, `source.promote`, `release.stage`, `release.publish`).
   * Enforce protected branch policies directly in the reducer: e.g., `refs/heads/main` requires
     `source.push`, `refs/heads/staging` requires `release.stage` + passing `drvRef`, and
     `refs/heads/production` + `refs/tags/v*` require M-of-N quorum approval in `releases` (bound
     atomically via multi-topic `applyFrom` within `domain: 'release'`).
3. **Extended Git ref namespaces in `validRefName`:**
   * Allow `refs/proposals/*`, `refs/releases/*`, and `refs/notes/*` alongside `refs/heads/*`,
     `refs/tags/*`, and `refs/conflicts/*`.
   * Preserve lossless Git SHA-1 commit & tag identity so optional GitHub mirroring
     (`chronolog source mirror --remote github`) remains bit-for-bit identical.
4. **Monorepo-scale Git ergonomics:**
   * **Partial/lazy clone (`--filter=blob:none`) & sparse checkout:** Because `chronolog-source-tree/v1`
     already stores one CAS blob per directory and one per file, `git-remote-chronolog` serves tree
     objects eagerly and fetches file blobs lazily on checkout/diff—making cloning large monorepos
     fast and cheap.
   * **Transparent chunked push + atomic ref move:** Automatically split pushes exceeding
     `MAX_COMMITS_PER_PUSH` (64) into storing chunks and move the target ref (and optional release
     promotion via `applyFrom`) atomically on the final chunk.
   * **Fast incremental `git fetch`:** Drive `git fetch` from checkpointed `source` SQLite state
     plus commit-ancestry cursors so fetching 1 new commit costs O(1), not O(repo history).
5. **One-command developer & release affordances:**
   * `git push origin feat/x` → pushes feature branch; optional `-o ci` runs on-log `wasi-proc-v3`
     CI derivation and attaches the result under `refs/notes/derivations`.
   * `git push -o propose origin feat/x` → opens/updates an on-log proposal at `refs/proposals/<id>`.
   * `git push -o stage=staging origin main` (or `chronolog release stage <sha>`) → verifies CI
     derivation, advances `refs/heads/staging` + `refs/releases/staging`, and publishes the new
     `channel/staging` cut atomically.
   * `chronolog release approve <tag|sha>` → submits a maintainer quorum approval; once threshold +
     independent build parity + staging verdicts are satisfied, atomically advances
     `refs/heads/production`, tags `refs/tags/vX.Y.Z`, and publishes the quorum-signed
     `channel/production` cut.
   * **Self-hosting builds:** All Tier-1 JS/TS/WASM packages (`@chronolog/*`, std reducers,
     verifier WASMs, `/pkg/*` WASI tools, `/_tendril/sdk/*`) compile reproducibly inside
     `wasi-proc-v3` directly from the commit’s `treeHash` (`chronolog-tree/v1`). Tier-2 outer-shell
     artifacts (`tendril-<os>-<arch>` SEA binaries, Worker deployment archives) compile from the
     exact same pinned commit `treeHash` on ≥2 independent reproducible builders, posting signed
     `chronolog-attestation/v1` claims to the channel log.

---

## 4. Exported Release View (`chronolog-release-view/v1`) and confidentiality boundary

Each stream (`channel/dev`, `channel/staging`, `channel/production`, or custom org streams) is
published as an `order-keyed` Prolly tree exported view whose root is committed in `cut.viewRoot`:

| Key prefix | Payload (canonical CBOR/JSON) | Consumer |
| --- | --- | --- |
| `std/<specifier>` | `{ version, seq, commitSha, pkgRef, drvRef?, requiredInterpreter, stateSchemaVersion, compatibleSchemaVersions[], migration, migrationProgram?, security, publishedAtMs, revoked, mirrorHints? }` | Auto-updating `chronolog/*` imports on tracked topics |
| `pkg/<name>` | `{ version, seq, commitSha, pkgRef, libRoot?, drvRef?, runtime, requiredInterpreter, security, publishedAtMs, revoked, mirrorHints? }` | WASI `/pkg/<name>` mounts (`/pkg/tendril-build`, `/pkg/python3`) and CAS-pinned SDK (`pkg/tendriller-sdk`) |
| `template/<name>` | `{ version, seq, sourceLogId, branch, commitSha, treeRoot, entry, filesDigest, reducersDigest, drvRef?, manifestHash?, requiredInterpreter, stateSchemaVersion, compatibleSchemaVersions[], migration, migrationProgram?, security, publishedAtMs, revoked, mirrorHints? }` | Unmodified template pages, `home-bundle`, and org template chains |
| `verifier/<kind>/<name>` | `{ version, seq, commitSha, ref, profile, drvRef?, security, publishedAtMs, revoked, mirrorHints? }` | `finality` and `proof` `registry_entry` pins (explicitly delegated via `track.scopes`) |
| `shell/<product>/<platform>` | `{ version, seq, commitSha, sha256, treeRoot?, urls[], minProtocolVersion, interpreterRef, builderClaims[], security, publishedAtMs, revoked }` | `tendril upgrade`, `chronolog upgrade`, npm kit & host Worker bundle verification |
| `advisory/<id>` | `{ seq, kind, severity, audiences[], title, summary, body, docsPath, match, action, sunsetAtMs?, supersedes?, publishedAtMs, expiresAtMs?, revoked }` | Version-matched software/security advisories, deprecations, and changelogs |

Note on `migrationProgram`: an upstream release entry never names a single pre-baked
`migrationDrvRef` (because every downstream log has a different pre-migration state root). Instead
it publishes a pinned **derivation template** (`{ pkgRef, exportName?, profile: 'quickjs-inline' | 'wasi-proc-v3', limits, testPkgRef?, fromSchemaVersions[], toSchemaVersion }`), which each
downstream log instantiates locally against its own exact pre-migration state root (§7.3).

### 4.1 Private (key-group encrypted) channel confidentiality boundary

Chronolog’s authority domain is public (visible to blind hosts and all readers). Putting decrypted
entries, key names, Prolly proofs, or migration instructions from a private org Release Channel Log
into public authority facts would leak private org metadata. Private channels therefore enforce a
strict two-way partition boundary matching Chronolog’s existing private-domain and `$seals` rules:

| Boundary | Public channel → public/private target | Private org channel → private target domain |
| --- | --- | --- |
| **Public authority domain** | Holds `import` cut, Prolly `entries`/`ranges` proofs, and `track` rule; blind hosts and all replicas verify identically | Holds **only** an opaque commitment (`alias`, `sourceLogId`, opaque `sourceGroupId`, `cutTimeMs`, `viewRoot`, `auth` / `rotationChain`) plus a governed `track` rule naming the opaque target private domain. No entry keys, values, or proofs appear publicly |
| **Private domain verification** | N/A | A dedicated encrypted system topic (`chronolog.track.<group>`) inside the destination private domain stores the encrypted `entries`/`ranges` Prolly proofs and `migrationProgram` payloads, sealed under the destination’s key group. Members holding the destination key group verify every Prolly proof against the committed public `cut.viewRoot` inside the private domain’s fold; **blind hosts validate only the public cut’s quorum/observation authenticity and monotonicity** |
| **Artifact (`chronolog-enc-blob/v1`) delivery** | Public CAS (`chronolog-blob/v1` / `chronolog-tree/v1`) | Two supported modes: (a) **shared org key group** (destination members also hold the org channel key group via isolated source key slot, reading the channel’s encrypted blobs directly), or (b) **bridged re-encryption** (a member holding both keys verifies plaintext blobs inside the Worker and re-encrypts them under the destination’s key group before publishing the private domain’s cut fact, matching `preparePrivateRelease()`) |
| **Member revocation** | N/A | Removing a member from the org channel rotates the org key group (TreeKEM) and revokes access to future channel epochs; removing a member from a downstream private page rotates the page’s key group so the removed member cannot decrypt later relayed private cuts or re-encrypted artifacts |
| **Private source → public destination** | Allowed | **Refused by default (`TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN`).** Allowed only when a `govern` holder explicitly sets `declassify: true` on the `track` rule and an authorized bridging member explicitly re-publishes the selected release’s artifacts as public CAS blobs (never exposing unexported entries of the private channel) |

---

## 5. Cross-log following, inclusion, and communication extensions

All seven upstream Chronolog extensions are in day-one scope so cross-log updates, multi-hop
chains, and P2P propagation work seamlessly end-to-end.

### 5.1 Unified `ExportedViewCut`: complete `quorum` rotation chains & anchored `chronolog-release-observation/v1`

Every exported view cut in `log-signatures.ts`, `log-service-runtime.ts`, and `datalog-authority.ts`
uses the single unified `ExportedViewCut` (`v: 2`) format (a single-exporter cut is a 1-of-1
`quorum` cut with `authoritySeq: 0`):

```ts
export interface QuorumRotationCert {
  readonly authoritySeq: number           // strictly prev + 1
  readonly nextSigners: readonly string[] // distinct valid ML-DSA-65 keys
  readonly nextThreshold: number          // 1 <= nextThreshold <= nextSigners.length
  readonly effectiveAtMs: number
  /** >= prevThreshold distinct signatures from the previous active signer set. */
  readonly signatures: readonly { readonly key: string; readonly signature: Uint8Array }[]
}

export interface ExportedViewCut {
  readonly v: 2
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly cutTimeMs: number
  readonly viewRoot: string
  readonly auth:
    | {
        readonly kind: 'quorum'
        readonly authoritySeq: number
        /**
         * Complete contiguous rotation transcript from `held.authoritySeq` to `authoritySeq`
         * whenever intermediate rotations were skipped by an offline follower (empty when unchanged).
         */
        readonly rotationChain: readonly QuorumRotationCert[]
        /** >= active threshold distinct signatures from the signer set at `authoritySeq`. */
        readonly signers: readonly { readonly key: string; readonly signature: Uint8Array }[]
      }
    | {
        readonly kind: 'observation'
        /** `chronolog-release-observation/v1` certificate ref (anchored replay or risc0-page/v1 proof). */
        readonly certificateRef: string
        readonly profile: 'release-replay/v1' | 'release-proof/v1'
      }
}
```

* **`quorum` mode & offline rotation verification:**
  * Initial signer set and threshold are seeded from `sourceGenesis.authorityFinality` at `authoritySeq: 0`.
  * Each `QuorumRotationCert` in `rotationChain` must strictly increment `authoritySeq`, satisfy
    `1 <= nextThreshold <= nextSigners.length` with distinct valid ML-DSA-65 keys, and carry at
    least `prevThreshold` valid signatures from the previous signer set. Offline followers that
    missed N rotations verify the contiguous chain from their held `authoritySeq` to the new cut in
    one pass (and reject gaps or non-monotone sequences with `AUTHORITY_ROTATION_CHAIN_INVALID`).
  * **Checkpoint bootstrap:** A verified channel checkpoint (`installCheckpoints`) commits the
    settled `(authoritySeq, activeSigners, threshold)` at `throughMs`, so cold-starting followers
    do not need to replay historical rotations from genesis.
* **`observation` mode (`chronolog-release-observation/v1`) and explicit trust assumptions:**
  * Standard `chronolog-page-observation/v1` only proves correctness over *a covered set of facts*
    and excludes derivations/foreign imports (`PAGE_OBSERVATIONS.md`).
  * Define a dedicated **`chronolog-release-observation/v1`** profile committing to:
    `{ sourceLogId, domain: 'release', viewName, authorityCutThroughMs, domainCutThroughMs, anchorChain, projectionProgramRef, coverage, viewRoot }`,
    verified by either `release-replay/v1` (replaying the pure `releases` projection over the
    covered finalized facts, which uses no `chronolog:derive` or foreign imports) or
    `release-proof/v1` (RISC Zero `page-proof/v1` proof of the exact same projection).
  * `anchorChain` carries the source settlement signers’ anchor statement chain proving that
    `coverage` equals the **complete accepted prefix** of `domain: 'release'` through
    `domainCutThroughMs` under the source’s finality verifier at `authorityCutThroughMs`.
  * **Explicit trust boundary:** `chronolog-release-observation/v1` eliminates trust in the
    exporter’s *computation* (even a compromised quorum cannot certify a fraudulent `viewRoot`
    that does not follow deterministically from valid signed facts). Completeness of the finalized
    cut `F` still relies on the source log’s settlement/finality policy (e.g. M-of-N `anchor-quorum`),
    while any honest participant or auditor can still detect equivocation or withheld facts by
    relaying missing signed facts.

### 5.2 Selective Prolly inclusion, prefix/range proofs, and pending-import state machine

`@chronolog/prolly` (`packages/prolly/src/proof.ts`) already implements `proveEntryByIndex`,
`proveInclusion`, `proveAbsence`, and `verifyProllyProof`. Add **Prolly prefix/range proofs**:

* `proveProllyRange(store, root, { prefix } | { startKey, endKey }, options)` → emits boundary
  predecessor + successor proofs (via `proveEntryByIndex`) plus the contiguous verified leaf slice
  covering every key in the range.
* `verifyProllyRangeProof(root, proof, { expectedPrefix | expectedRange, expectedDomain })` →
  deterministically proves **100% completeness** of all keys in that range against `root` in
  O(k + log N) bytes.
* **Completeness vs. Freshness:** Range proofs prove that **no entry under a prefix was omitted at
  `cut.viewRoot`**. They do not prevent a hostile host from withholding an *entire newer cut*
  (`cutTimeMs' > cutTimeMs`). Freshness/eclipse resistance is handled separately by multi-source
  fetching, WebRTC cut gossip (§5.5), and `channel_stale` reporting in `UpgradePlan` whenever a
  channel’s latest cut age exceeds its configured `expectedCadenceMs` (diagnostic alert only; never
  blocks local writes).

#### Pending-import state machine (resolving partial chunks cleanly)

Extend `import` (`datalog-authority.ts`) with optional `entries` (exact-key `ProllyProof`s),
`ranges` (prefix `ProllyRangeProof`s), and explicit chunk metadata when a cut spans multiple facts:

```ts
export interface ImportChunkMeta {
  readonly chunkIndex: number   // 0 .. chunkCount - 1
  readonly chunkCount: number   // 1 .. MAX_IMPORT_CHUNKS (32)
  readonly chunkDigest: string  // SHA-256 of canonical chunk payload (entries + ranges)
  readonly partial: boolean     // true for 0 .. chunkCount - 2; false on final completing chunk
}
```

State machine inside `applyAuthorityFact`:
1. **Unchunked (`chunk === undefined` or `chunkCount === 1 && !partial`):** Verifies `cut`,
   verifies every `entry` / `range` proof against `cut.viewRoot`, verifies **subscription
   completeness** (every exact key and prefix required by every active `track` rule on this alias
   is covered by either `entries` or `ranges` in this cut), and **atomically activates** the new
   `ImportRegister`.
2. **Chunked (`chunkCount > 1`):**
   * Each staged cut is keyed by `(author, alias, cutTimeMs, viewRoot)`.
   * Receiving chunk `i` verifies `cut` authenticity and every proof in chunk `i`, checks
     `chunkDigest`, and stores chunk `i` in `ImportRegister.pending[author]`. **The previous active
     cut remains completely untouched** while assembly is in progress.
   * Duplicate chunks with the exact same `(author, alias, cutTimeMs, viewRoot, chunkIndex, chunkDigest)`
     are idempotent no-ops; conflicting digests for the same `chunkIndex` reject with
     `AUTHORITY_IMPORT_CHUNK_CONFLICT`.
   * On the completing chunk (`partial: false`), the fold verifies all `0 .. chunkCount - 1` chunks
     are present, checks **subscription completeness** across the assembled union against all active
     `track` rules, clears `pending`, and **atomically promotes** the assembled cut to active.
   * An abandoned or incomplete pending import expires/is replaced as soon as any valid complete cut
     with `cutTimeMs >= held.cutTimeMs` commits; it can never leave a half-assembled cut active.

### 5.3 Broadcast deliveries in `chronolog.outbox` (`to: '*'`, `channel:<name>`)

Update `PAGE_OUTBOX_PROGRAM` (`page-outbox-program.ts`), `PageOutbox.send`, and `PageFollower.poll`
(`log-observations.ts`):
* Accept `to === '*'` or `to === 'channel:<name>'` in `deliver` whenever `consent.to === '*'`.
* Store under `deliveries[to + '/' + name]`.
* Update `query(state, { to, channels?, includeBroadcast? })` so followers read targeted deliveries
  and subscribed broadcast channels in one query.

### 5.4 Shared durable `ChannelFollowerPool` (public + encrypted org channels)

Add `ChannelFollowerPool` (`@chronolog/peer-session`) replacing ephemeral `MemoryBytesStore`
`PageFollower` instances and Tendriller’s duplicated watchers (`upstream.mjs`, `agent.mjs`,
`runtime/src/broadcasts.ts`):

* **One durable checkpointed replica per `(sourceLogId, keyGroup?)` per device/profile:** Shares
  the profile’s `BytesStore` and `ContentAddressedStore`; cold-starts from checkpoints in O(tail);
  fans out verified cuts to all N local pages and CLI/agent sessions on that device.
* **Private org channels from day one:** Respects the confidentiality boundary in §4.1—decryption
  and Prolly proof generation/verification happen inside the owning Worker/agent store, relaying
  only the opaque cut to public authority and encrypted proofs into `chronolog.track.<group>`.
* **Dual discovery posture:**
  * **Standard (`mode: 'push'`):** Listens on the source host’s live `$log` / Layer-1 export stream
    and accepts untrusted wake-up hints (`notifyHint`), immediately triggering cryptographic
    verification.
  * **Paranoid (`mode: 'poll'`):** Registers zero host watches, ignores host hints, and syncs
    directly against the channel log or via the peer mesh.
* **Multi-hop channel chaining:** A downstream channel log can declare `import` + `track` from an
  upstream channel log (`Official → Org → Team → Page`), with explicit hop-depth cap
  (`MAX_CHANNEL_HOPS = 8`) and cycle detection (`sourceLogId` ancestry set).

### 5.5 Cross-log WebRTC cut gossip, P2P CAS serving, and fold-interruption contract

Extend the page-log peer fabric (`log-peer-facts.ts`, `PAGE_PEERS.md`):
* **Cut gossip (`import-cut` on `chronolog.data`):** Linked peers on a page log exchange newer
  verified `ExportedViewCut` + Prolly proof bundles for any `import` alias declared on that page
  directly over WebRTC—defending freshness against host eclipse and enabling updates when the
  channel host is unreachable.
* **Tracked CAS serving (`body-want` / `cas-want`):** Allow peers on a page log to serve any public
  (or shared-group encrypted) CAS subgraph referenced by an accepted `import`/`track` cut on that
  log, bounded by `PEER_BODY_BUDGET_BYTES`.
* **Multi-source verified fetch + deterministic fold interruption:**
  * Fetch order is `local CAS → page peers → channel peers → mirrorHints / channel host`
    (`putManyVerified`).
  * **Fold contract:** Once the `import` cut is committed in authority, the new binding takes
    effect at that exact authority position on every replica. If the required CAS subgraph is not
    yet present locally, the domain fold interrupts cleanly (`interruptedFolds` with
    `TRACK_CONTENT_MISSING` and `missingCasDependencies()`) until the bytes arrive—never folding
    post-cut facts under the old reducer.
  * **UI/read contract:** While `interruptedFolds` reports `TRACK_CONTENT_MISSING`, `createLiveView`
    and the Service Worker continue serving the last complete verified snapshot / release with
    explicit `{ stale: true, pendingUpgrade }` metadata, then hot-swap once the subgraph lands and
    the fold resumes.

### 5.6 Relay coalescing and anti-thundering-herd (chunk-safe)

* **Client-side presence-ranked backoff:** Before a `read`-capable peer relays a new `import` cut
  onto a target page log, it computes a deterministic delay rank from `app.presence.online()`
  hashed with `cut.viewRoot` (rank 0 relays at ~250 ms, rank 1 at ~2 s, higher ranks at 5–15 s with
  jitter) and cancels immediately if the cut arrives via `$log` or WebRTC first.
* **Host ingress coalescing (respecting partial chunks):**
  * For **complete (non-partial)** relay facts: if the log already holds `(alias, cutTimeMs, viewRoot)`
    as its active completed cut, `LogService.submitAuthorityFact` returns `{ ok: true, deduplicated: true }`
    without appending a duplicate fact.
  * For **chunked (`partial: true`)** relay facts: deduplication keys on
    `(author, alias, cutTimeMs, viewRoot, chunkIndex, chunkDigest)` so chunks `1 .. chunkCount - 1`
    are never discarded as duplicates of chunk `0`.

### 5.7 Atomic multi-topic promotion via `applyFrom`

Because `source`, `builders`, `packages`, and `releases` share `domain: 'release'` (§3.1),
Chronolog’s existing multi-topic atomic fact execution (`applyFrom`, tested in `log-source.test.ts`)
atomically advances `source` (`refs/heads/staging` or `refs/heads/production` +
`refs/releases/<channel>`), records the release in `packages`, and advances `releases` in a single
settled fact—making source, build provenance, and exported release view drift structurally
impossible.

---

## 6. Declarative auto-updating: the `track` authority relation (default `auto` for everything)

`track` (needs `govern`; individually sealable via `seal` on action `'track'`) pins its trusted
source identity directly and declares how verified imported channel entries automatically update a
log’s self-sovereign components:

```ts
export type TrackScopeKind =
  | 'std'        // chronolog/* standard modules on unsealed, non-overridden bindings
  | 'pkg'        // WASI /pkg/<name> tools & CAS-pinned runtime SDK (pkg/tendriller-sdk)
  | 'template'   // unmodified template UI release trees (chronolog-tree/v1) & topic bindings
  | 'verifier'   // finality / proof registry_entry updates (explicit governance delegation; cut-forward only)
  | 'migration'  // verifiable locally instantiated `auto-drv` state migrations (chronolog-drv/v2)
  | 'advisory'   // software advisories & deprecations (verified via Prolly range proofs)

export interface TrackRule {
  /** Governed source pin — `bind` CANNOT redirect this alias while tracked. */
  readonly alias: string
  readonly sourceLogId: string
  readonly sourceDomain: string
  readonly viewName: string
  /** Auth requirement on source cuts (`'quorum'` or `'observation'`). */
  readonly authPolicy: 'quorum' | 'observation'
  /** Target private domain if tracking a private encrypted channel; omitted for public channels. */
  readonly targetPrivateDomain?: string
  /** Required to explicitly declassify a private channel onto a public destination (default false). */
  readonly declassify?: boolean
  /** Exact keys or prefix wildcards (`std/*`, `advisory/*`, `template/project-hub`). */
  readonly keys: readonly string[]
  /** Bounded set of layers allowed to auto-update. `authority_rules` is never included here. */
  readonly scopes: readonly TrackScopeKind[]
  readonly policy: 'auto' | 'preview' | 'advisory' | 'off'
  /** Optional local soak window (0 by default on `channel/production`). */
  readonly delayMs: number
  readonly expediteCritical: boolean
  readonly pinMajor: boolean
  readonly detachOnLocalOverride: boolean
  /** Optional cadence bound for `channel_stale` diagnostics (ms; informational only). */
  readonly expectedCadenceMs?: number
}

// Authority assertions:
export type TrackAssertion =
  | { readonly relation: 'track'; readonly id: string; readonly rule: TrackRule | null }
  /**
   * Explicit deterministic activation transition for a previously imported cut whose `delayMs` soak
   * window has now elapsed (relayable by any `read`-capable peer once the target authority domain's
   * finalized cut reaches `entry.publishedAtMs + rule.delayMs`; idempotent and coalesced).
   */
  | { readonly relation: 'track_activate'; readonly trackId: string; readonly key: string; readonly seq: number }
```

### 6.1 Governed alias pinning (preventing `bind` redirection)

Just as `datalog-authority.ts` blocks `bind` from redirecting an `import` alias referenced by a
`delegate` rule, `applyAuthorityFact` enforces the exact same guard for `track`:
* While any active `track` rule references `alias`, an `import` assertion on `alias` is accepted
  **only** as a monotonic relay for the pinned `(sourceLogId, sourceDomain, viewName)` satisfying
  `authPolicy`.
* Repointing `alias` to another `sourceLogId`, another `viewName` (including switching
  `channel/production` → `channel/staging` or `channel/dev`), or weakening `authPolicy` is rejected
  with `AUTHORITY_TRACK_PINNED` unless a `govern` holder explicitly updates or removes the `track`
  rule first.

### 6.2 Default configuration for standard updatable Chronologs

Every default standard updatable log is seeded at genesis with **`policy: 'auto'` for everything**
tracking `channel/production` (or `channel/staging` / `channel/dev` when created in those
environments):

* `scopes: ['std', 'pkg', 'template', 'verifier', 'migration', 'advisory']`
* `policy: 'auto'`
* `authPolicy: 'quorum'` (or `'observation'` for Paranoid / zero-quorum-trust logs)
* `delayMs: 0` on `channel/production` (staging already absorbed soak time) and `0` on
  `channel/staging` / `channel/dev`
* `pinMajor: false` when `migration: 'none' | 'auto-drv'` and `requiredInterpreter` matches
  (entries with `migration: 'manual'` always hold safely as advisory)
* `detachOnLocalOverride: true`
* **`authority_rules` is excluded from `TrackScopeKind`**—governance rules only rotate via explicit
  `govern` facts.
* **Explicit governance delegation for `verifier`:** Including `'verifier'` in `track.scopes` is an
  explicit `govern`-level delegation to the Release Channel quorum (never relying on an untrusted
  publisher `breaking` flag). Rotated finality verifiers take effect **strictly from the rotation
  cut forward** (`registryEntryAt` preserves historical verifiers for all earlier segments), remain
  bounded unconditionally by kernel safety invariants (`SOVEREIGN_DOMAINS.md` Principle 5: monotone
  cuts, immutable decisions, fuel/memory/evidence caps), and can be opted out of at any time by
  omitting `'verifier'` or sealing `finality` / `registry:<name>`.
* High-assurance / immutable logs opt out at genesis (`track: 'none'`) or `seal` `track` at any
  time.

### 6.3 Exact precedence, authenticated soak timing, and safety gates

1. **Seals win unconditionally:** Any `seal` on `bind`, `registry:<name>`, `finality`, or `track`
   blocks auto-updates on that target (`TRACK_BLOCKED_BY_SEAL`).
2. **Local overrides auto-detach:** Each binding, WASI mount, and release branch records its origin
   (`'local' | { kind: 'track', trackId, key, seq }`). Any local `rebind` or local `source` commit
   advancing past the tracked commit detaches that target to **in-VM 3-way preview merge (§7.2)**
   (or `advisory` if conflicts exist), never overwriting user edits.
3. **Authenticated soak & explicit activation (when `delayMs > 0`):**
   * With the default `delayMs: 0`, eligible entries activate immediately at the `import` cut.
   * When a log configures `delayMs > 0` (and `!(entry.security === 'critical' && rule.expediteCritical)`):
     * Eligibility is never judged against an unanchored relayer’s single timestamp alone. Instead,
       soak maturity is authenticated against the **target log’s own finalized authority cut**
       (`authorityFinalThroughMs >= entry.publishedAtMs + rule.delayMs`, bounded by the authority
       domain’s `maxFutureSkewMs`).
     * If an `import` cut arrives *before* soak maturity, the entry is staged in `soaking`. Once
       `authorityFinalThroughMs` crosses `entry.publishedAtMs + rule.delayMs`, any `read`-capable
       peer submits the idempotent, host-coalesced `track_activate(trackId, key, seq)` fact,
       providing a clean deterministic activation transition even if no newer channel cut arrives.
4. **Interpreter & migration gates:**
   * If `entry.requiredInterpreter` does not equal the domain’s embedded interpreter ref, the entry
     holds as `TRACK_INTERPRETER_MISMATCH` until the outer shell upgrades.
   * `migration: 'none'` → activates at the `import` cut (subject to `stateSchemaVersion` match).
   * `migration: 'auto-drv'` → activates once the locally instantiated migration derivation over
     this log’s exact pre-migration state root passes (§7.3); fails closed to
     `TRACK_MIGRATION_FAILED` otherwise.
   * `migration: 'manual'` → holds as `TRACK_MIGRATION_REQUIRED` in `UpgradePlan`.
5. **Schema-safe monotonic roll-forward yank:** A critical rollback entry (`seq = N + 1`,
   `security: 'critical'`) auto-applies only if the topic’s current schema is in
   `compatibleSchemaVersions` or a compatible reverse `migrationProgram` succeeds; otherwise it
   holds as `TRACK_ROLLBACK_MIGRATION_REQUIRED`.

---

## 7. On-log VM upgrades (`wasi-proc-v3`)

1. **Deterministic on-log upgrade planner (`chronolog/upgrade-planner`):**
   * Standard query program over authority registers + imported `chronolog-release-view/v1` entries
     + local runtime manifest, returning one canonical `UpgradePlan`:
     `{ channel, currentCut, staleChannel, autoApplied, soaking, previewReady, held, advisories, shellUpdate, nextActions }`.
   * Consumed identically by `tendril status`, `tendril agent run`, `chronolog status`, MCP
     `initialize` / tools, `SessionStart` hooks, and browser UI banners.
2. **In-VM 3-way template merge + preview build:**
   * When a tracked template is `detached` due to local commits (`ahead > 0 && behind > 0`), a pinned
     `wasi-proc-v3` derivation (`chronolog-drv/v2`) mounts base, local `HEAD`, and upstream
     `treeRoot`, runs deterministic diff3 + `/pkg/tendril-build` + reducer tests:
     * **Clean merge + passing tests:** Publishes verified preview release to `P~upgrade-upstream/`
       with a 1-click **Preview & Promote** prompt (zero CLI, zero agent).
     * **Conflicts or test failure:** Emits structured conflict hunks + test diagnostics for coding
       agent or CLI handoff.
3. **Locally instantiated verifiable `auto-drv` state migrations:**
   * Because each downstream log has its own unique pre-migration state root `S_before`, the
     upstream release entry publishes a pinned `migrationProgram` template (`pkgRef`, `profile`,
     `limits`, `testPkgRef`, `fromSchemaVersions`, `toSchemaVersion`).
   * At activation time, the downstream device instantiates a local `chronolog-drv/v2` pinning
     `fn = migrationProgram.pkgRef` and `inputs = [S_before, topicConfig]`, evaluates it (or takes
     a `decide` execution claim for that exact local `drvRef`), runs `testPkgRef` assertions over
     `S_after`, and commits the migrated state root atomically with the binding transition.
     Invalid claims remain challengeable in `$builders`.
4. **CAS-pinned runtime SDK (`pkg/tendriller-sdk`):**
   * Immutable browser SDK chunks (`/_tendril/sdk/*`) are published as a `chronolog-tree/v1` under
     `pkg/tendriller-sdk`. Page builds pin exact content hashes / SRI `integrity` attributes; host
     HTTP and Service Workers serve purely as untrusted immutable byte caches.

---

## 8. Outer-shell verification and Tendriller integration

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
2. **Consolidating Tendriller broadcasts & agent notifications:**
   * All software changelogs, deprecations (`sunset_at`), breaking notices, and security advisories
     move from `releases/entries/*.json` + D1 `system_broadcasts` into `advisory/*` on the Release
     Channel Log.
   * Host D1 `system_broadcasts` shrinks strictly to **ephemeral, host-local operational notices**
     (this host’s maintenance window, local outage, account/billing notices).
   * Agent surfaces (`tendril status`, `tendril broadcasts`, `tendril agent run`, MCP `initialize` /
     `system_broadcasts` / `get_broadcasts`, and `SessionStart` hooks) read verified advisories from
     the local `ChannelFollowerPool` cache (zero-network fast path on `SessionStart`, offline-capable)
     and tag every notice with its provenance (`channel-quorum` vs `host-local`).

---

## 9. Formal verification, threat model, and conformance tests

### 9.1 Threat matrix

| Threat | Defense |
| --- | --- |
| Compromised host / CDN / mirror | Cannot forge `ExportedViewCut` (`quorum` or `chronolog-release-observation/v1`), cannot alter binary `sha256`, cannot tamper with CAS (`putManyVerified`), cannot omit `advisory/*` entries at a cut (Prolly range proofs) |
| Host withholding an entire newer cut (eclipse) | Multi-source channel sync + WebRTC `import-cut` gossip among peers + `expectedCadenceMs` `channel_stale` diagnostics |
| Compromised single maintainer key | Cannot meet `threshold` on `anchor-quorum` or ≥2 independent builder parity; remaining maintainers rotate via contiguous `QuorumRotationCert` chain (`authoritySeq + 1`) and roll forward |
| Compromised `bind` holder redirecting a tracked alias | Governed `track` pins `(sourceLogId, sourceDomain, viewName, authPolicy)`; `bind` redirection rejected (`AUTHORITY_TRACK_PINNED`) |
| Downgrade / replay of old cut or stale rotation | Monotonic `cutTimeMs`, contiguous `authoritySeq` rotation chain, and per-key `seq` enforced in `applyAuthorityFact` |
| Partial-chunk DoS or incomplete cut activation | Pending-import state machine stages chunks by `(author, alias, cutTimeMs, viewRoot, chunkIndex, chunkDigest)` and commits atomically only after full assembly + subscription completeness check |
| Reducer divergence from uneven CAS availability | Binding transitions commit at exact authority cut; missing CAS triggers `interruptedFolds` (`TRACK_CONTENT_MISSING`) while UI serves last complete snapshot marked stale |
| Private channel metadata leak to blind host | Strict partition boundary (§4.1): public authority sees only opaque `(sourceLogId, sourceGroupId, cutTimeMs, viewRoot)`; entries/proofs live encrypted in `chronolog.track.<group>`; private→public requires explicit `declassify: true` |
| Soak bypass by skewed relayer clock | Non-zero `delayMs` authenticated against target `authorityFinalThroughMs` + explicit `track_activate` transition |
| Broken release or incompatible rollback bricking fleet | Staging soak + audit verdict gate; `requiredInterpreter` & locally instantiated migration gates; schema-checked roll-forward rollback (`TRACK_ROLLBACK_MIGRATION_REQUIRED` if incompatible) |
| Thundering-herd relay storm | Presence-ranked jittered client relay + chunk-aware host ingress coalescing |
| Paranoid metadata leak | Zero host watches/hints in `mode: 'poll'`; direct or peer-mesh channel sync |

### 9.2 TLA+ and automated test gates

* **`specs/tla/ReleaseChannelTrack.tla`** (extending `DelegatedRoles.tla`):
  * Contiguous `QuorumRotationCert` verification (including skipped rotations and checkpoint
    bootstrap) & `chronolog-release-observation/v1` completeness;
  * Governed `(sourceLogId, sourceDomain, viewName, authPolicy)` alias immutability under `bind`;
  * Pending-import chunk assembly atomicity (incomplete chunks never alter active cut);
  * Prefix range-proof completeness against `cut.viewRoot`;
  * Strict monotonicity of `cutTimeMs`, `authoritySeq`, and per-key `seq`;
  * Unconditional local-override & `seal` dominance;
  * Deterministic fold interruption on missing CAS (no two replicas ever execute the same fact
    under different reducers);
  * Authenticated `authorityFinalThroughMs` soak & `track_activate` liveness;
  * Historical verifier preservation on verifier rotation + zero `authority_rules` escalation.
* **Mutation tests:** Failing-closed mutation test for every guard: single-signer cut against
  M-of-N quorum, skipped/broken rotation chain, invalid threshold, forged observation anchor chain,
  omitted key in range proof, `bind` attempting to redirect a tracked alias, conflicting chunk
  digest, deduplication dropping chunk 2 of a partial import, folding a post-cut fact with missing
  CAS, private channel entry leaking into public authority, private→public without `declassify`,
  premature `track_activate` before `authorityFinalThroughMs`, mismatched `S_before` on local
  migration derivation, incompatible rollback without reverse `migrationProgram`, and host watch
  attempt in Paranoid mode.
* **End-to-end & P2P conformance tests:**
  * Full self-hosted pipeline test: `git push` via `git-remote-chronolog` → `wasi-proc-v3` CI
    derivation → atomic `applyFrom` in `domain: 'release'` to `channel/dev` → `channel/staging` +
    audit verdict → M-of-N quorum promote to `channel/production` → automatic `import` + `track`
    convergence on downstream public & private pages (including `auto-drv` local migration) →
    schema-checked emergency roll-forward yank.
  * Multi-hop org chain test: `Official (public) → Org (private encrypted) → Team Page (private)`,
    verifying blind-host opacity and TreeKEM revocation behavior.
  * Offline P2P propagation test: origin host goes offline after one peer syncs `channel/production`;
    remaining peers receive cut gossip + Prolly proofs + CAS subgraphs purely over WebRTC.
  * Cold-start checkpoint signature/reducer count budget (matching `log-checkpoint.test.ts`).

---

## 10. Full implementation workstreams

All workstreams are part of the complete day-one release, ordered by dependency so teams can
execute in parallel where decoupled:

1. **Workstream A — `@chronolog/prolly` & Cross-Log Authority (`packages/prolly`, `packages/peer-session`):**
   * `proveProllyRange` / `verifyProllyRangeProof` in `@chronolog/prolly`.
   * Unified `ExportedViewCut` (`quorum` with contiguous `QuorumRotationCert` chains + checkpoint
     bootstrap, and anchored `chronolog-release-observation/v1`) in `log-signatures.ts`,
     `log-service-runtime.ts`, `page-observation.ts`, and `datalog-authority.ts`.
   * Pending-import chunk state machine + selective `entries` & `ranges` Prolly proofs in `import`
     (`datalog-authority.ts`, `delegation-import.ts`) and chunk-aware host ingress coalescing.
   * Governed `track` + `track_activate` relations (source-pinned alias lock, default `policy: 'auto'`
     for everything, seal/local-override detach, authenticated soak, interpreter/migration/rollback
     gates, historical verifier preservation, strict private-domain `chronolog.track.<group>`
     confidentiality boundary) + `specs/tla/ReleaseChannelTrack.tla`.
2. **Workstream B — Broadcast Outbox, `ChannelFollowerPool`, & P2P Mesh (`packages/peer-session`):**
   * `to: '*'` & `channel:<name>` broadcast deliveries in `page-outbox-program.ts` and
     `log-observations.ts`.
   * Durable, checkpoint-first `ChannelFollowerPool` supporting public & private encrypted channels,
     live push (`$log`/Layer-1/hints), Paranoid direct/peer poll, `channel_stale` tracking, and
     multi-hop chains with cycle detection.
   * WebRTC `import-cut` gossip, presence-ranked relay backoff, tracked CAS serving on
     `body-want`/`cas-want`, multi-source mirror hints, and `TRACK_CONTENT_MISSING` fold
     interruption + stale-snapshot UI continuity.
3. **Workstream C — Chronolog-as-Git & Release Channel Pipeline (`packages/materializer`, `packages/pack`, CLI):**
   * Upgrade `chronolog/source` (`source.mjs`): branch-scoped `AUTHORITY_MODEL.md` capabilities,
     protected branches (`main`/`staging`/`production`), `refs/proposals/*`, `refs/releases/*`,
     `refs/notes/*`, and co-located `domain: 'release'` atomic `applyFrom` promotion binding.
   * Native `git-remote-chronolog` (`chronolog://`, `chronolog+https://`, `chronolog+peer://`)
     with partial/lazy clone (`--filter=blob:none`), chunked push, and bidirectional lossless GitHub
     mirroring.
   * `chronolog/release-channel` program + `chronolog-release-view/v1` publisher (`channel/dev`,
     `channel/staging`, `channel/production`), staging audit verdict gating, ≥2 builder parity
     checks, `chronolog release stage|approve|yank`, and self-hosted `wasi-proc-v3` Tier-1 builds.
4. **Workstream D — On-Log VM Upgrades & Tendriller Cutover (`packages/materializer`, `tendriller`):**
   * Standard `chronolog/upgrade-planner` query wired into CLI, MCP, `SessionStart` hooks, and
     browser runtime.
   * `wasi-proc-v3` clean 3-way template merge + `/pkg/tendril-build` preview branch derivation and
     locally instantiated `auto-drv` state migration runner (forward & reverse rollback).
   * CAS-pinned `pkg/tendriller-sdk` (`/_tendril/sdk/*`).
   * Quorum-verified `tendril upgrade` / `chronolog upgrade` / `home-bundle` (channel-selectable:
     `dev`/`staging`/`production`), default `track` enabled on new standard pages, and migration of
     `releases/entries/*.json` software advisories off D1 into `advisory/*` on the Release Channel
     Log.
