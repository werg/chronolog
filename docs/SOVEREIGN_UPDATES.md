# Releases on a log

How Chronolog and what is built on it can be developed, tested and released on a log of its own, and how other logs get to
know of a release. Builds on [one authority model](AUTHORITY_MODEL.md), [what one log shows another](SHOWN.md),
[packages and derivations](PACKAGES_AND_DERIVATIONS.md) and [WASI processes](WASI_PROCESSES.md).

## Protected Git merges in the source topic

A repository is one topic bound to the `sourceRepo` export of
`chronolog/source`. Bind the same program to other topics to give them
independent commits, refs and approval policies. The release channel's own
source repository is the topic named `source`. Keep the private administration
interface on a separate log from publicly readable release evidence.

An administrator submits `{ action: 'protectMain', mode: 'dual', server, recovery }`
before accepting writes. `server` and `recovery` are whole ML-DSA-65 public keys in
lowercase hex, since each signs a message that the program checks. Everybody else is named
by the id of their key. Dual control pins the enrolling device as the author. Server
mode (`mode: 'server'`) allows any otherwise authorized writer to present a
service approval. Without enrollment the ordinary branch policy applies.
Enrollment requires a distinct offline ML-DSA-65 recovery public key and fixes the mode.
A current administrator on the replacement device queries
`{ kind: 'recoveryReview', topic, owner, server, recovery }` with the id of their own
key as `owner` and a fresh offline key. Independently check the log, topic, revision
and the ids of the keys. The current offline signer signs the UTF-8 message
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
   using the actual repository topic and the id of the submitting device's key. Review the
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
Never put maintainers' secret keys into CI. Rebuild candidate evidence after a
change. Source protection and log membership have their own recovery steps.

A release stands in the log's state at `['topic', 'releases', 'streams', stream, key]`,
where `stream` is `channel/dev`, `channel/staging` or `channel/production`. Whoever is
to know of it gets its values with a short proof:

```ts
const notes = ['topic', 'releases', 'streams', 'channel/production', 'std/notes']
const shown = await releases.show('release', ['pkgRef', 'revoked', 'seq', 'version'].map(field => ({ path: [...notes, field], taker: null })))
```

The reader believes the signers of the release log's states, and nobody who hands the
row on ([SHOWN](SHOWN.md)). Its genesis says who they are and how many it takes.

A page whose bindings follow the line puts new releases in by itself ([SHOWN](SHOWN.md) §9). For that a release says all that a binding takes from it: `pkgRef`,
`exportName`, `imports`, the `builtins` and the interpreter it needs, and how it goes on from the state that is there. The program makes `code` of it, the
hash that the page compares. `yank` takes a `reason`, which the pages that run the release show their people.

`docs/RELEASE_ADMINISTRATION.md` in the Tendriller repository describes its host and kit
deployment checks.

## The log and its streams

One canonical `openRead` Chronolog log (pinned by genesis `logId`) places four coordinated topics
inside **one shared domain** (`domain: 'release'`, public on public channels; one shared private
key-group domain on private org channels). Sharing a domain is required so one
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
  A test program (`testPkgRef`) can check the new state first. What happens with it stands in [SHOWN](SHOWN.md) §9.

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
