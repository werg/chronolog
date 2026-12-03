# Verified sharing between Chronologs

Chronolog observations let one log use a limited result from another without trusting a publisher to compute it correctly. A receiver verifies a replay from genesis or a supported proof program. Source governance defines the facts and disclosure policy; target governance decides what rights, if any, those facts confer. Transport, proof production and computation correctness have separate roles.

## Evidence and provisional truth

An observation certificate binds the source genesis, exact projection, authenticated input coverage and result. Replay certificates carry a `chronolog-replay-v1` computation result and its complete public CAS closure. Proof certificates carry a fixed verifier/program profile, journal and receipt. Certificates do not assign operation order: replay still uses `(authorTimestampMs, author, opId)`.

Knowledge joins **per source**, across every projection. A result is usable only if its independently verified coverage includes all source inputs already established by the receiver. Incomparable input sets produce `reconciling`, not a timestamp-selected winner. Any holder of replay witnesses can replay their union and regenerate the projections and disclosure decisions. Proof-only unions require a witness holder to produce the expanded proof.

Background reconciliation remembers newer coverage that arrives during an active pass and schedules a further pass after it finishes. It coalesces intermediate contexts and does not repeatedly retry unchanged unavailable input. A session's ordinary ready status does not establish that each observation is verified; consumers still require the projection's verified result and effective permission before relying on it.

A verified result is provisional about the source's eventual history, not provisional about whether computation was checked. Nothing here proves that no undiscovered operation exists. Eventual convergence requires delivery of the relevant finite evidence, available replay/proof dependencies, deterministic compatible runtimes, and a witness holder when reproving is necessary. A disconnected peer can keep an older provisional view. Irreversible actions need an application-specific settlement policy.

Observation references are independent public evidence facts:

```js
{kind: 'observation', payload: {logId: targetLogId, certificate: casRef}, data: null}
```

They survive losing membership or rolling back the target operation that first depended on them. Cold peers reverify retained evidence. The kernel commits the semantic observation context into its revision and rejects materialized caches from another context. Full peers and blind hosts use the same verifier. Missing dependencies and unavailable runtimes are not false proofs.

## Projections and disclosure

The replay backend supports own-property JSON paths, with absent distinct from JSON `null`, and pinned reducer queries. Query projections execute against the verified source topics and execution state with consensus fuel, no local history diagnostics and no ambient callbacks. The query's code and configuration come from the source replay.

```ts
const projection = {kind: 'query', topic: '$devices', input: {generation}};
await source.observations.defineExport({
  name: 'device-access', projection,
  recipients: [target.logId], disclosure: 'full-replay',
});
await target.observations.connect({
  name: 'device', source: source.logId, projection, exportName: 'device-access',
});
await target.observations.receive(await source.observations.share('device-access', target.logId));
```

`full-replay` is explicit consent to disclose the **verification history**, not merely the resulting field. Public-control exports of private logs exclude encrypted application history. Never use full replay to promise hidden source inputs.

A disclosure wrapper binds a reusable computation certificate to the target, export name and source policy projection from the **same replay and coverage**. `$exports` definitions have immutable projection and audience; withdraw the definition and create a new name to change either. Withdrawal disables reliance; retained witnesses can still prove withdrawal. It cannot erase plaintext or keys already shared. Target `disconnect` returns a disabled relationship with no usable result.

`followObservation({source, target, exportName})` connects two session owners. It is an optional untrusted transport bridge; receiving replicas verify the packet independently. Once imported, ordinary fact/CAS sync disseminates evidence throughout the target. An available bridge or another witness transporter remains necessary for new cross-log evidence to arrive.

Reducers consume the shared context with `ctx.observe(source, projection)`, or query a configured `$observations` relationship. Results are `pending`, `reconciling`, or `verified`; relationship queries also enforce source disclosure, target enablement and target identity. Consumers must require the expected status and value.

## Device authority as a first application

`chronolog/device-grants` stores grants specific to one target, signing key, X-Wing wrap key and fresh generation. Revocation permanently retires the generation. Its query also checks the issuing controller's current source membership and membership lifetime. Removing a controller and readmitting the same key cannot restore its previous grants. Temporary policy suspension is a maintained predicate and may resume; use explicit grant revocation for permanent retirement.

```ts
await target.observations.trustDevices({
  source: authority.logId,
  policy: {topic: '$devices', writer: true, accountId: ownerAccountId},
});
const grant = await authority.observations.authorizeDevice({
  target: target.logId, publicKey, wrapKey,
});
await target.observations.admitDevice({ ...grant, publicKey, wrapKey });
```

The target's `$admission` source policy supplies the roles. The newcomer cannot choose them. An optional account identity comes from that target policy, and disables parallel host-attested device auto-admission for that account. Agents and explicitly administered target membership remain separate. Admission checks bind the target log and the exact device keys. Source condition changes revise target capabilities, rosters and dependent writes.

Source computation is not vouched for by a person, agent, relay or quorum. The source's governance can still be personal, threshold-based or application-defined: proof of computation does not replace the chosen governance of its inputs.

## Keys after rollback

Rolling back a grant does not undo key exposure. Before distributing envelope keys, sharing-enabled sessions persist a domain-separated `key-exposure` fact signed with the existing epoch-derived mailbox key. It binds the target log, group, key commitment and ML-DSA-65 signing and X-Wing recipient keys. The notice is useful only against a matching committed epoch and mailbox verification key. Key-holding clients check that the mailbox key and encryption-key commitment describe the same secret.

Exposure facts remain after membership and grant outcomes disappear. When a historical recipient has left the roster, exposure recording retains its signing identity without inventing a wrapping key; new grants still require the recipient's current wrapping key. Rotation debt is derived from the current committed key and currently authorized recipients. Fresh keys clear current debt; reusing an exposed commitment brings it back. A key holder can assert potential exposure and force repair; that holder could already leak the key itself. The notice does not claim that anyone actually decrypted a box.

The session checks known debt before new encrypted authoring. An authorized administrator browser rotates affected groups locally; another writer gets `KEY_ROTATION_REQUIRED` until an authorized key holder repairs them. Repair does not require an agent process. This protects future writes made through the session API; it cannot protect old ciphertext or prevent an authorized member deliberately leaking plaintext.

Exposure and observation contexts can retain many independently verified records. Their revision digests use Merkle commitments, and cache restoration compares each bounded evidence record separately; the collection is not restricted to the 64 KiB limit of one protocol message. Repeated randomized signatures of the same exposure have a deterministic representative, so delivery order cannot select a different revision. Individual certificate and message bounds remain enforced.

## Supported verification profiles and limits

The first public replay profile supports root logs, public operations (or the public control partition of a private log), open source history admission, and one hop of source evidence. It rejects trusted state-only bases, unsupported branch provenance, nested imports/history inclusions, and sources whose result depends on foreign evidence. Extending composition requires committing external evidence identities in source coverage; silently relaxing this restriction would be unsound.

The profile bounds signed history to 1,024 operations and 16 MiB. A conservative aggregate budget additionally bounds replay, contributor checks and queries; each actual resolved invocation must be metered within the declared source maximum. Custom `$reducers` code cannot bypass that check by installing an unmetered binding. Receiver memory limits also apply.

Every contributing author must have membership witnessed at a canonical prefix of the same verified source replay, including genesis. Former members' rejected and backdated operations are retained. This prevents never-enrolled outsiders from expanding the source knowledge set merely by signing meaningless histories. Open sources remain sybil-open; authorized/former-member flooding and finite storage/transport quotas remain availability limits. Invalid or unavailable references do not exhaust a consensus-wide raw-reference count and invalidate the whole context.

The fixed `risc0-device-registry/v2` profile proves the bounded
`chronolog-device-registry/v2` predicate with a succinct RISC Zero 3.1.0 STARK.
It checks full ML-DSA-65 signing identities and X-Wing recipients, binds the
source and target, and keeps permanent device tombstones. The public journal
reveals the exact query, covered operation IDs and Boolean result; the signed
history witness stays with its holder. Independently verified full replay can
establish the same predicate when sharing that history is appropriate.

The receiver pins the verifier and program image locally and checks exact journal
bytes, query binding, successful execution and resolved assumptions. Proofs of
false predicates still contribute coverage. A later source removal learned
through full replay dominates an older true proof, including after redelivery or
cold restoration. Target governance still decides the granted role. Static
Worker modules are trusted build inputs, never selected by a proof publisher.
See [the supported statement and verification limits](../proofs/device-registry/README.md).

## Snapshots and retained history

State and control snapshots carry independently authenticated observation and key-exposure facts, with the public verification CAS graph. Importing these facts does not trust the snapshot's sealer. Snapshot restoration still requires equality with the receiver's independently verified evidence context.

The initial implementation conservatively requires locally retained signed history before adopting a frontier that depends on this context. A cold receiver can import the evidence immediately, then obtains the operations through ordinary sync. Destructive public-operation compaction is disabled while observation relationships, source admission policies, or independent evidence are present; fold caches and fact packing remain supported because they retain the signed inputs.

If new evidence reaches an older history-free frontier, the session discards the old materialized rights and enters a persisted `OBSERVATION_REPLAY_HISTORY_UNAVAILABLE` state, exposing the missing `history/<opId>` dependencies. Membership/capabilities are unavailable and queries, new read views and authoring are blocked until every missing signed operation has been recovered. Reload preserves this barrier. A receiver must not treat a checkpoint's old answer as permanently valid under future source evidence.

## Verification

The tests cover forged statements, strict ancestry, union laws, cross-projection knowledge, cold replay, blind-host parity, source disclosure withdrawal, maintained device admission, source-controller removal/re-admission, independent key exposure, PQ device-registry replay, real private-proof admission and revocation, exact proof/journal/query binding, and bounded verification at every authorization boundary. The wider verification suite includes finite-state models and adversarial/differential tests. These checks do not constitute a formal proof that the full implementation is correct or an external cryptographic audit.

## Runtime pin

These semantics are pinned by the current runtime manifest and mandatory
ML-DSA-65/X-Wing protocol. This unreleased project makes a direct cutover; no
legacy signature, wrapping or proof profile is accepted and no migration or
upgrade path is provided.
