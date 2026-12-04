# Verified sharing between Chronologs

Chronolog observations let one log use a limited result from another without trusting a publisher to compute it correctly. A receiver verifies a replay from genesis or a supported proof program. Source governance defines the facts and disclosure policy; target governance decides what rights, if any, those facts confer. Transport, proof production and computation correctness have separate roles.

## Evidence and provisional truth

An observation certificate binds the source genesis, exact projection, authenticated input coverage and result. Replay certificates use `operation-sequence/v1`: a canonical signed-operation sequence, exact execution context and their public CAS verification closure. Proof certificates carry a fixed verifier/program profile, journal and receipt. Certificates do not assign operation order: replay still uses `(authorTimestampMs, author, opId)`.

Knowledge joins **per source**, across every projection. A result is usable only if its independently verified coverage includes all source inputs already established by the receiver. Incomparable input sets produce `reconciling`, not a timestamp-selected winner. Any holder of replay witnesses can replay their union and regenerate the projections and disclosure decisions. Proof-only unions require a witness holder to produce the expanded proof.

A verified result is provisional about the source's eventual history, not provisional about whether computation was checked. Nothing here proves that no undiscovered operation exists. Eventual convergence requires delivery of the relevant finite evidence, available replay/proof dependencies, deterministic compatible runtimes, and a witness holder when reproving is necessary. A disconnected peer can keep an older provisional view. Irreversible actions need an application-specific settlement policy.

Observation references are independent public evidence facts:

```js
{kind: 'observation', payload: {logId: targetLogId, certificate: casRef}, data: null}
```

They survive losing membership or rolling back the target operation that first depended on them. Cold peers reverify retained evidence. The kernel commits the semantic observation context into its revision and rejects materialized caches from another context. Full peers and blind hosts use the same verifier. Missing dependencies and unavailable runtimes are not false proofs.

## Projections and disclosure

The replay backend supports own-property JSON paths, with absent distinct from JSON `null`, and pinned reducer queries. Query projections execute against the verified source topics and execution state with consensus fuel, no local history diagnostics and no ambient callbacks. The query's code and configuration come from the source replay.

```ts
const projection = {kind: 'query', topic: '$directory', input: {generation}};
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

`followObservation({source, target, exportName})` connects two session owners. It uses `prepareExport(name, target)` and bounded CAS hydration, preserving the recipient-bound disclosure and verifying it independently. Await `close()` to finish releasing its source transfers and receiver verification handles. Once imported, ordinary fact/CAS sync disseminates evidence throughout the target. An available bridge or another witness transporter remains necessary for new cross-log evidence to arrive.

Reducers consume the shared context with `ctx.observe(source, projection)`, or query a configured `$observations` relationship. Results are `pending`, `reconciling`, or `verified`; relationship queries also enforce source disclosure, target enablement and target identity. Consumers must require the expected status and value.

## Device authority as a first application

Native `$authority` grants bind full signing and ML-KEM-768 keys, capabilities, audience restrictions and immutable 64-hex generations. Genesis controllers endorse operations under a threshold; everyone replays the isolated authority sequence. Explicit carry transfers grants across controller rotation. Revocation and new source knowledge revise maintained permissions; ordinary Home membership never supplies authority-controller power.

Native authority evidence uses `authority-sequence/v1`: a compact certificate
commits a source/genesis-bound CAS sequence, with canonical-order pages of at most
64 signed operations. Its coverage field is `{sequence, count}`; the recipient
derives the exact eligible operation IDs by verification before joining knowledge.
Rejected or inert controller endorsements remain in that coverage. Missing pages
produce no verdict, including no negative membership claim.

`AuthoritySequenceVerifier.step()` verifies one bounded page or walks at most
64 page headers. Its private cache contains only locally verified prefix folds,
bound to the exact source, genesis, profile and predecessor page. A late earlier
operation changes that page and every following commitment; old cached suffixes
cannot certify the new sequence. Cold signature work is linear in disclosed
operations; warm signature work covers the changed suffix. Fold-state maintenance
and coverage joins still depend on accumulated state size. The in-memory cache is
bounded and is never imported as evidence; restart performs cold verification.

For transport, `authority.prepare(query)`, `observations.prepare(projection)`, and
`outbox.prepare(operation, index, authority?)` return a compact initial packet and
`transfer: {lease, root}`. Each preparation acquires an independent source-local
availability lease, even for an identical root. Supply requested hashes through
`readNodes(hashes)`; each response is bounded to 64 nodes and 8 MiB. Release the
exact transfer with `releasePrepared(packet.transfer)` after acknowledgment or
cancellation. `preparedTransfers()` lists crash-surviving acquisitions for explicit
cleanup. These APIs share one bounded local transfer catalog; none grants source
authority. `export` is the complete-packet convenience, limited to 64 MiB, and
releases its temporary acquisition automatically.

`observations.verifyStep(packet, {verification?})` imports supplied nodes and
returns either a verified result or `{status: 'pending', missing, verification}`.
Keep the returned local verification handle on subsequent calls with the original
certificate. It retains partial inputs, including children whose parents have not
yet arrived. Keep it through dependent consumption, then call
`cancelVerification(handle)` in `finally`. Verification alone does not maintain a
reciprocal observation. `receiveStep` also records complete evidence and releases
its temporary handle after durable ingestion; cancellation is idempotent.
`pending` with an empty missing list means yield locally and call again. Each step
advances bounded native-authority or generic replay work; the ordinary verifier
drives these continuations to completion.

Native authority and generic replay use the same canonical signed-operation page
container. Segmentation removes the former 512-operation native and 1,024-operation
generic certificate ceilings, and their 16 MiB history-packet limits. It also covers
Home `$keys.currentEpoch`, receive-bridge queries and native outbox dependencies.
The canonical profile and recipient knowledge union still have a one-million-ID
capacity, and memory, computation and transfer quotas remain explicit availability
limits. Cold verification remains linear in disclosed history. Warm verification
can reuse locally verified prefixes only under the exact source, program,
canonical predecessor and complete authority/observation context; an earlier
operation or a new native revocation can invalidate later execution folds.

```ts
await target.authority.trust({source: authority.logId, writer: true, accountId: ownerAccountId});
const command = {action: 'issue', epoch: 'root', grant: {
  nonce: freshNonceHex, publicKey, wrapKey,
  capabilities: ['member'], audiences: [target.logId], outbox: [],
}};
const {id: generation} = await authority.authority.endorse({operationId: requestId, command});
const packet = await authority.authority.export({
  kind: 'authorized', generation, publicKey, wrapKey, target: target.logId, capability: 'member',
});
await newcomer.authority.join({operationId: joinRequestId, source: authority.logId, generation, packet});
```

A successful endorsement need not complete a multi-controller quorum: verify the authorized result before presenting enrollment as ready. The target's public/control history and verified evidence must be available to the newcomer. Private admission additionally requires a key capsule or another independently authorized key distribution.

The target's `$admission` source policy supplies the roles. The newcomer cannot choose them. An optional account identity comes from that target policy, and disables parallel host-attested device auto-admission for that account. Agents and explicitly administered target membership remain separate. Admission checks bind the target log and the exact device keys. Source condition changes revise target capabilities, rosters and dependent writes. An explicit `capabilities` map is closed: omitted capabilities are never trusted through the default `member` rule. Updating the target source policy immediately remaps existing conditional memberships to the new role ceiling; withdrawing a source or capability removes those memberships. Ordinary, independently administered memberships remain separate.

Source computation is not vouched for by a person, agent, relay or quorum. The source's governance can still be personal, threshold-based or application-defined: proof of computation does not replace the chosen governance of its inputs.

## Keys after rollback

Rolling back a grant does not undo key exposure. Before distributing envelope keys, sharing-enabled sessions persist a domain-separated `key-exposure` fact signed with the existing epoch-derived mailbox key. It binds the target log, group, key commitment and ML-DSA-65 signing and ML-KEM-768 recipient keys. The notice is useful only against a matching committed epoch and mailbox verification key. Key-holding clients check that the mailbox key and encryption-key commitment describe the same secret.

Exposure facts remain after membership and grant outcomes disappear. When a historical recipient has left the roster, exposure recording retains its signing identity without inventing a wrapping key; new grants still require the recipient's current wrapping key. Rotation debt is derived from the current committed key and currently authorized recipients. Fresh keys clear current debt; reusing an exposed commitment brings it back. A key holder can assert potential exposure and force repair; that holder could already leak the key itself. The notice does not claim that anyone actually decrypted a box.

The session checks known debt before new encrypted authoring. An authorized administrator browser rotates affected groups locally; another writer gets `KEY_ROTATION_REQUIRED` until an authorized key holder repairs them. Repair does not require an agent process. This protects future writes made through the session API; it cannot protect old ciphertext or prevent an authorized member deliberately leaking plaintext.

Exposure and observation contexts can retain many independently verified records. Their revision digests use Merkle commitments, and cache restoration compares each bounded evidence record separately; the collection is not restricted to the 64 KiB limit of one protocol message. Repeated randomized signatures of the same exposure have a deterministic representative, so delivery order cannot select a different revision. Individual certificate and message bounds remain enforced.

## Private peerless invitations

On a private attested-admission target with a pinned native authority source, `prepareInvitation({id, source, generation, publicKey, wrapKey, authority, groups?})` creates a pending receive permit and returns a `chronolog-invitation-capsule/v1`. It grants permission to receive exact committed group epochs, not membership or write access. Potential exposure is durable before pure ML-KEM boxes are returned. The exact recipient can call `acceptInvitation(capsule, authority?)` with every other participant offline; it independently verifies the permit, decrypts in its owner, self-admits against the native source grant and persists ordinary recipient boxes. Both stages retain operation IDs across retry. The APIs also work through the Worker owner facade, without exporting private keys.

Transport the capsule through an outbox message or put it in public CAS and send its reference; it contains ciphertext, never plaintext epoch keys. Larger multi-group capsules can exceed one outbox leaf's bound. The target must still obtain its authenticated public/control history and observation evidence. Capsules support at most eight visible-history envelope groups; `from-join` groups require a separately designed fresh-epoch enrollment and are rejected. An intervening epoch rotation makes an old capsule insufficient for current access.

`revokeInvitation(id)` ends pending receive permission; an already admitted device remains separately governed by its maintained source grant. Revoked source grants, pending permits or changed recipient wrapping keys create rotation debt from retained exposure. Ciphertext already released cannot be recalled. No bearer-invitation secrecy or single-decryption guarantee is implied. The general debt repair guard is an SDK authoring safeguard, not a blanket kernel rejection rule for historical encrypted operations.

## Supported verification profiles and limits

Public replay supports root logs, public operations (or the public control partition of a private log), open source history admission, and a bounded DAG of independently verified source observations. The replay commits its exact observation references; every observation read contributes a maintained semantic footprint, including absent reads. Trusted state-only bases, unsupported branch provenance and nested imports/history inclusions are rejected.

The profile carries at most one million operations in canonical pages of 64 signed-operation references. Each signed entry is bounded to 4 MiB; native authority applies its narrower command bound. Authentication, reducer execution and contributor checks advance in independently bounded work units. Each actual resolved invocation must be metered within the declared source maximum. Custom `$reducers` code cannot bypass that check by installing an unmetered binding. Receiver memory limits also apply. Page transport does not make cold total work constant or authorize a producer-selected state checkpoint.

Ordinary contributors need membership witnessed at a canonical prefix. Historical eligibility receipts can retain exact operations after their authorization is revoked; current replay still recomputes and may reject their effects. Native outbox grants establish eligibility only for the exact isolated message operations. Never-enrolled outsiders cannot expand execution knowledge merely by signing meaningless histories. Open sources remain sybil-open; authorized/former-member flooding and finite storage/transport quotas remain availability limits. Invalid or unavailable references do not exhaust a consensus-wide raw-reference count and invalidate the whole context.

The proof-backed observation profile is `risc0-sequence/v1`: reusable operation
authentication receipts link to bounded narrow-attribute or
records-snapshot projections. Authentication can keep signatures private or disclose
keys, representatives and signatures with a separate preimage STARK. Receivers verify
the exact pinned computation; no signer attests compiled state. Device-specific proof
packets are rejected at this boundary. See [sequence proofs](SEQUENCE_PROOFS.md) for
the supported semantics, real receipt qualification and remaining system-wide gates.

Native authority uses independently replayed `authority-sequence/v1` evidence.
Authority proof observations fail with `OBSERVATION_AUTHORITY_PROOF_UNQUALIFIED`
until receipts qualify the current recovery, retirement and delegation rules.
Historical authority receipts verify their pinned computation, not current native
authorization. This gate also rejects authority programs wrapped in a generic
sequence projection.

## Snapshots and retained history

State and control snapshots carry independently authenticated observation and key-exposure facts, with the public verification CAS graph. Importing these facts does not trust the snapshot's sealer. Snapshot restoration still requires equality with the receiver's independently verified evidence context.

The initial implementation conservatively requires locally retained signed history before adopting a frontier that depends on this context. A cold receiver can import the evidence immediately, then obtains the operations through ordinary sync. Destructive public-operation compaction APIs are removed; fold caches and fact packing remain supported because they retain the signed inputs. Serialized local caches are currently checked by replaying retained facts on reopen. Only process-local verified prefix receipts accelerate sharing replay; a durable authenticated local receipt is a future optimization, not remote computation authority.

If new evidence reaches an older history-free frontier, the session discards the old materialized rights and enters a persisted `OBSERVATION_REPLAY_HISTORY_UNAVAILABLE` state, exposing the missing `history/<opId>` dependencies. Membership/capabilities are unavailable and queries, new read views and authoring are blocked until every missing signed operation has been recovered. Reload preserves this barrier. A receiver must not treat a checkpoint's old answer as permanently valid under future source evidence.

## Verification

The tests cover forged statements, strict ancestry, union laws, cross-projection knowledge, cold replay, blind-host parity, source disclosure withdrawal, maintained device admission, source-controller removal/re-admission, independent key exposure, native PQ authority replay, and rejection of unqualified proof evidence at every authorization boundary. The wider verification suite includes finite-state models and adversarial/differential tests. These checks do not constitute a formal proof that the full implementation is correct or an external cryptographic audit.

## Runtime pin

These semantics are pinned by the current runtime manifest and mandatory
ML-DSA-65/ML-KEM-768 protocol. This unreleased project makes a direct cutover; no
legacy signature, wrapping or proof profile is accepted and no migration or
upgrade path is provided.

## Programmable sequence proofs

The [sequence proof specification](SEQUENCE_PROOFS.md) defines a reusable
operation-authentication proof plus programmable private projections and bounded
records-topic snapshot proofs. Operations remain the source of truth; no asserted
state or checkpoint signer substitutes for their verified derivation. The
[implementation report](../proofs/sequence/README.md) distinguishes actual
qualification from unsupported general QuickJS/SQLite execution and encrypted
source histories. The standalone verifier does not silently activate consensus
admission or install native execution snapshots.

## Home-scoped browser groups

Native device grants may include `device`, a full ML-DSA-65 Home browser public
key. Source controllers endorse the association with the grant’s exact keys,
audiences and capabilities. Grouping adds no capability. Missing `device` means
the grant’s own `publicKey`; labels and host account metadata do not establish
an association. This is a source-governed browser identity, not hardware
attestation. The association is visible with the public native authority witness.

The native `retireDevice` command names the current controller epoch and device
key. Once quorum-approved, its permanent tombstone disables that group’s grants,
including later issues and carried grants after controller rotation. A new
browser identity requires a new explicit grant. The retirement belongs to the
same independently replayed authority history as issuance; targets retract
conditional rights as evidence arrives. Partial votes, disconnected targets,
independent local permissions and previously delivered plaintext retain their
usual meaning. Rust projection semantics mirror replay; changed guest images
require fresh receipts before proof-backed qualification.

## Distributed private-group removal

Removing a member rotates every held group in the same operation. For a restricted group the removing administrator cannot read, the operation instead raises its public `minimumWriteEpoch` and withdraws membership atomically. The kernel rejects later encrypted operations below that floor, and key distribution pauses. A remaining authorized holder rotates to a fresh key before writing resumes. The removing administrator never receives the restricted key. Availability waits for a holder; membership withdrawal does not.

This is one native epoch protocol, shared by ordinary authoring, content, row sealing, receive bridges and automatic maintenance. An encrypted removal request and local exclusion lists are unnecessary. Late earlier operations retain the normal replay semantics: participants independently recompute outcomes from the operation sequence.

## Personal Home recovery

A single-approval native authority can enroll a post-quantum recovery credential. Its reader-only keyring opens the Home groups explicitly shared with recovery. Possession of that credential also permits `recoverController`: a native operation adds a new manager, carries existing live grants into the next controller epoch and grants the recovered device `home:owner` for this Home only. A target-local capability policy maps that grant to Home management. Local native observations read the independently replayed authority lane directly, without circular self-certificates. Private self-admission establishes membership before retaining device lockboxes; both operations have stable retry handles.

The recovery credential remains active until disabled, replaced or invalidated by an explicit controller-policy rotation. Recovering does not consume it. A recovered manager may replace lost managers with `retireController` and change recovery settings. Disabling recovery withdraws the keyring from future epoch distribution and triggers rotation for keys it already received; it does not revoke the recovered manager's independent native grant. Previously disclosed keys and plaintext cannot be recalled. Keep the recovery credential as carefully as full Home access.
