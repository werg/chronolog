# Verified sharing: one protocol, several verification costs

Status: implementation in progress. This document defines the breaking cutover;
existing APIs are not evidence that every path below is integrated or qualified.
No deployment or backward compatibility is promised by this change.

## What the recipient establishes

A claim is a deterministic function of authenticated **operation sequences**,
with genesis-pinned semantics, exact declared input coverage and explicit external
dependencies. A snapshot is an output of that computation, never an authority's
substitute for the sequence. Signatures authenticate inputs; they do not prove a
checkpoint, projection, authorization decision or build correct.

A receipt binds source log, statement/profile, input commitments and coverage,
dependency receipts, result commitment and verifier identity. Transport routing,
local relationship names and the party carrying the receipt are not trust anchors.
The recipient pins acceptable origins and semantics independently. A public key
can locate candidate authority evidence but cannot establish which authority the
recipient should trust.

One verifier returns verified claims and dependencies. Evidence forms are:

| Form | Work | Disclosure | What establishes correctness |
| --- | --- | --- | --- |
| Native outbox | Original signature, authority evidence, Merkle path | Opaque batch header, selected ciphertext, authority disclosure policy | Kernel-isolated, immutable, bounded outbox semantics |
| Replay | Authenticate and execute the relevant signed history | Full relevant inputs, or a formally independent slice | The same pinned reducer/runtime and canonical operation order |
| ZK sequence | Verify pinned transparent STARK receipts | Statement, coverage/commitments, output; other inputs private | Signature authentication linked to execution of the bounded program |
| Snapshot/derivation | Replay or ZK as supported by its exact runtime profile | Chosen by evidence form | Correct execution from the declared history/input commitment |

These are cost and disclosure choices, not a hierarchy of personal trust. Full
replay can establish the same statement as ZK. A Merkle path proves inclusion,
not execution. A publisher signature proves publisher choice, not a reproducible
build. An unproved snapshot is a cache, not verified remote state.

## Provisional validity and convergence

Every source has an append-only knowledge set of authenticated input identifiers.
Receipts never erase that knowledge, including when their result is false or the
target operation carrying them is later rolled back. Generic sequence claims must
cover the union already known to the verifier. Concurrent incomparable receipts
cause pending/recomputation, not arbitrary winner selection. Unknown is distinct
from false. Nodes with equal authenticated knowledge and target inputs converge.

Revocations and late earlier operations invalidate dependent claims and trigger
target replay. No wall-clock freshness oracle or claim that a disconnected peer
knows all revocations is made. Already disclosed plaintext cannot be revoked.
A grant generation, once removed, cannot be resurrected by a stale delivery;
regranting creates a new generation. New authority knowledge invalidates cached
claims; caching never suppresses knowledge ingestion.

Dependencies form a bounded, anchored DAG. The verifier checks each receipt once
per content identity/context and rejects cycles, excessive depth, excessive total
work and unanchored authority. A target cannot bootstrap its own authority by a
circular cross-log claim. Application messages may flow in both directions;
authority dependencies still need an acyclic foundation.

## Composed replay and remaining authority work

Implemented composed replay is a root-genesis replay whose declared context
contains only independently verified observation evidence. The verifier derives
an immutable context from the exact declared references and supplies it to source
replay, projection queries and contributor checks. Every `ctx.observe` read,
including absent keys and nested capability queries, contributes a semantic
footprint. Nested query memoization is disabled while collecting that footprint.
A recipient compares the footprint against its own recursively resolved knowledge;
it retains superseded evidence without demanding that every old receipt remain
usable. Disclosure wrappers preserve the computation's dependencies and footprint.
Graph memoization preserves origin checks and subtree depth, with one shared work
budget and bounded public metadata reads.

Historical input eligibility is carried separately in bounded `eligibilityRefs`.
Each referenced, independently reverified same-source execution receipt must cover
only exact operation IDs present in the new replay. A previously valid native
message receipt is also an exact-operation witness. Neither witness grants current
membership or copies an old effect. Historical edges retain CAS cycle, depth, work
and fuel guards but do not require the historical result to remain currently usable.
Their authenticated knowledge is retained without adding their historical reads to
the new execution footprint. Reconciliation forwards independent eligibility roots
instead of growing a predecessor chain on every refresh.

A recipient can reconcile disclosed multi-hop history without its original producer:
refresh dependencies, union signed inputs, replay them against the fresh context,
and regenerate the projection and disclosure policy. Footprint invalidation triggers
this even when the source's operation coverage has not changed. Native predicates
can be refreshed directly against sufficient current authority evidence. A valid
native message contributes both point knowledge and its operation ID to execution
knowledge; a never-authorized false native claim cannot expand execution coverage.
An outbox-only sender gets exact-operation eligibility, not permission to insert
unrelated application operations.

## Native authority and same-log outboxes

Implemented: `$authority` is an immutable-genesis protocol lane. Controllers
endorse exact commands; distinct original ML-DSA-65 signatures satisfy the
configured quorum. Grants bind a device signing key, ML-KEM wrap key, capabilities,
audiences and explicit outbox source/destination rights. A generation is the
source-domain hash of its complete issuance command. One grant can serve many
independently configured recipient logs; it is not rewritten per target.

Ordinary commands execute only in the unique current controller epoch. Revocations
are permanent **epoch-scoped** generation tombstones: they apply only on the
issuance-to-current carry path of that generation. They can precede issuance.
An old epoch cannot preemptively revoke a generation issued by its replacement.
Rotation quorum activates governance independently of the liveness of carried
grants; otherwise a backdated revocation could undo controller retirement. Carry
names immutable generation commitments; unknown descriptors confer no authority,
and revoked generations remain unusable. Historical competing quorum-approved
successors make grants unavailable rather than selecting a winner by timestamp
or hash. Retained old keys can therefore still cause denial through a historical
fork. Strong cryptographic retirement needs forward-secure keys or explicit
finality; this provisional profile does not claim either.

The source kernel and foreign verifier share `replayAuthority`: only the isolated
public authority subsequence is folded, in canonical order, with no ordinary
admission, application reducer, observation, host or clock dependency. Every
self-authority outbox send consults the complete current authority view, including
revocations sorting after the send. Changed authority rewinds source execution.
Authority kernels currently disable folding, cache restoration and state-only
bootstrap, and sessions retain the original history. Missing authenticated
coverage makes authority queries unavailable and retracts dependent effects.

Knowledge domains are `(source, authority)`, `(source, outbox:operation)` and
`(source, execution)`. Authority certificates contribute exact eligible endorsement
IDs to authority and execution knowledge. Whole-log replay contributes its eligible
authority subset too, so another query cannot conceal a discovered revocation.
Any witness holder can merge disclosed authority histories and refresh predicates,
then dependent native messages. The SDK exposes `authority.endorse/query/export`,
target-local `authority.trust`, and source-conditioned `authority.join`.

Native authority and generic replay certificates reference canonical 64-operation
CAS pages. `prepare` returns a compact certificate and bounded initial nodes;
`readNodes` supplies missing pages and `verifyStep` / `receiveStep` continue
bounded verification work. Empty missing sets mean local work remains. Per-transfer
retention leases and local verification handles keep evidence available through
verification and dependent consumption; release or cancel them explicitly.

The current sequence and exact knowledge-set profile is limited to 1,000,000
operations. This removes small whole-packet lifetime ceilings, not all resource
limits. Full `export` remains an explicitly bounded convenience. Proof queries
have separate smaller batch and journal limits. Missing evidence leaves claims
unavailable; it never becomes a proof of absence. Compact knowledge joins and
streamed state would be needed before claiming unbounded lifetime.

Home bootstrap now allocates a page without a host-held founding key; the owner
browser constructs and signs genesis. Organization controller keys and threshold
require explicit confirmation. OAuth may authorize claiming the allocated page,
but it cannot manufacture controller signatures. Downstream policies pin that
native log identity. The browser authority panel reviews exact proposals for
issuance, revocation and controller rotation, including quorum handoff.

Home stores group receive-bridge descriptors rather than bearer credentials or
shared signing members. Target administrators choose the source epoch and target
groups. A source group holder verifies the target's replay, checks independent
native device authority, and rewraps keys to that exact device inside its Worker.
The device signs its own admission and durable key receipts. Replacing an existing
ordinary administrator grant retires that grant independently before conditional
admission, so revocation cannot restore the old grant. Exact-recipient invitation
capsules and outbox delivery use the same permission/evidence separation.

Bridge installation is an explicit target administrator decision. Its descriptor
remains in replay when the source epoch changes, while its live predicate becomes
false. A descriptor grants no independent membership. Every key delivery records
signed exposure for the actual reachable backward key chain before releasing the
capsule, both for the source-group recipient and the exact device. Compact chain
headers are authenticated by an incremental commitment in the target projection;
the source verifies their links and key commitments. The recipient checks complete
notice coverage against its own authenticated chain before installing any key.
A broken chain stops exposure propagation. Retained exposure evidence survives
rollback, so selecting an older exposed key still creates rotation debt after
permission loss. Current bounds are 1,024 chain entries per group and 4,096 notices
per capsule; oversized deliveries fail closed.

Replay exports in the current execution profile must be independent of retained
key-exposure evidence. Export and verification both reject any projection that
reads that evidence, including nested or caught reads. Local rotation-debt queries
continue to use it; it cannot silently alter a replay answer with the same signed
operation coverage.

## Native outbox: the inexpensive useful special case

An origin opts into a genesis-pinned native outbox profile. Its immutable policy
names an authority origin and an allowed role/channel vocabulary. The authority
log carries low-frequency grants and removals for complete ML-DSA signing keys,
ML-KEM recipient keys, capabilities and immutable grant generations. Individual
and organization Home logs are the first consumers of this general facility.

A send commits to an ordered batch of independently valid encrypted leaves. Its
signed public header binds source, destination, channel, grant generation,
recipient key epoch, batch nonce, leaf count and Merkle root. The source grant
also names explicit channel/source/destination `outbox` rights; a participation grant defaults to none,
and cannot be promoted into an invitation or other message capability. Delivery includes
the original signed source operation, one selected leaf/path and the authority
claim/dependencies needed to authorize the sender. A malicious sibling leaf
cannot invalidate a correctly framed selected leaf. Bounds and domain separation
apply to the header, leaves, tree and ciphertext. Version one permits 256 leaves
and at most 24,528 plaintext bytes per leaf (24 KiB ciphertext including the
32-byte commitment salt and 16-byte AEAD tag). Larger content belongs in an
encrypted CAS blob referenced by the message.

The SDK requires a caller-retained `operationId`. It atomically publishes the
ciphertext retention and local retry record before authoring; `outbox.retry`
resumes that same batch and operation after ambiguous replies or restart.
Reusing an operation ID returns the first prepared batch. This local retry contract
never adds consensus ordering or global idempotency to the native lane.
The inbox reducer requires a reader; its installation must also set the target's
`topicAccess[inbox].requiredCapability` to `reader` when reader relays are desired.
Browser attachments call `outbox.open` in the owning Worker; the device secret
never travels across the attachment message port.

Every newly created or rotated public key-group epoch also publishes a
`recipientKey`: a pure ML-KEM key derived by HKDF from its epoch secret, scoped
to the originating log, group and epoch. The header survives backward-chain
pruning. A holder checks it against its own key before use. An ordinary verified
`$keys` `currentEpoch` query is the recipient directory; it grants no send rights.
`outbox.sendToGroup({group, recipientEvidence, ...})` checks that evidence against
accumulated target knowledge and then uses the same batch format as device sends.
`outbox.open(packet, {group})` derives the receiving secret inside the Worker.
Members sharing the epoch decrypt the same ciphertext; a rotation changes the
recipient key and excludes removed members from new messages. Older ciphertext
remains readable by anyone who learned that older epoch key. An unseen target
rotation cannot be detected offline, so this is known-history authorization,
not a promise that a sender knows the target's globally newest membership.

The native lane has point semantics: source acceptance is a function of this
signed operation and its explicit authority dependencies. It cannot depend on
balances, arbitrary reducers, mutable source admission, source-wide quotas,
history inclusion policy, quarantine, imported provenance, app-topic seals or
operationId collisions. Mixed writes, assumptions and imports are forbidden.
Ordinary operations cannot write the reserved lane. Delivery identity is
(source origin, source opId, leaf index), never randomized signature bytes alone
or a caller-selected retry name. The opId commits the canonical operation core; randomized signatures do not change it.

Both source and recipient use the same validation rule. If those independence
conditions cannot be established, the message requires replay/ZK of its source
acceptance. The implementation must not silently label ordinary signed payloads
as native accepted messages. A payment outcome, business constraint or computed
assertion needs its own computation evidence even if transported in an outbox.

A source's unrelated operations do not invalidate native point claims because
this independence is enforced by the protocol. Authority-log coverage remains a
full dependency. General snapshots and arbitrary reducers receive no such
exemption from complete relevant coverage. An adopted snapshot missing its
original history can still delay a source's local materialization; that is an
availability limitation, not an additional condition on the native point
predicate. Recipients can verify that predicate independently. Outbox-enabled
sessions retain history from genesis to keep authority-driven rollback possible.

## Confidential channels and reducer inputs

ML-KEM-768 establishes a recipient/channel epoch secret. Domain-separated HKDF
and AES-256-GCM encrypt per-message or per-batch content, amortizing encapsulation.
Key holders can read; only independently authorized source signing keys can send.
Binding includes both origins, channel, authority generation and recipient epoch.
Derive independent per-message keys from unique committed context; do not form
circular dependencies between ciphertext hashes and their AAD. Initial versions
may use one KEM per batch until reusable channel state is qualified.

A local target operation imports a verified message. Target policy selects allowed
sources/channels, maps roles, validates the plaintext schema and updates its own
reducers. Source time never assigns target operation order. Deduplication is by
source delivery identity; retries retain the original signed input. Revocation or
new dependency knowledge replays target effects. Hosting and relaying supply
availability, not computation authority.

## Peerless invitations

Invitation creation must prepare both an authorization grant and a cryptographic
key capsule before the recipient arrives. A prebound recipient ML-KEM key or a
high-entropy bearer invitation secret can protect the capsule. An email address
alone is not a PQ encryption key. An external identity adapter may help discover
or attest a recipient, but that is an explicit policy dependency.

Redemption proves possession, binds the new complete device keys and invitation
generation, and is replayable by every peer without an online administrator.
Revocation and one-use semantics must remain deterministic under concurrent
redemptions and late knowledge. Access to current and permitted historical key
epochs is part of completion; accepting a member who cannot decrypt is not a
successful invitation. A blind mailbox may deliver prepositioned bytes.

## Cryptographic boundary

The application protocol uses ML-DSA-65, pure FIPS 203 ML-KEM-768, HKDF-SHA256,
AES-256-GCM and hash-based proof receipts. No X25519, RSA, EC proof or classical
fallback is negotiated in it. ML-KEM keys are 1184-byte public keys, 64-byte d||z
stored seeds and 1088-byte encapsulations (expanded decapsulation keys are 2400
bytes). The HPKE KEM identifier is 0x0041. Seed and expanded-key lifetimes are
owned and erased on success and error paths.

Explicit classical interoperability adapters remain: WebAuthn/P-256, browser Web
Push and external/owned interoperable OAuth signing. They do not become PQ by
wrapping their output in a PQ signature. Their policy influence is explicit.
Upgrade only where actual standards and consumers support the new algorithm;
retain interoperability otherwise. Transport TLS is a separate deployment fact.

## ZK scope and desktop CPU constraints

Authentication receipts verify original canonical signed operations once and can
be reused across bounded projections. Projection receipts must cryptographically
link the exact authenticated private inputs, coverage and program. Private input
commitments need high-entropy blinding. Resolve all proof assumptions before
acceptance; reject development, unresolved, composite and curve-based receipts.

The current bounded DSL supports narrow authorization/attributes and a records
state profile. It does not establish arbitrary QuickJS/SQLite snapshot correctness.
General execution requires a qualified deterministic runtime guest, not a profile
name or trusted state compiler. Typed compact witnesses, frozen semantics,
precommitted indexes, batching and reusable authentication reduce CPU work.
Proof-system security parameters are distinct from ML-DSA's security category;
the current RISC Zero soundness target and ZK assumptions must remain explicit.

## Cutover and qualification checklist

1. Replace hybrid wrapping end to end; independent NIST known answers, malformed
   inputs, erasure, key-tree rotation, storage, Node/Chromium/workerd interop.
2. Implement one evidence validator/dependency model and isolate the native lane;
   differential source/recipient tests, coverage races, rollback and substitution.
3. Connect replay and qualified sequence proofs to the same evidence ingestion;
   remove disabled obsolete proof routes and attestor-as-computation authority.
4. Migrate Home device/org authorization and downstream admission to claims;
   prepare and redeem peerless invitation capsules with offline-browser tests.
5. Rebuild proof images after semantics stabilize. Produce real desktop CPU
   receipts one at a time under memory limits; test rejection of mutated inputs,
   dependencies, outputs and proofs in every supported verifier runtime.
6. Build clean source-provenance archives; update downstream pins, metadata,
   cookbooks and docs; run repository gates and browser convergence scenarios.

Implementation and qualification records must distinguish design, implemented
code, executed tests and remaining gaps. No previous fixture qualifies a changed
pinned guest image or a newly composed downstream archive.

## Independent design review incorporated

The review confirmed that a frozen reducer is insufficient for the native lane:
history inclusion, quarantine and global retry handles are also dependencies.
Dependency knowledge must be indexed by source and protocol-defined domain;
outsider-authenticated authored content cannot poison execution/authorization
coverage. Cryptographic validity is immutable; usability is recomputed against
the joined dependency context. Logical authority cycles are rejected even when
CAS references happen to form an acyclic graph.

Bearer invitation single-use is provisional canonical admission, not exclusive
plaintext access. Two holders can decrypt a prepositioned bearer capsule before
convergence. Prefer recipient-bound capsules and record exposure/rotation debt.
