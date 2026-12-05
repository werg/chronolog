# Verified sharing through pinned execution

Chronolog verifies a source computation before another log relies on it. The source's exact
interpretation, command/query programs, logical requests and dependencies determine that computation.
The recipient independently chooses which source and result may confer permission. A relay,
publisher signature, transport address or source administrator's asserted snapshot does not prove
that the computation was performed.

This document describes the common execution and evidence architecture. The [sharing API](SHARING.md)
covers enrollment, transfer handles, disclosure, key exposure, invitations and recovery. The
[interpretation contract](INTERPRETATION.md) defines exact cuts, revisions and acceptance.

## One semantic path

Authority and outboxes are pinned programs. Their convenient session APIs produce ordinary named
command envelopes and query the ordinary kernel. They have no reserved host execution branch,
second retry ledger or history-admission exemption.

| Component | Semantic source | Evidence used by a recipient |
| --- | --- | --- |
| Application command/query | Pinned interpreter and program under the source runtime | Independently authenticated replay of the exact source cut |
| Authority | Pinned `authorityChronological` composition and authority queries | The same complete public replay, including ordinary facts that can bind requests |
| Outbox | Pinned `sender` command/query program and declared authority dependency | An ordinary verified `message` query plus the selected ciphertext's inclusion path |
| Narrow private computation | Qualified `signed-updates` or `records` sequence-proof profile | Pinned transparent STARK receipts with linked operation authentication |
| Local state checkpoint | Previously computed complete execution state | A process-local verified capability, or independent replay of original facts |

A Merkle path proves inclusion in a committed batch. It does not prove that the source accepted the
batch. An original signature authenticates a fact. Its acceptance still depends on the pinned
program, shared request ledger and source history admission. The outbox wrapper therefore adds
framing and a selected ciphertext opening to a query certificate; it adds no second acceptance rule.
The ordinary replay witness includes the full public verification closure, which may contain other
batch ciphertexts as well as their commitments.

## Exact inputs, requests and knowledge

Every source fact has a signed log, author, command ID and visibility scope. The canonical logical
request identity includes those fields and the atomic application owner. Random nonce bytes and
signature randomness do not create a new logical request. The first selected fact binds its semantic
intent, including when its command is rejected. An equivalent retry reuses that result; conflicting
intent under the same request key is rejected.

This rule crosses components. An earlier ordinary command can consume the request identity of a
later authority endorsement or send. Consequently authority evidence cannot disclose only endorsement
facts, and message evidence cannot prove only a signature and grant. Both require the complete
public execution cut and its verified dependencies.

Authenticated knowledge joins monotonically per source and semantic domain. Coverage records input
knowledge, not a list of accepted effects or eligible transport contributors. Rejected facts remain
relevant. Results are usable only when their evidence covers the receiver's accumulated requirements.
Incomparable cuts require reconciliation; no timestamp selects an arbitrary winner. Negative results
retain their knowledge too.

The pinned interpreter can declare missing original fact IDs. The kernel reports those requirements
as pending history dependencies and refuses to certify a complete frontier. It still applies a
conservative provisional context so previously materialized rights do not remain active while their
known revocation history is absent. Missing evidence is distinct from a verified false predicate.

A witness holder can union disclosed original facts, refresh dependencies, replay the pinned programs
and issue a new query certificate. Previously accepted facts do not receive a host eligibility bypass.
All facts undergo ordinary history admission and execution under the new cut. Transport anti-abuse
policy and storage quotas remain availability controls rather than another computation semantics.

## Authority composition

`createLogGenesis({ authority })` installs the exact closed authority interpretation and command/query
programs, their normalized policy, and a sealed admission composition. Closed builtin-only bundles
pin their behavior without freezing unrelated application imports. A custom interpreter or admission
policy must explicitly compose these requirements; the helper rejects ambiguous combinations.

The interpreter selects the public chronological facts, binds logical requests with the shared
classifier, and folds valid controller endorsements through the common authority model inside the
metered sandbox. Its immutable context contains the derived view and endorsement outcomes. The
`$authority` component's state is inert; named queries expose the context instead of maintaining a
second materialized authority snapshot. Private application facts do not change this public context,
so full peers and blind hosts derive the same control result.

Grants bind complete ML-DSA-65 signing and ML-KEM-768 wrapping keys, capabilities, audiences and explicit
outbox rights. Grant generations commit to their complete issuance commands. Threshold endorsements,
epoch-scoped revocation, explicit carry and controller rotation are interpreted by that pinned model.
Revocation can precede issuance on the applicable epoch path. Unknown carry descriptors confer no
rights. Conflicting approved successors make grants unavailable rather than selecting a hash winner.
This provisional governance model does not promise cryptographic erasure of old controller keys.

The `view` query includes the complete public cut as coverage. The separate `contributors` query
returns eligible endorsement operation IDs for transport admission, including eligible inert
endorsements. These are different questions and never share an implicit allowlist.

Local programs query the authority component directly. Foreign authority uses independently verified
observations. Self-certificates are unnecessary and cannot create circular authority. The session
facade preserves `endorse`, `view`, `query`, `prepare`, `export`, target-local `trust`, and conditional
`join` workflows; callers need no host-side authority evaluator.

## Outbox commands and stable delivery

A genesis outbox option installs the exact closed `sender` program and policy, with a pinned admission
composition. A valid grant can authorize the exact isolated send without granting generic application
writer access. Other commands continue through ordinary admission. The program itself checks channel,
source, destination, authority generation and sender constraints.

A send binds an ordered encrypted batch with a recipient epoch, nonce, leaf count and Merkle root.
Each leaf has independent framing and authentication. The current batch permits up to 256 leaves and
24,528 plaintext bytes per leaf; larger content belongs in encrypted CAS referenced by a message.
The source command records its canonical request key, semantic intent and stable effect identities.
Its `message` query is addressed by logical request key and leaf index.

A recipient verifies all of the following through one evidence graph:

1. The source genesis and exact sealed sender program/configuration.
2. The ordinary source replay and the result of its pinned `message` query.
3. The declared authority observations and their coverage against current knowledge.
4. The selected ciphertext leaf and path against the query's accepted batch commitment.
5. The expected recipient, channel and target policy before dependent application effects.

The wrapper uses the `outbox-opening/v2` observation profile; there is no signature-plus-grant fallback. Source fact
IDs retain provenance but do not identify a logical message. The certified effect ID derives from the
canonical request and leaf slot. Re-signing with another nonce, or later discovering an equivalent
attempt earlier in canonical order, cannot create a second logical delivery.

The SDK persists ciphertext retention and its local retry record before authoring. `outbox.retry`
resumes the same batch and request after a lost acknowledgment or restart. The receiver deduplicates
by the certified logical effect ID. A local same-source inbox queries the pinned sender directly;
foreign delivery uses the verified query certificate. Revocation or changed dependency knowledge
can retract provisional messages through normal replay.

The inbox requires reader authority; installations that permit reader relays also set the inbox's
`topicAccess.requiredCapability` to `reader`. Browser attachments decrypt through the owning Worker,
which retains device secret material. A verified transport message proves its source send, not an
unrelated payment, business condition or assertion carried as encrypted text.

## Encryption and group recipients

ML-KEM-768 establishes batch key material; domain-separated HKDF-SHA256 and AES-256-GCM bind the
ciphertext to its origins, channel, grant generation and recipient epoch. Encryption grants read
access only. Send authority comes from the independently checked signing key and source program.

Each public group epoch publishes a `recipientKey` derived from the group's secret and scoped to the
log, group and epoch. An ordinary verified `$keys.currentEpoch` query supplies that recipient
directory. `sendToGroup` checks its evidence and uses the same sender program, batch and proof path as
device sends. `open(packet, { group })` derives the receiving secret in the owner. Rotation changes
the recipient key; anyone who learned an older epoch can still decrypt its older ciphertext.

Knowledge of an epoch is not proof that no newer epoch exists. Offline delivery is governed by known
history. Exposure records, rotation debt, receive bridges and recipient-bound invitation capsules
retain their separate roles described in [sharing](SHARING.md). A rolled-back grant cannot undo
plaintext or key exposure, and a computation certificate cannot erase a retained secret.

## Bounded replay and transport

Replay certificates use `operation-sequence/v1`, with canonical CAS pages of at most 64 signed
operation references and an exact verified observation context. The same executor serves source
execution, foreign replay, historical queries, simulation and candidate verification. Conditional
prefixes are evaluated under a plan derived from the entire original cut; a checkpoint cannot
silently derive a different authority view from only its prefix.

Local prefix capabilities bind source, genesis, program, complete cut, observation footprint and
predecessor. Serialized remote snapshots are never accepted as those capabilities. Changed facts
or context invalidate reuse. Replayed observation reads, including absent reads, form a maintained
semantic footprint, so dependency changes can invalidate a result even when source facts are unchanged.

`prepare` acquires an independent retention lease and supplies a compact initial packet. `readNodes`
serves bounded requests; `verifyStep` and `receiveStep` continue bounded work and report missing
hashes. An empty missing list can mean more local work remains. `requires-inputs` instead names a
source and missing original fact IDs: the producer must expand the evidence cut, so CAS polling cannot
repair that immutable certificate. Release each transfer and cancel each
verification handle after completion or abandonment. `export` is the bounded whole-packet convenience.

Memory, fact-set, interpretation, proof and transfer limits remain explicit. Segmentation avoids
small packet lifetime ceilings; it does not make cold replay constant-cost or permit unlimited input.
Original facts remain retained when retrospective interpretation requires them. Irreversible
application effects need a separate explicit acceptance and settlement policy.

## Proof scope

Qualified sequence proofs support authored-update attributes and the bounded records program.
Authentication receipts link original signed operations to projection receipts; all assumptions must
be resolved, the verifier and program must match, and coverage must satisfy the recipient's requirement.
The system rejects development receipts, unresolved proofs and unsupported formats.

The retired authority Rust fold and public proof profile have been removed. Historical authority
receipts are genuine negative-test inputs: cryptographic validity for an old guest does not establish
current pinned authority execution. General QuickJS/SQLite state proofs are not supplied by the
narrow sequence profiles. [Sequence proof qualification](SEQUENCE_PROOFS.md) records the exact scope,
proof-system assumptions and actual receipt evidence.

## Qualification

Correctness checks exercise shared request conflicts, equivalent nonce retries, cold continuation,
private/public authority parity, grant-only senders, revocation, complete-cut reconciliation, malformed
query bindings, source substitutions and ciphertext tampering. Qualification of a source checkout is
separate from qualification of clean packaged archives and their downstream composition. Each release
archive records source provenance; downstream native and browser checks run against those exact bytes.

These tests support the stated boundaries. They do not prove global freshness, cryptographic key
erasure, arbitrary guest execution, automatic validator deployment or an external security audit.
