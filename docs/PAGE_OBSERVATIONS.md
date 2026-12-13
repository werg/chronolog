# Verified observations on page logs

Status: design and first implementation for page logs (`LogSession`, `LogApplicationSession`,
`LogService`). It brings the observation protocol of the standalone `ApplicationSession`
([verified sharing](VERIFIED_SHARING.md), [sequence proofs](SEQUENCE_PROOFS.md)) to the log every
Tendriller page runs on. Replay evidence, the outbox, following and the outsider verifier are
implemented. Sequence-proof evidence is verified through the pinned verifier, but proving page facts
needs a page-fact guest image that does not exist yet (see [Proofs](#proof-evidence)).

A page can share a result with another page, or with anyone, without anyone trusting the page's
owner, its service or a notary to have computed it. The receiver checks the result against the exact
signed facts it came from, by replaying them or by checking a proof.

## Objects

| Object | Format | Holds |
| --- | --- | --- |
| Genesis node | kernel CBOR of the `DomainLogGenesis` | The source's public genesis. Its hash rule (`genesisLogId`) gives the log id, so the node pins the source |
| Fact set | `chronolog-page-facts/v1` | The covered signed facts, per domain, in authored order. Each fact is its own content node (`encodeSignedFact`) |
| Replay certificate | `chronolog-page-observation/v1` | Source, genesis node, observed domain, fact set, projection, result |
| Proof certificate | `chronolog-observation/v1` with `proof` (the existing proof certificate) | Source, sequence-proof receipts, program, coverage ids, result |
| Packet | `{ certificate, nodes }` | A certificate and the content nodes needed to verify it. Transport-independent |

A replay certificate:

```ts
{
  format: 'chronolog-page-observation/v1',
  source: logId,                       // 64-hex, = genesisLogId(genesis)
  page: { profile: 'page-replay/v1', genesisRef, domain, factsRef },
  projection,                          // { kind: 'json-path', topic, path } | { kind: 'query', topic, input }
  coverage: { facts: factsRef, count },
  result: { present, value },
}
```

The certificate's id is the content hash of its canonical JSON with links to the genesis and the fact
set, as for every other certificate. Nothing in it is signed: a certificate is a claim about a
computation, and the receiver checks the computation. Who produced it does not matter.

## Coverage

On a page log the facts are signed facts (`SignedFact`) in domains. An observation covers an exact
set of them:

- every fact of the **authority domain** the producer holds (admissions, roles, bindings, key
  epochs, withdrawals), because permissions and program bindings at each position come from it; and
- every fact of the **observed domain** the producer holds, accepted or rejected.

Coverage is that set, by fact id, not a height, a time or a cursor. The fact-set node lists each
domain's facts in authored order, so the list is canonical: two producers holding the same facts
produce the same node and the same coverage digest.

**No notary.** Coverage, order and the authority position of every fact come from what the authors
signed: the author time and the fact id. No notary receipt, service watermark or service cursor
enters a certificate or its verification. This matches the optional-notary design
([FINALITY.md](FINALITY.md) on the `optional-notary` branch): every domain folds in authored order
`(authorTime, factId)`, and each fact is checked against the authority state folded from the
authority facts dated at or before it. A certificate is therefore correct for its covered set
whatever any service says, and a receiver can check it with no service at all.

**Anchors are optional evidence of completeness, not of correctness.** A certificate says "these
facts give this result". It does not say "these are all the facts". Under the optional-notary design
a receiver that also holds a domain's anchor statements can check that a covered set equals the
domain's accepted facts through a final cut `F`. The planned certificate field `cut: { throughMs,
anchors: [{ signer, seq, hash }] }` cites the statements that make `F` final; it will be added when
anchors land on main, and it stays optional. Without it, the receiver uses the knowledge rule below.

**Knowledge, not freshness.** As in the v2 protocol, a receiver joins the coverage of every
certificate it has verified from a source (per source and domain) into its required coverage `K`. A
result is `sufficient` only when its coverage includes `K`. A certificate whose coverage is a subset
of `K` is `behind`; one that is neither a subset nor a superset is `incomparable` and waits for a
certificate over the union. An old certificate can never erase what a newer one taught the receiver.
Rejected facts count: coverage is input, not accepted effects.

## Replay verification

A receiver (another page, a server, or an outsider's browser) verifies a replay certificate by:

1. reading the genesis node, recomputing the log id and comparing it with `source`;
2. reading the fact set: every fact must verify (ML-DSA-65), target the source log, carry its
   domain's label, and appear once, in authored order;
3. folding the authority domain in authored order (`applyAuthorityFact` at each fact's author time);
4. folding the observed domain in authored order with one `DomainFoldEngine`, each fact checked
   against the authority at its author time, its topics running the programs the authority bound at
   that time (`ModulePrograms`, the same code a page session runs; modules come from content);
5. evaluating the projection (a JSON path into a topic's state, or the topic program's `query`); and
6. comparing coverage count and result with the certificate. Any difference rejects it.

This is the page session's own fold code, not a second implementation. Programs that depend on
derivations (`chronolog:derive`), foreign imports or private content are outside this profile and
reject with `PAGE_OBSERVATION_UNSUPPORTED`.

Cost: a cold verification is linear in the covered facts (one signature check and one program call
each). A follower that already verified a certificate keeps the folded engine of its last fact set;
when the next certificate's authority facts are unchanged and its domain facts extend the old list in
order, it folds only the new suffix (incremental following). A changed authority set or a fact
inserted earlier in authored order refolds from the genesis.

## Private logs

A private domain's facts travel as envelopes. Replay evidence over a private domain must disclose
the **decrypted inner facts**: each carries its author's signature, so the receiver can check
authorship, target and order, and replay. That is full disclosure of the covered facts to the
receiver, decided by the source when it shares. The receiver cannot check that the disclosed inner
facts are exactly the envelopes stored on the log (it lacks the key), so coverage there is "these
signed facts", not "the domain's envelopes".

Proofs are what avoid that disclosure. A sequence-proof certificate lets a receiver check a narrow
result (a count, a sum, a threshold, a record snapshot commitment) over private facts while seeing
only their ids, their count, the program and the output. This is the zero-knowledge value: a private
poll can publish a verified tally without publishing the ballots.

## Proof evidence

A proof certificate is the existing `chronolog-observation/v1` proof certificate. Its fields are
source-generic: `source`, linked authentication and projection receipts, a public sequence program
(`signed-updates` or `records` profile), coverage ids and the output. Verification reads the
receipts from content and runs the hash-pinned verifier WASM (`SEQUENCE_VERIFIER_CAS_REF`) under a
fuel meter, then requires the statement's source, program, coverage and output to equal the
certificate's (`verifyProofObservation`). It runs the same in Node, browsers and Workers.

**What exists.** Verification, packets, receiving, knowledge joining and the outsider verifier accept
proof certificates on page logs. The checked-in fixtures (`proofs/sequence/fixtures`) verify through
this path.

**What a page-fact proof needs.** The pinned guest images authenticate and order v2 operations:
they parse v2 operation cores, check signatures under the `chronolog/op/v1` domain, take the source
as the hash of a v2 genesis and order by `(time, author, id)`. A page fact differs in all four:

| | v2 guest | Page-fact guest (required) |
| --- | --- | --- |
| Input | `SignedOperation` core (8-key CBOR) | `SignedFact` (kernel CBOR, `encodeUnsignedFactPayload` signed) |
| Source | `hash("chronolog/genesis/v1", genesis)` | `genesisLogId(DomainLogGenesis)` (`chronolog/genesis/v3:` domain) |
| Coverage id | `hash("chronolog/op/v1", core)` | `computeFactId(fact)` |
| Order | `(time, author, id)` | `(authorTime, factId)`, the authored order |
| Rows (`signed-updates`) | updates of each operation | command parts of each fact (`topic`, `command`, `input`) |

So page proofs need a page-fact authentication image and a page-fact projection image (reusing the
expression evaluator and the `records` profile), a rebuilt and re-pinned verifier WASM, and fresh
receipts. None of that is built yet; building and proving are heavy native jobs that the owner runs
explicitly. Until then a page cannot produce a proof of its own facts, and proof certificates on page
logs are verified only for sources the pinned guests cover.

**Proving is optional and owner-run.** Replay stays the default evidence. Proving runs natively for
minutes (`tools/prove-sequence.mjs`), on a device that holds the private facts, since ZK hides the
witness from the receiver, not from the prover. The session never proves on its own: an owner proves
explicitly and attaches the receipts (`observations.attachProof`), which the session verifies before
it will share them.

## Delivery

A packet is plain content: certificates and the nodes they link. Any transport may carry it, and a
receiver trusts none of them.

**Outbox on the source log.** `outbox.send(name, target)` prepares the export's certificate,
publishes the packet's nodes as public content of the source log, and writes one outbox fact to the
source log's outbox topic: `{ to, name, certificate }`. The fact declares the certificate's content
(`UnsignedFact.content`), so a service settles it only once it holds the packet. The outbox topic is
an ordinary topic in a public domain of the source, bound to a small pinned program
(`PAGE_OUTBOX_PROGRAM`) by an administrator (`outbox.install(domain)`). A private page needs one
public domain for its outbox.

**Following.** `observations.follow({ genesis, host, intervalMs? })` on the receiving page reads the
source log as any reader can (an ephemeral reader identity, its own memory store) (its public domains, from its service or its peers), takes the outbox entries
addressed to the receiving log, fetches each certificate's nodes from the source log's content,
verifies them locally and records the result. The source's service is an untrusted store: it can
withhold or delay a delivery, never change a result.

**Receiving.** `observations.receive(packet)` verifies and records evidence in the receiving
device's store: the certificate id, its coverage and the joined knowledge per source and domain.
Every device of the receiving page verifies for itself. Evidence is local: no device writes another
device's verdict into the log as a fact for others to trust. Stored packets are verified again when
a session first reads its evidence after opening.

`observations.get(name)` reports a connection's state: `pending` (nothing received), `verified`
(a certificate covers every fact of the source domain this device learned from any verified
certificate), `behind` or `incomparable` (no certificate does: the best one covers a subset of that
knowledge, or different facts) or `conflict` (two certificates over the same coverage disagree, which a correct
fold never produces). It carries the result, the certificate, the evidence kind and the coverage.
Proof certificates verify only on a page that holds the pinned verifier (`observations.useVerifier(wasm)`,
which refuses other bytes); `@chronolog/peer-session/sequence-verifier.wasm` ships it.

## Exports

`observations.defineExport({ name, domain, projection })` names a projection the page shares, on
the device that shares it. `share(name)` and `outbox.send(name, target)` prepare certificates for
it. A receiver states what it expects (`connect({ name, source, domain, projection })`), and a
received certificate counts for that connection only when its source, domain and projection equal
it. The v2 protocol also binds a source-side disclosure policy (`$exports`) into each delivery, so
a receiver can check the source consented to it. Page exports do not do that yet: an export is local
configuration of the sharing device. Binding it on-log (an exports topic whose state the same replay
proves) is a follow-up.

## Outsider verification

`verifyPageObservation(packet, { verifierWasm? })` from `@chronolog/peer-session/proofs` verifies a
packet with nothing but the packet: a fresh in-memory content store, the genesis it carries, a
QuickJS sandbox for replay, and the pinned verifier WASM for proofs. It returns what was proved:
the source log id, the domain, the projection, the result, the coverage count and digest, and the
evidence kind (`replay` or `sequence-proof`). It needs no service, no account and no membership. A
browser that knows a page's genesis (or only its log id) can check that a result came from that log's
signed facts.

## What this does not establish

- That a certificate covers every fact of its source. Coverage is exact; completeness needs anchors
  (optional) or the receiver's accumulated knowledge.
- That the source consented to a particular recipient (no on-log disclosure policy yet).
- Facts about a private domain's envelopes from replay evidence: it covers the disclosed inner facts.
- Anything about derivations, foreign imports or private content reads (unsupported profile).
- Page-fact proofs (no page-fact guest yet). Proof certificates verify for sources the pinned guests
  cover.

## Device-registry proofs

`fdb75db2` removed the native authority proof profile (`proofs/sequence/core/src/native_authority.rs`):
a Rust re-implementation of the v2 controller-endorsement fold (devices, grants, delegations,
controller rotation) whose `authorized` query proved "this device key is authorized for this target
and capability by that log" over private operations. It was removed because the authority moved
into pinned programs with a shared request ledger, and a separate hand-mirrored fold no longer
proved the computation receivers rely on.

Recommendation: do not restore it. A page log's authority is the Datalog authority domain
(`datalog-authority.ts`), which is public and small, so device authorization across pages is a
replay observation over the authority domain (the profile above), with no proof needed. If a private
authority ever needs a proof, prove it with the general page-fact guest over a fixed fragment
generated from the same authority source, not with a second hand-written fold that can drift.
