# Verified observations on page logs

Status: implemented for page logs (`LogSession`, `LogApplicationSession`, `LogService`). It brings
the observation protocol ([verified sharing](VERIFIED_SHARING.md)) to the log every Tendriller page runs on: replay, on-log
consent, the outbox, following and the outsider verifier.

A page can share a result with another page, or with anyone, without anyone trusting the page's
owner, its service or a notary to have computed it. The receiver checks the result against the exact
signed facts it came from, by replaying them.

To show a value without the entries behind it, show its path to the root that the log's signers voted for
([a path for somebody without the log](STATE_TREE.md#9-a-path-for-somebody-without-the-log)). The receiver then believes those signers. An observation needs nobody's
word, but hands over every fact it covers.

## Objects

| Object | Format | Holds |
| --- | --- | --- |
| Genesis node | kernel CBOR of the `DomainLogGenesis` | The source's public genesis. Its hash rule (`genesisLogId`) gives the log id, so the node pins the source |
| Fact set | `chronolog-page-facts/v1` | The covered signed facts, per domain, in authored order. Each fact is its own content node (`encodeSignedFact`) |
| Certificate | `chronolog-page-observation/v1` | Source, genesis node, observed domain, fact set, projection, result |
| Consent | a replay certificate of the outbox's consent query, linked as `consent` | The source's signed declaration of who may receive an export |
| Packet | `{ certificate, nodes }` | A certificate and the content nodes needed to verify it. Transport-independent |

A certificate:

```ts
{
  format: 'chronolog-page-observation/v1',
  source: logId,                       // 64-hex, = genesisLogId(genesis)
  page: { profile: 'page-replay/v1', genesisRef, domain, factsRef },
  projection,                          // { kind: 'json-path', topic, path } | { kind: 'query', topic, input }
  coverage: { facts: factsRef, count },
  consent?: consentRef,                // a replay certificate (see Consent)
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
enters a certificate or its verification. This is the log's own model ([FINALITY.md](FINALITY.md),
"Observation coverage and anchors"): every domain folds in authored order `(authorTime, factId)`
(`compareAuthored`), and each fact is checked against the authority state folded from the authority
facts dated at or before it (`evaluateLogAuthority`). A certificate is therefore correct for its covered set
whatever any service says, and a receiver can check it with no service at all.

**Anchors are optional evidence of completeness, not of correctness.** A certificate says "these
facts give this result". It does not say "these are all the facts". Under the optional-notary design
a receiver that also holds a domain's anchor statements can check that a covered set equals the
domain's accepted facts through a final cut `F`. The planned certificate field `cut: { throughMs,
anchors }` will carry each settlement signer's statement chain for the domain up to the statement
that seals `F` (a statement lists only newly covered entries, so a citation needs the chain, not one
hash), checked against the domain's finality binding as `decideDomain` does. It is not implemented
yet and stays optional: leaving it out changes nothing about what a certificate covers. Without it,
the receiver uses the knowledge rule below.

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

A private domain's facts travel as envelopes. An observation of a private domain must disclose
the **decrypted inner facts**: each carries its author's signature, so the receiver can check
authorship, target and order, and replay. That is full disclosure of the covered facts to the
receiver, decided by the source when it shares: `share` makes such a replay only when asked
(`evidence: 'replay'`, otherwise `PAGE_OBSERVATION_REPLAY_UNASKED`), the owner hands it to its recipient only, and the outbox never
publishes one (`PAGE_OUTBOX_PRIVATE_REPLAY`). The receiver cannot check that the disclosed inner
facts are exactly the envelopes stored on the log (it lacks the key), so coverage there is "these
signed facts", not "the domain's envelopes".

## Delivery

A packet is plain content: certificates and the nodes they link. Any transport may carry it, and a
receiver trusts none of them.

**Outbox on the source log.** `outbox.send(name, target)` requires consent covering `target`,
prepares the export's certificate (with its consent), publishes the packet's nodes as public content
of the source log, and writes one outbox fact to the source log's outbox topic: `{ to, name,
certificate }`. An export of a private domain is refused (it would publish the inner facts). The fact declares the certificate's content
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
fold never produces). It carries the result, the certificate and the coverage. Every stored
packet must still carry consent for the page when it is verified again after opening.

## Exports and consent

`observations.defineExport({ name, domain, projection })` names what a page shares, on the device
that shares it. A receiver states what it
expects (`connect({ name, source, domain, projection })`), and a received certificate counts for that
connection only when its source, domain and projection equal it.

**Consent is on the source log, signed.** `observations.consent(name, to)` (administrators only)
writes a `consent` command to the outbox topic: `{ name, export, to }`, where `export` is
`pageExportDigest(domain, projection)` and `to` lists the page log ids that may receive it, or `'*'`.
`withdrawConsent(name)` removes it. The outbox program refuses both from anyone but an
administrator, and refuses a delivery the consent does not cover.

Every certificate a page shares for a consented export links a `consent` certificate: a replay of
the outbox domain whose projection is the outbox program's consent query for that name
(`pageConsentProjection(name)`). Verification replays it like any replay certificate (so the
declaration's signature, its author's administrator rights at its author time and the program that
judged it are all checked), and requires its result to name this export's domain and projection.
The verdict reports the consent (`{ name, to, at }`). `receive` (and following) require it to cover
the receiving page (`PAGE_OBSERVATION_NOT_CONSENTED`); `verifyPageObservation(packet, { recipient })`
does the same for anyone. Consent coverage follows the knowledge rule like any replay: a certificate
proves the consent held over its covered outbox facts, and a withdrawal the producer did not cover is
not visible in it.

## Outsider verification

`verifyPageObservation(packet)` from `@chronolog/peer-session/proofs` verifies a
packet with nothing but the packet: a fresh in-memory content store, the genesis it carries and a
QuickJS sandbox. It returns what it found: the source log id, the domain, the projection, the result,
the coverage count and digest, and the consent it carries. It needs no service, no account and no membership. A
browser that knows a page's genesis (or only its log id) can check that a result came from that log's
signed facts.

## What this does not establish

- That a certificate covers every fact of its source. Coverage is exact; completeness needs anchors
  (optional) or the receiver's accumulated knowledge.
- That consent was not withdrawn after the covered outbox facts.
- Facts about a private domain's envelopes: an observation covers the disclosed inner facts.
- Anything about derivations, foreign imports or private content reads (unsupported replay profile).

## Device authorization

A page log's authority is the authority domain (`datalog-authority.ts`), which is public and small, so whether another page admits a
device is an observation of that domain like any other.
