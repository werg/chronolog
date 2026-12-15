# Verified observations on page logs

Status: implemented for page logs (`LogSession`, `LogApplicationSession`, `LogService`). It brings
the observation protocol of the standalone `ApplicationSession` ([verified sharing](VERIFIED_SHARING.md),
[sequence proofs](SEQUENCE_PROOFS.md)) to the log every Tendriller page runs on: replay evidence,
page-fact proofs (the pinned page guests in `proofs/sequence/page`), on-log consent, the outbox,
following and the outsider verifier.

A page can share a result with another page, or with anyone, without anyone trusting the page's
owner, its service or a notary to have computed it. The receiver checks the result against the exact
signed facts it came from, by replaying them or by checking a proof.

## Objects

| Object | Format | Holds |
| --- | --- | --- |
| Genesis node | kernel CBOR of the `DomainLogGenesis` | The source's public genesis. Its hash rule (`genesisLogId`) gives the log id, so the node pins the source |
| Fact set | `chronolog-page-facts/v1` | The covered signed facts, per domain, in authored order. Each fact is its own content node (`encodeSignedFact`) |
| Replay certificate | `chronolog-page-observation/v1` | Source, genesis node, observed domain, fact set, projection, result |
| Proof certificate | `chronolog-page-observation/v1` with `page.profile: 'page-proof/v1'` | Source, genesis node, observed domain, page-fact receipts and journals, program, coverage commitment, result |
| Consent | a replay certificate of the outbox's consent query, linked as `consent` | The source's signed declaration of who may receive an export |
| Packet | `{ certificate, nodes }` | A certificate and the content nodes needed to verify it. Transport-independent |

A replay certificate:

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

A proof certificate:

```ts
{
  format: 'chronolog-page-observation/v1',
  source: logId,
  page: { profile: 'page-proof/v1', genesisRef, domain },
  proof: { profile: 'risc0-page/v1', verifierRef, projection: { receiptRef, journalRef }, authentication: [{ receiptRef, journalRef }] },
  projection: { kind: 'page-sequence', program },
  coverage: { facts: coverageCommitment, count },   // chronolog-coverage/v1 over the proved fact ids
  consent?: consentRef,
  result: { present: true, value },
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

A private domain's facts travel as envelopes. Replay evidence over a private domain must disclose
the **decrypted inner facts**: each carries its author's signature, so the receiver can check
authorship, target and order, and replay. That is full disclosure of the covered facts to the
receiver, decided by the source when it shares: `share` makes such a replay only when asked
(`evidence: 'replay'`, otherwise `PAGE_OBSERVATION_REPLAY_UNASKED` or, for a page program,
`PAGE_OBSERVATION_PROOF_UNAVAILABLE`), the owner hands it to its recipient only, and the outbox never
publishes one (`PAGE_OUTBOX_PRIVATE_REPLAY`). The receiver cannot check that the disclosed inner
facts are exactly the envelopes stored on the log (it lacks the key), so coverage there is "these
signed facts", not "the domain's envelopes".

Proofs avoid that disclosure. An export declared `evidence: 'proof'` (a page program only) is a
proved export: it is shared with its proof or members' attestations, never by replay, even when
asked and before a proof is attached (`PAGE_OBSERVATION_REPLAY_REFUSED`, before a fact is read), on
a public domain too. `prepare` never replays a private domain a proved export covers. A page-fact proof lets a receiver check a narrow result (a count, a
sum, a tally, a threshold, a record snapshot commitment) over private facts while seeing only their
ids, their count, the program and the output. This is the zero-knowledge value: a private poll
publishes a verified tally without publishing the ballots.

## Proof evidence

**The guests.** `proofs/sequence/page` holds a pair of RISC Zero guests over v3 page facts, built
and pinned with the v2 sequence guests (`tools/build-sequence-proof.mjs`) in their own workspace, so
the v2 images and receipts stay as they are. The pinned verifier WASM accepts both; it picks the
image by the journal's format.

| | v2 guests | Page-fact guests |
| --- | --- | --- |
| Input | `SignedOperation` core (8-key CBOR) | each fact's signed payload (`encodeUnsignedFactPayload`, canonical kernel CBOR) and signature |
| Signature | ML-DSA-65 over `chronolog/op/v1\0` + core | ML-DSA-65 over `chronolog/fact/v1` + payload, context `chronolog/ML-DSA-65/v1` |
| Source | `hash("chronolog/genesis/v1", genesis)` | the log id every fact targets (`target: { kind: 'log', logId }`, or its family with this log as the command's home) |
| Domain | none | the label every fact carries (`public`, `default` or a key group) |
| Coverage id | `hash("chronolog/op/v1", core)` | `computeFactId(fact)`: SHA-256 of payload and signature |
| Order | `(time, author, id)` | `(authorTime, factId)`, the authored order |
| Journals | `chronolog-sequence-auth/v1`, `-projection/v1` | `chronolog-page-auth/v2`, `chronolog-page-projection/v2` (with `label` and the batches' signature statements) |

The **authentication** guest checks every signature of one batch (up to 256 facts) and commits to
the batch: `{ source, label, commitment, coverage, signatures }`, the commitment hashing the
source, label, a private 32-byte salt and the ordered fact ids. `signatures` states the batch's
ML-DSA checks: the entries `tr ‖ µ ‖ SHAKE256(sig)`, sorted and cut by the circuit's canonical
plan under the batch's caps (`zk` by default), one digest per chunk, each the input of one proof of
the ML-DSA circuit (docs/VERIFIABLE_SHARING.md, Tier Z). The projection guest states the same
digests, so the two receipts agree on exactly which checks were made. The **projection** guest takes the same bytes without
checking signatures, recomputes the same ids and commitment (so it links only to that authentication
receipt), orders the facts as authored and evaluates the program. A projection receipt is never
accepted without every authentication receipt it names.

**The program** (`PageSequenceProgram`, `normalizePageSequenceProgram`) is public and part of the
statement:

```ts
{
  profile: { kind: 'signed-updates' } | { kind: 'records', topic },
  authors?: string[],      // SHA-256 of author keys (64 hex, ascending): only their facts make rows
  importers?: string[],    // as authors: only imports by these keys make rows (absent: authors)
  filter: Expression,       // the v2 expression grammar (field, literal, eq, lt, le, add, sub, mul, and, or, not, contains, exists)
  distinct?: Expression,    // keep the last selected row, in authored order, per value
  output: { kind: 'count' | 'any' | 'all' | 'snapshot' } | { kind: 'sum' | 'min' | 'max' | 'last', value } | { kind: 'tally', key },
  result?: Expression,      // a final predicate over { value, count, total }: only its value is disclosed
}
```

`signed-updates` rows are the command parts of the covered facts: `{ id, author, time, commandId,
part, topic, command, input }`, `author` being the SHA-256 of the key.

**Family commands and imports** ([forks](FORKS.md#fork-families-following-and-merging)). A fact
targeting the source's fork family is taken as itself only in its home (a copy names itself in the
target), else the run is refused (`family_not_home`). A family command written in another log enters as an import: the core checks
the import's signature and the imported command's (two signature checks in the batch's statement),
that the command is a public family command of the source's family (`import_target`), written in
another log (`import_own`), dated at or after the source's creation (`import_before_genesis`).
It folds at the import's place, as its author's command: `id` and `time` are the import's,
`author`, `commandId` and the parts the command's, and its rows carry `imported: { id, importer,
time }` (the command's fact id, the importer's key hash, the command's own author time). A command
applies once: taken as itself, or by the first import of it, in authored order, whose importer the
program takes (`importers`, else `authors`) and whose author it takes; a later import of it makes
no rows but stays in coverage, as the log's fold refuses it (`DomainFoldState.imported`). An import
of a command the source holds as itself is its own command (`import_own`). The source's family root and creation time come from its genesis
node, which the witness carries (`genesis`, the node's kernel CBOR) and the core checks against
`source` by the genesis hash rule. A family target naming a home, or an import, needs it
(`genesis_required`); without one the source is judged as a family root. `records` folds one topic's
`put { key, value }` and `remove { key }` commands with the v2 records rules (a retried request,
same author and `commandId`, applies once); rows are `{ key, value }` and `snapshot` commits to the
whole state. `tally` counts selected rows per string value of `key` (at most 64 values). Inputs must
be JSON with integers (a non-integer number or bytes in a covered fact rejects the witness).

A secret tally is `signed-updates`, filtered to the ballot command, `distinct` by `author` and a
`tally` of the choice: each voter key's last ballot, counted per choice. The fixture
(`tools/page-sequence-fixture.ts`) proves exactly that over a real page's private ballots, and its
expected output is the page's own reducer fold of the same facts.

**What a proof claims.** "These signed facts, by these keys, targeting this log with this label,
give this output under this program." `signed-updates` does not claim the page's programs accepted
the facts, and the guests do not fold the authority domain: a fact by a key that was never admitted
counts unless the program's `authors` excludes it. A receiver that must rule out ballot stuffing by
the prover (minting keys) checks `authors` against the source's public authority domain; binding
that check into verification is a follow-up. The log's import rules that need authority state are
the program's committed lists in the same way: `importers` stands for "the importer writes the
topics as a member" and `authors` for "the command's author writes here, as a member or as a guest
counted in the import's window". Neither is judged per topic or per time, nor are guest limits
counted: those need the authority registers and the guest-limit state at each position.

**Verification** resolves the proof verifier through the source's registry (`risc0-sequence`,
docs/SOVEREIGN_DOMAINS.md §4): an outsider takes the entry the genesis seeds, the source's own page
the entry in force at the certificate's coverage (the latest covered author time). The certificate
names the ref it was proved under (`proof.verifierRef`), so one proved before a rotation keeps
verifying; it must equal the resolved ref (`PAGE_OBSERVATION_VERIFIER_UNREGISTERED`), the entry must
be a proof verifier (`REGISTRY_NAME_UNKNOWN`) and the bytes run must hash to it
(`PAGE_OBSERVATION_VERIFIER_MISMATCH`); a registered build this client does not embed is
`PAGE_OBSERVATION_VERIFIER_UNSUPPORTED`. It reads the receipts and journals from content and runs
that verifier under a fuel meter (`verifyPageSequenceProof`), with the source and
program from the certificate and the label from the genesis node for the certificate's domain. Then
the statement's coverage commitment and count and its output must equal the certificate's.

**Proving is optional and owner-run.** Replay stays the default evidence for public domains. A
device that holds the facts (decrypted) proves, natively. The cost is the authentication guest's
ML-DSA-65 verification: about 1.4M cycles per signed fact, 1.0M for an author's later facts in a
batch. The checked-in fixture's two ballots are 2.3M cycles, 3 segments at
`CHRONOLOG_SEGMENT_PO2=20`, at about five minutes per po2-18 segment with lift and join on a loaded
4-thread CPU prover. Cost is linear in facts: the 256-fact limit
(`PAGE_PROOF_MAX_FACTS`) is about 360M cycles, days of such a CPU, so tallies beyond a few dozen
ballots need a GPU prover. Steps:

1. `observations.defineExport({ name, domain, projection: { kind: 'page-sequence', program } })`;
2. `observations.proofWitnesses(name)` returns the two witnesses (every held fact of the domain, a
   fresh salt). They contain the facts: they stay on the proving device;
3. `node tools/prove-page-observation.mjs witnesses.json bundle.json` proves the receipts one
   bounded job at a time (`tools/prove-sequence.mjs`, `CHRONOLOG_SEGMENT_PO2` 16 to 20). Facts go
   in authentication batches of 26, and each batch's receipt is cached by its fact ids
   (`CHRONOLOG_PAGE_PROOF_CACHE`), so a later proof re-proves only the batch with the new facts,
   and the projection;
4. `observations.attachProof(name, { bundle: decodePageProofBundle(json) })` verifies the proof with
   the pinned verifier and keeps the receipts; `share(name)` and `outbox.send(name, target)` then
   carry a fresh proof certificate (with the current consent).

The session never proves on its own.

### Process proofs and the receipt encoding

Chronolog OS proves `wasi-proc-v3` runs (`chronolog-wasi-process-proof/v2`,
[WASI_PROCESS_PROOFS.md](WASI_PROCESS_PROOFS.md)) with the same receipt profile (`proofs/common`:
one succinct STARK under the pinned recursion root) and the same verifier: Chronolog's one receipt
verifier (`assets/sequence-verifier.wasm`) compiles in the sequence, page-fact and WASI reference
images and selects one by journal format.

- **One receipt encoding: content references.** Page-proof and process-proof certificates link each
  receipt and journal as a public blob DAG (`receiptRef`, `journalRef`) and name the verifier by
  its registered ref (`risc0-sequence`); a packet carries the nodes. Outbox facts stay small, receipts
  deduplicate across certificates, and the certificate id commits to them through the links.
- **Evidence `process-proof`** (planned) beside `page-proof`: a page certificate whose projection
  names a `wasi-proc-v3` derivation binding and whose result is the disclosed output, verified with
  `verifyWasiProcessProof` and checked against the derivation's module, invocation and inputs. Its
  coverage is the facts the derivation consumed, so the knowledge rule applies unchanged. Consent is
  the same outbox consent.

## Delivery

A packet is plain content: certificates and the nodes they link. Any transport may carry it, and a
receiver trusts none of them.

**Outbox on the source log.** `outbox.send(name, target)` requires consent covering `target`,
prepares the export's certificate (with its consent), publishes the packet's nodes as public content
of the source log, and writes one outbox fact to the source log's outbox topic: `{ to, name,
certificate }`. Replay evidence over a private domain is refused (it would publish the inner facts);
a proved export of a private domain is delivered like any other. The fact declares the certificate's content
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
which refuses other bytes); `@chronolog/peer-session/sequence-verifier.wasm` ships it. Every stored
packet must still carry consent for the page when it is verified again after opening.

## Exports and consent

`observations.defineExport({ name, domain, projection })` names what a page shares, on the device
that shares it: a replayed projection, or a proved `page-sequence` program. A receiver states what it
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

`verifyPageObservation(packet, { verifierWasm? })` from `@chronolog/peer-session/proofs` verifies a
packet with nothing but the packet: a fresh in-memory content store, the genesis it carries, a
QuickJS sandbox for replay, and the pinned verifier WASM for proofs. It returns what was proved:
the source log id, the domain, the projection, the result, the coverage count and digest, the
evidence kind (`replay` or `page-proof`) and the consent it carries. It needs no service, no account and no membership. A
browser that knows a page's genesis (or only its log id) can check that a result came from that log's
signed facts.

## What this does not establish

- That a certificate covers every fact of its source. Coverage is exact; completeness needs anchors
  (optional) or the receiver's accumulated knowledge.
- That consent was not withdrawn after the covered outbox facts.
- Facts about a private domain's envelopes from replay evidence: it covers the disclosed inner facts.
- Anything about derivations, foreign imports or private content reads (unsupported replay profile).
- For proofs: that the page's programs accepted the facts, or that their authors were admitted
  (`authors` is the program's own list; checking it against the authority domain is a follow-up).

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
