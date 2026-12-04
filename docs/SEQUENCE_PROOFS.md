# Sequence-based private proofs

Status: implementation and qualification of `chronolog-sequence/v1`. Consult the
[implementation report](../proofs/sequence/README.md) for measured results and
exact supported profiles. A passing native execution is not a cryptographic proof.

Current native authority proof observations are disabled pending receipt
qualification of the updated guest. Use native authority replay for current
membership and authorization. Historical authority receipts remain frozen
computation fixtures; they cannot enter target observation policy.

## 1. Object being proved

The primary object is a finite set of original signed Chronolog operations,
canonically ordered by `(authorTimestampMs, author, opId)`. A sequence is never
replaced by an authority's asserted state. State, indexes, summaries and snapshots
are derived outputs whose connection to the sequence must be independently checked.

Let `G` be the selected root genesis, `S = hashDomain(genesis, G)`, `C` an exact
covered operation set, and `L = canonicalOrder(C)`. A projection statement means:

```text
Every operation in C authenticates its original core under the fixed signature suite.
Every operation targets S.
P(G, L) = y, under the selected, pinned program/profile semantics.
```

Authentication of a signature does not establish source admission or application
acceptance. `signed-updates` explicitly proves authored data only. Profiles that
claim acceptance must verify their complete governance and reducer dependency
closure. Reject unsupported context rather than silently filtering it away.

The recipient selects `S` and `P` independently. Neither a producer-selected
verifier nor a producer-selected program establishes a desired claim.

## 2. Two linked statements

Authentication is reusable across queries and recipients:

```text
Authentication A_i:
  format, source, commitment, coverage

Projection Q:
  format, source, authentication: [A_i], coverage, program, output
```

`A_i` verifies every signature in a bounded batch, rejects duplicate operations,
and commits its canonically ordered operation IDs together with its source and a
private 32-byte random salt. Operation IDs bind the exact canonical core bytes.
The private-authentication receipt discloses neither payloads nor signatures.
The optional external-representative variant below discloses keys and signatures
and verifies them natively alongside a distinct binding proof. Coverage IDs are
explicit, sorted, unique, and public to the recipient in both variants.

`Q` opens each named batch commitment using private cores and salts, checks exact
coverage, rejects overlaps, globally orders the union, and evaluates the program.
It does not repeat signature verification. Its private witness omits signatures.
Batch boundaries do not determine operation order or evaluation order.

The receiver MUST verify Q AND an authentication receipt for EVERY exact A_i it
names. A valid Q alone proves a computation on possibly fabricated inputs. No
state assertion, signed checkpoint, partial receipt, or unresolved assumption can
substitute for a missing authentication proof.

The implementation uses separately pinned authentication and projection zkVM
images and a transparent, resolved succinct STARK for each receipt. It composes
receipts by exact journal equality at the receiver. This is cryptographic
composition without recursive aggregation of the application receipts; the RISC
Zero producer does recursively join execution segments and resolve Keccak work.

## 3. Coverage and eventual correction

A proof does not establish that its producer has seen every operation in existence.
The consumer maintains source-wide required coverage K, independent of whether
an observation's predicate was true. A result is provisionally usable only when
K is a subset of its proved coverage. Valid newly received evidence contributes
its covered IDs to K. Required coverage must survive removal of the operation or
participant that delivered the evidence; otherwise revocation could erase itself.

Incomparable histories require computation over their union, not choosing one
root by timestamp, producer rank or arrival order. New earlier operations can
invalidate a result, so maintained permissions and their dependent effects must
be re-evaluated. No real-time oracle or freshness clock is required. Existing
sharing evidence retention and rollback rules continue to apply.

The standalone verifier exposes `verifyEvidence` to authenticate source/program
evidence independently of K, and `verify` to additionally require coverage of K.
It does not own persistent knowledge, silently join observations, install membership,
or mutate the target. Consumers must retain and join verified evidence through
their observation policy before testing usability. In particular, incomparable
evidence must contribute to K even though its output is currently unusable.
A proof of false is still verified evidence. Absence of a usable proof is unknown,
not a proved negative.

## 4. Programmable narrow outputs

The program is public, exact and receiver-selected. It has a profile, a filter
expression and an output operator. One compiled projection image accepts many
programs; changing a predicate does not require compiling a new circuit.

Expressions: scalar literals, field paths, existence, equality, integer comparison,
checked addition/subtraction/multiplication, short-circuit boolean composition,
negation and literal substring search. Integers must stay within JavaScript's
exact signed safe-integer range. No floating point, ambient I/O, dynamic code,
regular-expression engine, user callbacks or unbounded recursion is supported.

An optional `result` expression runs over the aggregate `value`, matching `count`,
and `total` row count; only its scalar result is disclosed. This supports private
threshold/range predicates without revealing the underlying aggregate. It is not
available for snapshot output.

Outputs: `count`, `any`, `all`, `sum`, `min`, `max`, `last`, or a complete records
snapshot commitment. Filters are evaluated over ALL rows within coverage, never
a producer-chosen matching subset. Errors and missing fields fail the computation;
use `exists` with short-circuit boolean operators for optional fields.

`all` is true on an empty row set. Empty `sum` and `count` are zero; empty `any` is
false; empty `min`, `max` and `last` are null. `last` follows canonical operation
and update order for authored updates, lexicographic record-key order for records,
and the sole result row for device authorization. It is not wall-clock recency.

Rows and program literals are typed. Equality has no coercion. Integer overflow
fails rather than wrapping. Field access addresses object properties, not ambient
prototype properties. Full objects/arrays cannot be disclosed by `last`.

## 5. Source profiles

### Authored updates

Rows contain `id`, `author`, `time`, `handle`, update index `update`, `topic` and
`input`. Each authentic covered operation contributes every update in its signed
order, including updates whose eventual reducer outcome is rejection. This profile
is useful for content predicates and authored assertions. It MUST NOT be presented
as proof of source membership, source acceptance or a materialized state.

### Records

`createSequenceRecordsGenesis` creates a root with empty `records`, fixed writers,
immutable governance and an exact hash-pinned reducer. The prover compares EVERY
genesis field with the compiled template, allowing only salt and writer identities
to vary. There is no branch, inherited state, execution checkpoint, policy upgrade,
reducer upgrade or attested base. Multiple writers are supported; no writer is
trusted to calculate the result.

The records reducer supports `put { key, value }` and `remove { key }`. Values are
flat scalar records. Canonical first `(author, operationId)` wins idempotency even
when its payload is rejected. Rejections remain in coverage. Removal deletes the
record; a later valid put may recreate it. Use explicit grant generations or the
native authority profile when permanent revocation is required.

All contributors must belong to the immutable writer set. An outsider or unsupported
operation makes this profile unavailable rather than silently dropping evidence.
The source state is reconstructed from empty genesis over the complete union.
Query rows are `{ key, value }` from that reconstruction.

### Device authorization

Authorization uses the native `$authority` profile. A fixed `authorized` query
binds the generation, signing key, wrap key, recipient origin and required
capability. It derives its boolean from the complete selected controller
endorsement sequence. Disclosed native evidence and proof-backed evidence use
the same typed projection and authority knowledge domain. The retired
single-administrator device-registry profile is not accepted.

## 6. Snapshot correctness

For the records profile, `snapshot` MUST use the literal true filter. The guest
replays every covered operation and outputs a salted commitment to:

```text
(source, sorted coverage, snapshot salt, canonical records state)
```

A recipient with the snapshot bytes and salt independently recomputes this
commitment using `sequenceSnapshotCommitment`. The source identity pins the exact
reducer and empty initial state. There is no authority that can substitute an
arbitrary state. The snapshot can be encrypted separately for its recipient.

This proves a complete records-TOPIC state snapshot. It is NOT a native Chronolog
execution checkpoint: it does not include execution receipts, control state,
idempotency maps or group partitions required for continued kernel execution.
Do not pass it off as an independently verified `chronolog-exec/v2` root or bypass
ordinary snapshot admission. Full arbitrary QuickJS/SQLite snapshot correctness
is not implemented by this profile.

## 7. Privacy and encryption

ZK hides private witness bytes from proof recipients, subject to the selected
proof system's guarantees. Disclosed metadata includes source identity, operation
IDs/counts, batch boundaries, program, output, proof shape and size. Publicly
retrievable source operations remain publicly retrievable. An operation ID may
correlate with independently observed history. Repeated adaptive predicates may
reveal private values; disclosure/query policy belongs to the source relationship.

Production batch and snapshot salts MUST be fresh random 32-byte values retained
with their private witnesses. Fixture salts are deterministic synthetic test data.
A salt does not hide explicit coverage IDs.

The initial profile handles original public-visibility operation cores privately
inside the proof. Encrypted-operation contexts are rejected. This does not claim
to prove that arbitrary decrypted bytes match a source ciphertext. A future
private-log profile must prove envelope authentication, key/context binding and
the complete control dependency closure. Proving facts about a separately supplied
plaintext is insufficient.

ZK does not hide a witness from the prover. Run proving on an authorized device or
service. An untrusted cloud prover needs a separate confidentiality mechanism.

## 8. Efficiency and boundaries

Cache authentication proofs by exact guest identity and batch commitment. Query
changes reuse them. Newly arrived facts can form a new immutable batch; old batch
signature proofs remain reusable, including after a late insertion. The projection
stage reorders the union and reconstructs its result. The receiver caches only
successfully verified authentication receipts, with bounded local storage.

Current projection work is O(covered input plus program evaluation), not O(1) and
not logarithmic private querying. General state-dependent replay can require a
changed suffix after a late insertion. Recursion does not remove that work.
Small query output does not imply small proving work. The current backend is a
portable correctness implementation with measured costs, not a throughput SLA.

To improve throughput further without introducing an authority: prove authenticated
sequence indexes at ingestion, add complete range/filter proofs, specialize common
operators, use incrementally composable folds, and aggregate independent receipts.
An index or intermediate state is usable only with a proof deriving it from the
source sequence. Global mutable SQL and arbitrary JS require their own exact
execution semantics and cost qualification.

## 9. Resource profile

The implementation bounds: 16 batches, 256 total operations, 128 KiB canonical
CBOR objects, 16 updates per authored operation, payload depth 16/4096 values,
128 program expression nodes, depth 16, 1,000,000 expression evaluations, 16 KiB
program JSON, 32 KiB journals and 1 MiB receipts. Whole producer witnesses are
also bounded to 8 MiB JSON. These are simultaneous ceilings, not a promise every
combination fits. Exceeding any limit fails closed.

Records: up to 16 immutable writers, 256 current records, 16 scalar fields per
record, 1–64 ASCII alphanumeric/underscore/hyphen key bytes, and up to 128 printable
ASCII bytes per string. These bounds keep valid state below the template's state
size/JSON node limits. The device profile retains its smaller existing bounds.
Unsupported operations can prevent proof availability; do not omit them to fit.

Verification uses a hash-pinned import-free WASM module with 16 MiB memory maximum
and deterministic fuel. Dynamic browser/Node and static Worker compilation use
the same instrumented bytes. All linked receipts share one supplied fuel meter.
Fake, composite, Groth16, wrong-image, malformed, trailing-byte and unresolved
receipts are rejected. Full receipts must use the pinned recursion/Keccak roots.

## 10. Validation obligations

Require actual receipts for signed authentication, a nontrivial attribute and a
snapshot; independent native/QuickJS differential replay; browser verification;
source/program/result/coverage substitutions; omitted or mismatched authentication;
fake receipts and real unresolved assumptions; cold verification without witnesses;
late removal invalidation; exact source-template pins and reproducible guest builds.

The TLA model checks composition and monotone evidence retention under assumed
cryptographic soundness. It does not prove cryptography or compiler equivalence.
The Rust/QuickJS differential suite tests the semantic specialization; it is not a
formal proof that arbitrary QuickJS is reproduced by the Rust implementation.

## 11. Route to higher throughput

The next version should reduce proved work before adding a larger proof service:

1. **Authenticate and normalize once.** Extend the ingestion receipt to bind a
   compact typed operation tape to the original signed cores. Intern full signing
   keys, retain canonical time/author/op-ID ordering, and prove every field
   extraction. Queries can then consume the proved tape without repeatedly
   parsing CBOR, formatting large keys or verifying signatures. The normalization
   schema and encoding become pinned protocol semantics. A producer-created tape
   without that derivation proof is insufficient.
2. **Prove complete indexes.** Derive ordered field/range indexes from that tape,
   preserving coverage and every contributing operation. Membership paths alone
   cannot establish a complete filter: prove range boundaries and exclusions too.
   Pin path types and comparisons, and reject schema/version mismatches. Begin
   with fixed typed fields and exact predicates rather than arbitrary JS indexing.
3. **Reuse computation safely.** Batch multiple independently selected narrow
   queries into one execution; add reusable interval folds for operators whose
   composition is proved. For stateful reducers, prove the incoming state and
   exact transition relation as well. A late earlier operation may invalidate a
   suffix; interval aggregation cannot replace canonical replay or idempotency.
4. **Qualify desktop CPU proving.** Measure complete proof wall time, peak RAM,
   proof bytes and verifier fuel on realistic batches
   with many queries per authentication receipt. Compare cold ingestion with
   amortized query cost. Execution-only cycle counts and fast verification are
   not evidence of high-throughput proving. Optimize the producer;
   receivers still accept only the pinned statement, image and proof parameters.
5. **Expand snapshots deliberately.** A native execution checkpoint needs the
   exact pinned kernel/reducer semantics, governance, receipt/effect and
   idempotency maps, partition roots and dependency closure. Prove these from
   genesis or another independently proved checkpoint. The records snapshot
   implemented here proves none of the omitted native execution fields.

The first three steps keep operations as the authenticated foundation while
allowing proved derived structures to make repeated queries economical. None of
these throughput extensions is enabled by the current v1 receipt format.

## 12. CPU-oriented privacy and semantics choices

The intended proving target is a desktop CPU without a GPU. The most valuable
protocol change to evaluate is a signed, selectively disclosable operation
format: signatures authenticate a canonical header and salted payload commitment.
Recipients can verify ML-DSA-65 natively while a private computation proves
openings and predicates against that exact commitment. Signature validity alone
still does not establish source admission or accepted reducer outcomes.

The selectively disclosable header is a proposed new format. Existing signed
cores also admit a separate, narrower optimization: prove their exact FIPS 204
message representatives and verify the disclosed signatures outside ZK. This
does not reinterpret the signatures. New headers must bind
the source, canonical ordering fields, idempotency handle, schema, routing fields
and payload root, with an unambiguous canonical encoding. Field commitments must
bind the schema, path, type, value and independent random salt. Receivers must
independently authenticate the covered headers, not trust a publisher's root.

Disclosure is to the receiving verifiers, which can include a blind host when the
result controls public admission. It need not mean publication to the Internet.

| Choice | Privacy cost | Work that can be removed |
| --- | --- | --- |
| Disclose author keys, signatures and proven ML-DSA representatives | Author identity and signature linkability; candidate-core tests | ML-DSA lattice verification inside ZK, with a separate preimage proof still required |
| Disclose a field and its commitment opening | Recipient learns that exact value | ZK for that field's opening/predicate; source acceptance still needs replay or proof |
| Disclose signed headers, keep payloads hidden | Author/order/activity and chosen routing metadata become linkable | Signature verification inside the private computation |
| Disclose a complete relevant operation partition | Recipient learns that partition's history | Private replay of that partition, if governance and other dependencies are also available |
| Reveal indexed keys, buckets, or matching positions | Equality, grouping, coarse values or access patterns leak | Some private search/filter work, provided completeness remains checked |
| Allow larger proofs and visible execution length | More bandwidth and possible length leakage | Some recursive compression; this does not remove execution proving |

Format restrictions worth benchmarking include fixed schemas and numeric field
IDs, bounded integers and strings, packed binary witnesses, interned author keys,
and one canonical serialization. Semantics restrictions are more consequential:
single-partition operations, partition-scoped idempotency, explicitly closed
governance dependencies, per-key updates, and operators with proved associative
composition. Cross-partition atomic writes or global idempotency can otherwise
make an apparently unrelated operation relevant to a narrow proof.

For authorization, permanent generation revocations and relationship-scoped
grant/revoke partitions offer a particularly simple fast path. For arbitrary
private filters, membership paths are insufficient: prove exclusions or derive
an independently verified complete index. These remain provisional claims about
explicit coverage, with union/recomputation when earlier evidence arrives.

The proposed architecture has three interchangeable verification paths under one
source/coverage/program envelope: native disclosed evidence, specialized private
typed computations, and general zkVM replay. A specialized STARK must have an
analyzed zero-knowledge composition; enabling a library's hiding commitment alone
does not establish end-to-end privacy. Elliptic-curve range-proof systems would
introduce a separate, non-post-quantum security choice and are not an automatic
replacement for the current hash-based backend.

References: [selective-disclosure commitments and salts](https://www.rfc-editor.org/rfc/rfc9901.html),
[RISC Zero guest optimization](https://dev.risczero.com/api/3.0/zkvm/optimization),
[receipt/compression layers](https://dev.risczero.com/proof-system/), and
[specialized STARK composition boundaries](https://github.com/Plonky3/Plonky3/blob/main/docs/architecture.md).

### Memory-bounded desktop proving

`tools/prove-sequence.mjs` accepts `CHRONOLOG_SEGMENT_PO2=19` (default 20).
This changes only producer execution segmentation; the same pinned verifier and
proof statement apply. Smaller segments may take longer but reduce segment-prover
RAM. The checkpoint manifest binds the selected size: use a distinct checkpoint
directory when changing it. The wrapper caps a compact run at 8 GiB and requires
12 GiB available before starting; the standard cap is 12 GiB with 16 GiB required.
Both stop if host available memory falls below 4 GiB, disable swap, and serialize
local proof jobs. Genuine private-authentication, aggregate and disclosed-signature
receipts have completed at size 19. Segment workers were observed near 4.4 GiB RSS;
this is an observation, not a measured whole-job peak or a guarantee for every
witness. Memory guards remain mandatory. `CHRONOLOG_PROVER_THREADS=1|2|3|4` caps CPU
parallelism; `CHRONOLOG_PROVER_MEMORY_GIB` can lower the job cap down to 2 GiB.
The launcher always reserves a further 4 GiB for the host. A 2 GiB cap is useful
for composing already-proved segments, but can exhaust the prover during a new
segment; completed cryptographically checked steps remain resumable.
A size 18 segment run has also completed individual segments under a 4 GiB cap.

### Disclosed-signature authentication

The optional `external` producer proves private core-to-message-representative
bindings, while recipients verify original ML-DSA-65 signatures natively. It uses
a separate guest dependency graph, image and journal format:

```json
{
  "format": "chronolog-sequence-external-auth/v1",
  "authentication": { "format": "chronolog-sequence-auth/v1", "source": "…", "commitment": "…", "coverage": [] },
  "bindingsRoot": "…"
}
```

`bindingsRoot` domain-separates and hashes a complete canonical table of
`[operationId, tr, mu]` rows in operation-ID order. For each original public key,
`tr = SHAKE256(pk, 64)` and
`mu = SHAKE256(tr || 0 || contextLength || context || "chronolog/op/v1" || 0 || canonicalCore, 64)`.
The fixed context remains `chronolog/ML-DSA-65/v1`. The private guest reuses the
canonical sequence parser and batch commitment; it emits no ordinary authentication
journal. Its statement becomes authentication only after every disclosed key,
representative and signature matches the bound table and verifies. Rows cannot be
omitted, duplicated, reordered or substituted. This is pure ML-DSA with an
externally verified representative, not HashML-DSA or a signature over claimed state.

The bundle carries the table via an optional `signaturesRef` on an authentication
receipt. Projection references forbid it. The table is bounded to 256 operations
and 3 MiB. Cache identity includes its complete canonical encoding; only successful
combined checks enter the cache, and warm checks charge the same deterministic
fuel. Private authentication receipts remain available and link to the same
projection commitments. The original two guest image IDs are unchanged.

This discloses author keys and signatures and enables candidate-core tests. The
representative is deterministic: batch salts do not blind it. A hidden random
original operation nonce helps resist guessing, but this mode must not promise
privacy for otherwise guessable complete cores. There is no individual attester:
each recipient verifies both the STARK preimage relation and the signatures.

The earlier one-operation fixture used 463,842 guest cycles versus 3,023,459 for
private authentication. Its real size-19 run completed with two execution segments,
one Keccak batch, and a 224,061-byte resolved receipt. This is a qualified example,
not a high-throughput claim for arbitrary histories. Runtime verification and
multi-operation throughput qualification remain separate gates.

The NIST [external-representative clarification](https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/faq/fips204-sec6-03192025.pdf)
permits this separation. Independent NIST ACVP acceptance and rejection vectors
are retained under `test/fixtures/mldsa/`; passing them is not FIPS module certification.

## Native authority profile qualification in progress

The new `authority` profile folds the same isolated controller-endorsement
subsequence as the TypeScript source kernel. Its public query descriptor can
select a generation, device/audience, exact authorization predicate or controller
epoch. The bounded expression language can inspect that query result. Snapshot
output commits the complete derived authority view and exact coverage, with an
independent salt; it does not authorize a state-only kernel bootstrap.

The frozen prover source at `62ffa16671493d72c469377b99661b229862c873`
matched 16 independently generated source-kernel histories, including quorum, identical retry handles, scoped pre-issuance
revocations, controller carry, replacement grants and conflicting rotations.
Receipts for that frozen source’s pinned native-authority images were independently
verified: authentication (3,499,882 guest cycles, 9 segments, 223,765 bytes),
authorization (1,622,308 cycles, 10 segments, 237,545 bytes), and the salted
snapshot commitment (1,817,478 cycles, 11 segments, 237,627 bytes). External
authentication also verifies (973,836 cycles, 6 segments, 224,061 bytes). The linked
authentication/authorization bundle also passed the public WASM verifier.
These are desktop CPU runs at segment PO2 18. They establish the fixture
statements, not general throughput or completion of the portable qualification
matrix. The coherent fixture hashes and verifier pin are recorded in
[`receipt-bundle.json`](../proofs/sequence/fixtures/receipt-bundle.json). Device-group
retirement and bounded delegation were added after that frozen source. They need
rebuilt guest images, fresh receipts and portable verification before their ZK
qualification can be claimed. Replay qualification does not fill that gap.
`qualification.json` retains historical benchmark measurements; it is not the
manifest for the current fixture bundle. Earlier receipt timings describe earlier
pinned images.
