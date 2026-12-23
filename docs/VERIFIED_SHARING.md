# Verified sharing through pinned execution

Chronolog verifies a source computation before another log relies on it. The source's exact
interpretation, command/query programs, logical requests and dependencies determine that computation.
The recipient independently chooses which source and result may confer permission. A relay,
publisher signature, transport address or source administrator's asserted snapshot does not prove
that the computation was performed.

This document describes the common execution and evidence architecture. The
[page observations guide](PAGE_OBSERVATIONS.md) covers exports, consent, sharing, receiving and
following on page logs. The
[interpretation notes](INTERPRETATION.md) cover command identity, effects and acceptance.

## One semantic path

Every component a recipient relies on is computed by a pinned program,
with no reserved host execution branch.

| Component | Semantic source | Evidence used by a recipient |
| --- | --- | --- |
| Application command/query | Pinned interpreter and program under the source runtime | Independently authenticated replay of the exact source cut |
| One run of a WASI program | [Process proofs](WASI_PROCESS_PROOFS.md) | Pinned transparent STARK receipts |
| Domain checkpoint | A fold state an owner or admin device signed a claim over | The trust the reader gives that signer, or independent replay of original facts |

A Merkle path proves inclusion in a committed batch. It does not prove that the source accepted the
batch. An original signature authenticates a fact. Its acceptance still depends on the pinned
program, shared request ledger and source history admission.

## Exact inputs, requests and knowledge

Every source fact has a signed log, author, command ID and visibility scope. The canonical logical
request identity includes those fields and the atomic application owner. Random nonce bytes and
signature randomness do not create a new logical request. The first selected fact binds its semantic
intent, including when its command is rejected. An equivalent retry reuses that result; conflicting
intent under the same request key is rejected.

Authenticated knowledge joins monotonically per source and semantic domain. Coverage records input
knowledge, not a list of accepted effects or eligible transport contributors. Rejected facts remain
relevant. Results are usable only when their evidence covers the receiver's accumulated requirements.
Incomparable cuts require reconciliation; no timestamp selects an arbitrary winner. Negative results
retain their knowledge too.

## Replay, transport and encryption

Bounded replay of a source cut, how its evidence is delivered and the limits on memory, facts and transfer are described in [page observations](PAGE_OBSERVATIONS.md#replay-verification) and its Delivery and Private logs sections. Encryption grants read access only; send authority comes from the independently checked signing key and source program. Irreversible application effects need a separate explicit acceptance and settlement policy.

## Proof scope

A [process proof](WASI_PROCESS_PROOFS.md) shows what one run of a WASI program computed, to somebody
who sees neither its input nor its source. Proofs of a page's own state, of QuickJS and of SQLite are
not offered. What a page shows is checked by its path to a voted root, or by running its entries again.

Checking signatures inside a proof is what makes proofs of a page expensive. One ML-DSA-65 check is
1.0 to 1.4 million cycles of the RISC-V machine, and a CPU proves one to two thousand cycles a second.

## Qualification

Correctness checks exercise shared request conflicts, equivalent nonce retries, cold continuation,
private/public authority parity, grant-only senders, revocation, complete-cut reconciliation, malformed
query bindings, source substitutions and ciphertext tampering. Qualification of a source checkout is
separate from qualification of clean packaged archives and their downstream composition. Each release
archive records source provenance; downstream native and browser checks run against those exact bytes.

These tests support the stated boundaries. They do not prove global freshness, cryptographic key
erasure, arbitrary guest execution, automatic validator deployment or an external security audit.
