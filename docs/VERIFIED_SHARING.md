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

Every component a recipient relies on is computed by a pinned program or a pinned proof profile,
with no reserved host execution branch.

| Component | Semantic source | Evidence used by a recipient |
| --- | --- | --- |
| Application command/query | Pinned interpreter and program under the source runtime | Independently authenticated replay of the exact source cut |
| Narrow private computation | Qualified `signed-updates` or `records` sequence-proof profile | Pinned transparent STARK receipts with linked operation authentication |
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
