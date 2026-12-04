# Sequence proof backend

One transparent STARK backend authenticates original Chronolog operation sequences
and derives bounded projections. State is an output of replay, never a trusted
prover input. The [protocol specification](../../docs/SEQUENCE_PROOFS.md) defines
coverage, authentication/computation linking and supported claims.

## Profiles

- `signed-updates`: attributes of authenticated authored updates, with no claim
  that application reducers accepted them.
- `records`: complete execution of the pinned bounded records profile; numeric,
  boolean and string predicates, aggregates and salted state commitments.
- `authority`: native controller quorum, generation grants, scoped revocation,
  controller rotation/carry and fail-closed governance conflicts. Fixed authorization
  queries bind recipient origin and both device keys. Snapshot commitments cover
  the complete derived authority view.

The bounded expression language supports filters, comparisons, arithmetic, boolean
composition, string predicates and final predicates over aggregate results.
Arbitrary QuickJS, SQLite, branch ancestry and encrypted source operations are
outside these profiles. Snapshot commitments cannot bootstrap a native kernel
without separately verified execution/authority history.

Authentication is reusable across projections. `authenticate` keeps signatures
and cores private. `external` proves canonical preimage bindings while disclosing
public keys, signatures and their 64-byte ML-DSA representatives; the recipient
checks every original signature outside the zkVM. Disclosed representatives allow
linkability and candidate-message tests. Both paths link to the same projection
receipts, with distinct pinned authentication images and journals.

## Build and verification

Use the [shared pinned toolchain](../common/README.md), then run from the repository root:

```sh
node tools/build-sequence-proof.mjs
cargo +1.93.1 test --locked --manifest-path proofs/sequence/Cargo.toml -p chronolog-sequence-core -p chronolog-sequence-verifier
cargo +1.93.1 test --locked --manifest-path proofs/sequence/external/Cargo.toml -p chronolog-sequence-external-core
pnpm exec vitest run packages/verify/src/authority-profile-differential.test.ts packages/verify/src/proof-keccak.test.ts
node tools/test-sequence-proof.mjs
```

The build pins three guest images and the raw/metered verifier WASM. Publishers
cannot select an image or substitute another verifier. The standalone verifier
rejects unlinked authentication, wrong source/program/coverage/output, unresolved
assumptions and non-STARK receipt formats. Qualification includes Node, static WASM,
Chromium and real workerd, cold and cached verification, and adversarial mutations.

For shared desktop CPUs use the bounded launcher:

```sh
CHRONOLOG_SEGMENT_PO2=19 node tools/prove-sequence.mjs authenticate proofs/sequence/fixtures/authenticate.json auth.receipt auth.journal private-auth-work
CHRONOLOG_SEGMENT_PO2=19 node tools/prove-sequence.mjs project proofs/sequence/fixtures/attribute.json query.receipt query.journal private-query-work
```

`external` selects the disclosed-signature guest. Segment sizes 16–19 use an
8 GiB cap and require 12 GiB available; size 20 uses a 12 GiB cap and requires
16 GiB available. One local job runs at a time, with four CPU cores, zero swap
and a 4 GiB host-memory reserve guard. Work directories contain private traces.
Completed segment/lift/Keccak checkpoints are independently verified on resume.
On a busy workstation, `CHRONOLOG_PROVER_THREADS=2` and
`CHRONOLOG_PROVER_MEMORY_GIB=6` lower the CPU and memory ceilings. Memory overrides
may only reduce the default cap; admission still requires that cap plus the same
4 GiB reserve. A cap too small for a segment stops that proof inside its cgroup.
These producer choices do not change the pinned guest or relax verification,
and the same segment-size checkpoint can resume with fewer threads.
`execute` measures guest work; it does not produce a proof.

The witness contains original genesis bytes, batches with private salts and core
bytes, a public program and an optional independent snapshot salt. Computation
witnesses omit signatures but preserve exact core bytes and authentication salts.
Use cryptographic randomness outside synthetic fixtures; do not regenerate salts
or identities between stages.

## Qualification status

The updated authority guest source needs new images and receipts before release.
Existing `qualification.json` and receipts describe earlier images and must be
replaced. They are not evidence that a changed guest or new source archive
has passed. Native Rust and TypeScript kernel agree on 33 persisted authority histories,
including full Home recovery, lost-manager replacement, scoped linked devices
and parent revocation; the records differential suite covers its own histories.
Those execution checks are separate from actual STARK receipt verification.

The observation protocol rejects native authority proof statements with
`OBSERVATION_AUTHORITY_PROOF_UNQUALIFIED`, including authority programs hidden
inside sequence projections. Native authority replay remains available. The
low-level verifier can still check historical receipts as frozen computations;
that does not admit them as current native authorization evidence.

The [shared cryptographic profile](../common/README.md) records exact roots and
assumptions. In particular, proof soundness targets are independent of ML-DSA-65's
security category. No external audit or complete implementation proof is claimed.
