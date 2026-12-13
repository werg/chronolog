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


The bounded expression language supports filters, comparisons, arithmetic, boolean
composition, string predicates and final predicates over aggregate results.
Arbitrary QuickJS, SQLite, fork ancestry and encrypted source operations are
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
node tools/protocol-cargo.mjs test --locked --manifest-path proofs/sequence/Cargo.toml -p chronolog-sequence-core -p chronolog-sequence-verifier
node tools/protocol-cargo.mjs test --locked --manifest-path proofs/sequence/external/Cargo.toml -p chronolog-sequence-external-core
pnpm exec vitest run packages/verify/src/authority-profile-differential.test.ts packages/verify/src/proof-keccak.test.ts
node tools/test-sequence-proof.mjs
```

The build pins the guest images and the raw/metered verifier WASM. It is Chronolog's one
receipt verifier: it compiles in the three sequence images, the two page-fact images
(`page/`) and the WASI process reference image (`proofs/wasi/verifier/src/image-id.rs`), and
selects one by journal format; `chronolog_zk_verify_image` takes an explicitly named WASI jet
image for WASI process journals only. Publishers cannot select an image or substitute another
verifier. The standalone verifier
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

The supported public profiles are `signed-updates` and `records`. The old Rust authority
fold has been removed. Authority now uses ordinary replay of the exact pinned interpretation,
command/query programs and shared request ledger, including ordinary facts that can consume an
endorsement's request identity. A separate endorsement-only guest cannot prove that computation.

The public sequence verifier rejects the removed `authority` program profile; observation
verification rejects authority projections even when genuine current receipts back them.

## Regenerating the committed artifacts

Every committed receipt is pinned to the guest images it was proven by. Any change to a guest
source, the shared proof code or the records template (which follows the standard
`sequence-records` program and the pinned QuickJS runtime version; it enables no builtins, so
builtin rebuilds leave it alone) changes an image and invalidates every receipt. One script rebuilds
everything in dependency order: the records template and fresh signed witnesses, the guests,
image IDs and raw/metered verifier, all six receipts (authenticate with its real unresolved
receipt, attribute, authorization, snapshot, and the derived disclosed-signature witness),
`fixtures/receipt-bundle.json`, then the verification commands above and `qualification.json`:

```sh
source <toolchain-cache>/env.sh
CHRONOLOG_SEGMENT_PO2=19 node tools/regenerate-sequence-proof.mjs
```

Proving goes through the bounded launcher described above, one job at a time. After an interruption,
`--from prove` resumes from verified checkpoints; `--from fixtures` starts over with a new identity.

The ordinary test suite catches drift without the toolchain:
`packages/verify/src/sequence-proof-pins.test.ts` checks that the guest sources still hash to
`build-inputs.json` (written by the build), that the template and every witness genesis match the
current standard program, that the shipped verifier assets are the pinned build and its metered
instrumentation, and that the receipt bundle names the current images.

The [shared cryptographic profile](../common/README.md) records exact roots and
assumptions. In particular, proof soundness targets are independent of ML-DSA-65's
security category. No external audit or complete implementation proof is claimed.
