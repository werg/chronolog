# Page proof backend

One transparent STARK backend authenticates the signed facts of a v3 page log
(`page/`: `SignedFact`s in authored order) and derives bounded projections. State is
an output of replay, never a trusted prover input. [Page observations](../../docs/PAGE_OBSERVATIONS.md)
define coverage, authentication/computation linking and the certificates that carry these
receipts.

## Profiles

- `signed-updates`: attributes of authenticated command parts, with no claim that the
  page's programs accepted them.
- `records`: the bounded records fold of one topic; numeric, boolean and string
  predicates, aggregates, tallies and salted state commitments.

The bounded expression language supports filters, comparisons, arithmetic, boolean
composition, string predicates and final predicates over aggregate results.
Arbitrary QuickJS, SQLite and encrypted facts are outside these profiles. Snapshot
commitments cannot bootstrap a page without separately verified authority history.

Authentication is reusable across projections. `page-authenticate` keeps signatures
private. A batch can instead disclose its signature rows (public key, 64-byte ML-DSA
representative, signature); the recipient checks every signature outside the zkVM
(`packages/materializer/src/page-signature-rows.ts`). Disclosed rows allow linkability
and candidate-message tests.

The v2 operation-sequence guests (`core`, `guest`, `host`, `methods`, `external`), their
records template and fixtures are deleted; page logs do not use the v2 operation codec.

## Build and verification

Use the [shared pinned toolchain](../common/README.md), then run from the repository root:

```sh
node tools/build-sequence-proof.mjs
node tools/protocol-cargo.mjs test --locked --manifest-path proofs/sequence/Cargo.toml -p chronolog-sequence-verifier
pnpm exec vitest run packages/verify/src/sequence-proof-pins.test.ts packages/verify/src/page-sequence-proof.test.ts
```

The build pins the page guest images and the raw/metered verifier WASM. It is Chronolog's one
receipt verifier: it compiles in the two page-fact images (`page/`) and the WASI process
reference image (`proofs/wasi/verifier/src/image-id.rs`), and selects one by journal format;
`chronolog_zk_verify_image` takes an explicitly named WASI jet image for WASI process journals
only. Publishers cannot select an image or substitute another verifier. The verifier rejects
unlinked authentication, wrong source/label/program/coverage/output, unresolved assumptions and
non-STARK receipt formats.

For shared desktop CPUs use the bounded launcher:

```sh
CHRONOLOG_SEGMENT_PO2=19 node tools/prove-sequence.mjs page-authenticate page/fixtures/page-authenticate.json auth.receipt auth.journal private-auth-work
CHRONOLOG_SEGMENT_PO2=19 node tools/prove-sequence.mjs page-project page/fixtures/page-tally.json query.receipt query.journal private-query-work
```

Segment sizes 16–19 use an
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

Use cryptographic randomness outside synthetic fixtures; do not regenerate salts
or identities between stages.

## Regenerating the committed artifacts

Every committed receipt is pinned to the guest images it was proven by. Any change to a page
guest source or the shared proof code changes an image and invalidates every receipt. Build first
(`node tools/build-sequence-proof.mjs`), then `tools/regenerate-page-proof.mjs` mints a fresh page,
proves every page fixture one bounded job at a time and writes `page/fixtures/receipt-bundle.json`:

```sh
source <toolchain-cache>/env.sh
CHRONOLOG_SEGMENT_PO2=19 node tools/regenerate-page-proof.mjs
```

After an interruption, `--from prove` resumes from verified checkpoints; `--from fixtures` starts
over with a new page.

The ordinary test suite catches drift without the toolchain:
`packages/verify/src/sequence-proof-pins.test.ts` checks that the guest sources still hash to
`build-inputs.json` (written by the build), that the shipped verifier assets are the pinned build
and its metered instrumentation, and that the page receipt bundle names the current images.

The [shared cryptographic profile](../common/README.md) records exact roots and
assumptions. In particular, proof soundness targets are independent of ML-DSA-65's
security category. No external audit or complete implementation proof is claimed.
