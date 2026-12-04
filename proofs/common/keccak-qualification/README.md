# Keccak adapter qualification

This separate workspace checks the production guest's vendored Keccak adapter
without changing the sequence guests or their images. It performs execution
checks, not proof generation. A passing result says that the tested SHAKE streams
match; it is not cryptographic evidence for an application statement.

From the repository root, with the toolchain documented in the
[proof README](../README.md):

```sh
node tools/test-proof-keccak.mjs
```

The first command builds locked native and guest programs, then executes the
guest with Keccak batch sizes `2^16` and `2^17`. It compares 144 results per
backend: SHAKE128 and SHAKE256; empty input and boundaries around both 136-byte
and 168-byte rates; byte-at-a-time, whole-message and uneven incremental updates;
cloning before finalization; and 544-byte output read in whole, byte and uneven
chunks. Native Rust uses unpatched registry Keccak; the guest uses the production
adapter. The callback also requires the pinned Keccak control root and nonempty
unresolved proof obligations. It intentionally does not generate their proofs.

`vectors.json` contains 24 fixed streams generated with Python's `hashlib`:
input byte `i` is `(17 + 29*i) % 256`; output is
`hashlib.shake_128(input).hexdigest(544)` or `shake_256`. The normal
`@chronolog/verify` suite independently checks every stream with Node/OpenSSL
SHAKE and verifies the vendored upstream provenance. The native/guest command is
an additional toolchain qualification gate, not a silently skipped Node test.

The locked dependency versions are RISC Zero 3.1.0, RustCrypto SHAKE 0.1.0 and
Keccak 0.2.2. The adapter does not alter the ML-DSA 0.1.2 source. See its
[provenance and security boundary](../vendor/keccak/CHRONOLOG.md).
