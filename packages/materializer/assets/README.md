# Process proof assets

- `receipt-verifier.wasm`: Chronolog's one receipt checker. The WASI process reference image is
  compiled in; a jet's image is accepted when the caller names it.
- `receipt-verifier-metered.wasm`: the same with its fuel meter. `src/receipt-verifier-wasm.ts` carries it in the package.
- `wasi-process-zk.wasm`: the `zk` command, which Chronolog OS installs as `/pkg/zk`.

`tools/build-receipt-verifier.mjs` builds all three and writes that file and their pins
(`receipt-verifier-artifact.ts`). The reference image and the jet translator pin are in
`wasi-process-proof-artifact.ts`, written by `tools/build-wasi-process-proof.mjs`. See
[WASI process proofs](../../../docs/WASI_PROCESS_PROOFS.md). A changed image needs fresh real
receipts before a release.
