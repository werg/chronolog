# Process proof assets

- `wasm-native-checker.wasm`: the verifier of process proofs, as it was built. Its hash is what a certificate names.
- `wasm-native-checker-metered.wasm`: the same with its fuel meter, which a device runs. `src/wasm-native-checker-wasm.ts` carries it in the package.
- `wasi-process-zk.wasm`: the `zk` command, which Chronolog OS installs as `/pkg/zk`.

`tools/build-wasm-native-checker.ts` builds all three and writes that file and their pins (`wasm-native-checker-artifact.ts`). See [WASI process proofs](../../../docs/WASI_PROCESS_PROOFS.md).
