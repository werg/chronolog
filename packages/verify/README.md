# `@chronolog/verify`

Shared verification toolkit for Chronolog itself and for applications/templates built on Chronolog. See [Verification Architecture](../../docs/VERIFICATION.md).

## Subpath Exports

- `@chronolog/verify/reducer`: `chronolog-prop-qjs` (`quickjs-inline` deterministic reducer verification derivation) + `fast-check` stateful invariant, equivalence, and upgrade-compatibility helpers.
- `@chronolog/verify/tla`: deterministically bounded `tla-ts` runner (`runTlaCheck`, `runTlaProve`, `runTlaTraceValidation`, `createTlaTsDerivationRunner`) and `TraceRecorder` (`chronolog-trace/v1`).
- `@chronolog/verify/dst`: reusable discrete-event `DstCluster` and `DstNetwork` simulator (virtual clock skew, partitions, drops/duplicates/reordering, crash + cold reopen, blind-host parity).
- `@chronolog/verify/lean`: Stage A LemmaScript contract + body extractor (`extractLemmaScriptArtifacts`) and Stage B `nanoda` / `lean4export` proof-certificate verifier (`verifyLeanCertificate`, `createLeanCertDerivationRunner`).
