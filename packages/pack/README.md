# `@chronolog/pack`

Build tooling and CLI for Chronolog reducers: the `chronolog` CLI (`init`, `pack`, `check`, `pack-npm`, `inspect`), a deterministic `esbuild-wasm` packer, ambient TypeScript reducer declarations, a static determinism linter, a canonical npm/JSR tarball ingester, universal bundle emitters, lockfiles, and a client for the `chronolog/registry` package registry. Output is a `chronolog-pkg/v1` CAS DAG for a `LogApplicationSession`.

## CLI (`npx chronolog`)

```sh
npx chronolog init my-app --template counter     # or sql | private | worker
npx chronolog check                              # CI determinism lint + capability check
npx chronolog pack --watch                       # emits reducers.bundle.mjs + .d.ts + chronolog.lock.json
npx chronolog verify                             # re-derives builds + asserts lockfile parity + Tier-0 props
npx chronolog plan-upgrade --current state.json  # compare session.bindings() pins and seals
npx chronolog pack-npm ./pkg.tgz --out pkg.mjs   # ingest an npm/JSR tarball into CAS
npx chronolog inspect device.sqlite --log-id ... # inspect lockfiles, bundles, genesis or stored log facts
```

## TypeScript reducer types

Add `"types": ["@chronolog/pack/reducer-env"]` to your `tsconfig.json` (or `/// <reference types="@chronolog/pack/reducer-env" />`) to get ambient module declarations for `chronolog:sqlite`, `chronolog:crypto`, `chronolog:cas`, `chronolog:wasm`, and `chronolog/*` standard modules. Import portable interfaces and `typedReducer` from `@chronolog/pack/reducer-types`.

## Programmatic Exports

- **`packReducers({ entries, cwd?, cas?, lint?, includeDerivation?, external? })`:** bundles each entry into tree-shaken ESM using hash-pinned `esbuild-wasm` (`ESBUILD_BUILDER_REF`) and returns `{ imports, casNodes, entries, lockfile, diagnostics }`. `chronolog:*` and `chronolog/*` stay external.
- **`formatPackedBundleModule(bundle)` / `formatPackedBundleTypes(bundle)` / `serializePackedBundle` / `deserializePackedBundle`:** emit universal (Node/Browser/Workers) `.mjs` + `.d.ts` bundles or JSON (`chronolog-bundle/v1`) for `app.cas.putManyVerified(bundle.casNodes)` followed by `app.bindTopic({ topic, module: bundle.imports[alias], imports })`.
- **`packNpmTarball({ tarball, integrity?, entry?, name?, version?, cas? })`:** ingests an npm or JSR tarball into `chronolog-tree/v1` CAS and packs it.
- **`runCli(argv, io?)`:** programmatic entry point for the `chronolog` CLI.
- **Linter (`linter.ts`):** `lintDeterminism` and `detectRequiredBuiltins`.
- **Tarballs (`tarball.ts`):** `parseCanonicalTarball`, `ingestTarballToCas`, `createDeterministicTar`.
- **Lockfile (`lockfile.ts`):** `createLockfile`, `formatLockfile`, `parseLockfile` for `chronolog.lock.json`.
- **`RegistryClient(session)`:** `publish`, `attestBuild`, `attestAudit`, `search`, `resolve`, `resolveByHash`, `installInto` on a log with a `packages` topic. Use `await RegistryClient.bind(app)` once to install the standard program. Each `installInto(target, { name, topic })` binds one topic. Pass `trustedAuditors` with `requireAudit` and `trustedBuilders` with `minBuildAttestations`. Only signatures from those keys count toward the requested approvals.

See [Building on Chronolog (External DX)](../../docs/EXTERNAL_DX.md) and [CAS, packages and derivations](../../docs/PACKAGES_AND_DERIVATIONS.md).
