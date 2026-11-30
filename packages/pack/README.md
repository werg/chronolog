# `@chronolog/pack`

Build tooling for reducers: a deterministic esbuild packer, a static determinism linter, a canonical npm/JSR tarball ingester, a lockfile, and a client for the `chronolog/registry` package registry. Output is a `chronolog-pkg/v1` CAS DAG ready for `createLogGenesis({ bundle })` or `session.installPackage(...)`.

## Exports

- **`packReducers({ entries, cwd?, cas?, lint?, includeDerivation?, external? })`:** bundles each entry (a path, or `{ path | source | files, name?, version?, bundle?, dependencies?, builtins?, partition? }`) into tree-shaken ESM and returns `{ imports, casNodes, entries }`. `chronolog:*` and `chronolog/*` stay external. With `includeDerivation` (the default) each package gets a `chronolog-drv/v2` node over its canonical source tree (lockfile `drvRef`); host esbuild is not a pinned function, so the node is `external` and `verifiable: false` (trust-only claims), identified by `ESBUILD_BUILDER_ID` / `ESBUILD_BUILDER_REF`.
- **`packNpmTarball({ tarball, integrity?, entry?, name?, version?, cas? })`:** ingests an npm or JSR tarball into `chronolog-tree/v1` CAS and packs it.
- **Linter (`linter.ts`):** `lintDeterminism` flags non-deterministic globals (`Date`, `Math.random`, `performance`, `fetch`, ...) and disallowed builtins (`lint: 'error' | 'warn' | 'off'`); `detectRequiredBuiltins` finds the minimal `chronolog:*` allowlist when an entry gives none.
- **Tarballs (`tarball.ts`):** `parseCanonicalTarball`, `ingestTarballToCas`, `createDeterministicTar`.
- **Lockfile (`lockfile.ts`):** `createLockfile`, `formatLockfile`, `parseLockfile` for `chronolog.lock.json`.
- **`RegistryClient(session)`:** `publish`, `attestBuild`, `attestAudit`, `search`, `resolve`, `resolveByHash`, `installInto` against a log created with `createRegistryGenesis()`.

```ts
import { packReducers } from '@chronolog/pack'

const bundle = await packReducers({
  entries: { 'app/planner': { path: './src/reducers/planner.ts', builtins: ['chronolog:sqlite'] } },
})
// createLogGenesis({ ..., bundle })
```

See [CAS, packages and derivations](../../docs/PACKAGES_AND_DERIVATIONS.md).
