# `@chronolog/pack`

Build tooling for reducers: a deterministic esbuild packer, a static determinism linter, a canonical npm/JSR tarball ingester, a lockfile, and a client for the `chronolog/registry` package registry. Output is a `chronolog-pkg/v1` CAS DAG ready for `createLogGenesis({ bundle })` or `session.installPackage(...)`.

## Exports

- **`packReducers({ entries, cwd?, cas?, lint?, includeDerivation?, external? })`:** bundles each entry (a path, or `{ path | source | files, name?, version?, bundle?, dependencies?, builtins?, partition? }`) into tree-shaken ESM and returns `{ imports, casNodes, entries }`. `chronolog:*` and `chronolog/*` stay external. With `includeDerivation` (the default) each package gets a verifiable `chronolog-drv/v2` node (lockfile `drvRef`): the pinned `esbuild-wasm` builder (`ESBUILD_BUILDER_REF`, hash-checked on load) over `src` (every file read, by relative path), `lock` (`chronolog-pack-lock/v1` resolutions) and `dep:*` inputs. The build reads only those inputs through a virtual file system, so any machine re-derives byte-identical output; verifiers use `createPinnedBuildRunner()`.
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
