import { build } from 'esbuild'
import { execFileSync } from 'node:child_process'
import { copyFile, mkdir, rm, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'

const root = resolve(import.meta.dirname, '..')
const outDir = join(root, 'artifacts/home-identity')

await rm(outDir, { recursive: true, force: true })
await mkdir(join(outDir, 'dist'), { recursive: true })
await mkdir(join(outDir, 'assets'), { recursive: true })

// 1. Copy the compiled Plonky3 BLAKE3 ZK seat Wasm binary
await copyFile(
  join(root, 'packages/zk-seat/assets/zk-seat.wasm'),
  join(outDir, 'assets/zk-seat.wasm'),
)

// 2. Bundle @chronolog/home-identity + @chronolog/zk-seat + workspace Chronolog deps into one ESM module
//    Note: keep `@noble/*` external or bundled — bundling everything pure-JS makes the artifact 0-dep!
await build({
  entryPoints: {
    index: join(root, 'packages/home-identity/src/index.ts'),
    'zk-seat': join(root, 'packages/zk-seat/src/index.ts'),
  },
  outdir: join(outDir, 'dist'),
  bundle: true,
  splitting: true,
  format: 'esm',
  platform: 'neutral',
  mainFields: ['module', 'main'],
  target: 'es2023',
  external: ['node:*'],
  outExtension: { '.js': '.mjs' },
  absWorkingDir: root,
})

// 3. Emit clean TypeScript declarations for home-identity and zk-seat
const tmpTsConfig = join(outDir, 'tsconfig.emit.json')
await writeFile(
  tmpTsConfig,
  JSON.stringify(
    {
      extends: '../../tsconfig.base.json',
      compilerOptions: {
        noEmit: false,
        declaration: true,
        emitDeclarationOnly: true,
        outDir: './types',
        rootDir: '../../packages',
      },
      include: [
        '../../packages/home-identity/src/index.ts',
        '../../packages/home-identity/src/device-keys.ts',
        '../../packages/home-identity/src/membership-roll.ts',
        '../../packages/home-identity/src/home-facets.ts',
        '../../packages/home-identity/src/signin-with-home.ts',
        '../../packages/zk-seat/src/index.ts',
      ],
    },
    null,
    2,
  ),
)
execFileSync('pnpm', ['exec', 'tsc', '-p', tmpTsConfig], { cwd: root, stdio: 'inherit' })
await rm(tmpTsConfig, { force: true })

// 4. Write standalone package.json (zero workspace:* refs!)
await writeFile(
  join(outDir, 'package.json'),
  JSON.stringify(
    {
      name: '@chronolog/home-identity',
      version: '0.5.0',
      type: 'module',
      description: 'Chronolog Home faceted identity, keyless ZK pseudonyms, device delegation matrix, Membership Roll, and Sign in with Home protocol.',
      exports: {
        '.': {
          types: './types/home-identity/src/index.d.ts',
          import: './dist/index.mjs',
        },
        './zk-seat': {
          types: './types/zk-seat/src/index.d.ts',
          import: './dist/zk-seat.mjs',
        },
        './zk-seat.wasm': './assets/zk-seat.wasm',
      },
    },
    null,
    2,
  ),
)

process.stdout.write(`Built standalone @chronolog/home-identity at ${outDir}\n`)
