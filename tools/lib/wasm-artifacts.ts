#!/usr/bin/env node
// Single source of truth for every WebAssembly / manifest artifact bundled into
// `@chronolog/peer-session`, its canonical workspace source path, its tarball
// export path, and the Cargo manifest + target used for offline license notices
// (`tools/lib/cargo-notices.ts`) and CI crate prefetching (`--fetch`).
import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { cargoNotices } from './cargo-notices.ts'

export interface WasmArtifact {
  readonly id: string
  readonly workspacePath: string
  readonly tarballPath: string
  readonly exportPath: string
  readonly cargoManifest?: string
  readonly cargoLock?: string
  readonly target?: string
  readonly extraInputs?: readonly string[]
}

export interface WasmCargoManifest {
  readonly manifest: string
  readonly lock: string
  readonly target: string
}

export const WASM_ARTIFACTS: readonly WasmArtifact[] = [
  {
    id: 'sqlite-cas.wasm',
    workspacePath: 'packages/sqlite-cas/wasm/sqlite-cas.wasm',
    tarballPath: 'wasm/sqlite-cas.wasm',
    exportPath: './sqlite-cas.wasm',
  },
  {
    id: 'sqlite-cas-manifest.json',
    workspacePath: 'packages/sqlite-cas/wasm/manifest.json',
    tarballPath: 'wasm/manifest.json',
    exportPath: './sqlite-cas-manifest.json',
  },
  {
    id: 'mldsa65.wasm',
    workspacePath: 'packages/protocol/wasm/mldsa65.wasm',
    tarballPath: 'wasm/mldsa65.wasm',
    exportPath: './mldsa65.wasm',
    cargoManifest: 'rust/mldsa-wasm/Cargo.toml',
    cargoLock: 'rust/mldsa-wasm/Cargo.lock',
    target: 'wasm32-unknown-unknown',
  },
  {
    id: 'state-tree.wasm',
    workspacePath: 'packages/state-tree/wasm/tree.wasm',
    tarballPath: 'wasm/state-tree.wasm',
    exportPath: './state-tree.wasm',
    cargoManifest: 'rust/core/Cargo.toml',
    cargoLock: 'rust/core/Cargo.lock',
    target: 'wasm32-unknown-unknown',
  },
  {
    id: 'rights.wasm',
    workspacePath: 'packages/authority/wasm/rights.wasm',
    tarballPath: 'wasm/rights.wasm',
    exportPath: './rights.wasm',
    cargoManifest: 'rust/core/Cargo.toml',
    cargoLock: 'rust/core/Cargo.lock',
    target: 'wasm32-unknown-unknown',
  },
  {
    id: 'tree-check.wasm',
    workspacePath: 'packages/state-tree/wasm/tree-check.wasm',
    tarballPath: 'wasm/tree-check.wasm',
    exportPath: './tree-check.wasm',
    cargoManifest: 'rust/core/Cargo.toml',
    cargoLock: 'rust/core/Cargo.lock',
    target: 'wasm32-unknown-unknown',
  },
  {
    id: 'engine.wasm',
    workspacePath: 'packages/materializer/wasm/engine.wasm',
    tarballPath: 'wasm/engine.wasm',
    exportPath: './engine.wasm',
    cargoManifest: 'protocols/Cargo.toml',
    cargoLock: 'protocols/Cargo.lock',
    extraInputs: ['protocols/abi/Cargo.toml'],
    target: 'wasm32-wasip1',
  },
  {
    id: 'quickjs.wasm',
    workspacePath: 'packages/materializer/wasm/quickjs.wasm',
    tarballPath: 'wasm/quickjs.wasm',
    exportPath: './quickjs.wasm',
  },
  {
    id: 'zk-seat.wasm',
    workspacePath: 'packages/zk-seat/assets/zk-seat.wasm',
    tarballPath: 'wasm/zk-seat.wasm',
    exportPath: './zk-seat.wasm',
    cargoManifest: 'rust/zk-seat/Cargo.toml',
    cargoLock: 'rust/zk-seat/Cargo.lock',
    target: 'wasm32-wasip1',
  },
  {
    id: 'wasm-native-checker-metered.wasm',
    workspacePath: 'packages/materializer/assets/wasm-native-checker-metered.wasm',
    tarballPath: 'wasm/wasm-native-checker-metered.wasm',
    exportPath: './wasm-native-checker-metered.wasm',
    cargoManifest: 'proofs/wasm-native/checker/Cargo.toml',
    cargoLock: 'proofs/wasm-native/checker/Cargo.lock',
    target: 'wasm32-unknown-unknown',
  },
  {
    id: 'wasm-passes.wasm',
    workspacePath: 'packages/materializer/assets/wasm-passes.wasm',
    tarballPath: 'wasm/wasm-passes.wasm',
    exportPath: './wasm-passes.wasm',
    cargoManifest: 'proofs/system/Cargo.toml',
    cargoLock: 'proofs/system/Cargo.lock',
    target: 'wasm32-unknown-unknown',
  },
]

/** What the two proof checkers in `@chronolog/ui` are built of. */
export const LEAN_CHECKER_MANIFESTS = ['program', 'second'].map(name => `specs/lean/${name}/Cargo.toml`)

/** What `he.wasm` in `@chronolog/he` is built of. */
export const HE_CARGO_MANIFEST = 'rust/he/Cargo.toml'
/** What `logic.wasm` beside it is built of. */
export const HE_LOGIC_CARGO_MANIFEST = 'rust/he/logic/Cargo.toml'
/** The program of the `he` domain, which no package carries yet. */
export const HE_PROGRAM_CARGO_MANIFEST = 'rust/he/program/Cargo.toml'
/** `runs.wasm`, `engine.wasm`, `groups.wasm` and `tasks.wasm` in `@chronolog/derivations`. */
export const PRIVATE_CARGO_MANIFEST = 'rust/private/Cargo.toml'
/** What `secret-compiler.wasm` and `secret-programs.wasm` in `@chronolog/derivations` are built of. */
export const SECRET_CARGO_MANIFEST = 'rust/secret/Cargo.toml'
/** `he-seal` and `he-eval`. */
export const HE_WASI_CARGO_MANIFESTS = ['rust/he/seal/Cargo.toml', 'rust/he/eval/Cargo.toml']

/** Deduplicated Cargo manifests + targets backing bundled WASM artifacts. */
export const WASM_CARGO_MANIFESTS: readonly WasmCargoManifest[] = (() => {
  const seen = new Map<string, WasmCargoManifest>()
  for (const artifact of WASM_ARTIFACTS) {
    if (!artifact.cargoManifest || !artifact.target) continue
    const key = `${artifact.cargoManifest}\0${artifact.target}`
    if (!seen.has(key)) {
      seen.set(key, {
        manifest: artifact.cargoManifest,
        lock: artifact.cargoLock ?? artifact.cargoManifest.replace(/Cargo\.toml$/u, 'Cargo.lock'),
        target: artifact.target,
      })
    }
  }
  return [...seen.values()]
})()

/** Repository-relative input files for provenance tracking of all bundled WASM artifacts. */
export function wasmArtifactInputs(): string[] {
  const set = new Set<string>(['tools/lib/wasm-artifacts.ts'])
  for (const artifact of WASM_ARTIFACTS) {
    set.add(artifact.workspacePath)
    if (artifact.cargoManifest) set.add(artifact.cargoManifest)
    if (artifact.cargoLock) set.add(artifact.cargoLock)
    for (const extra of artifact.extraInputs ?? []) set.add(extra)
  }
  return [...set].sort()
}

/** Package `exports` entries for all bundled WASM / manifest subpaths. */
export function wasmExportMap(): Record<string, string | { readonly types: string; readonly default: string }> {
  return Object.fromEntries(WASM_ARTIFACTS.map(artifact => [
    artifact.exportPath,
    artifact.exportPath.endsWith('.wasm')
      ? { types: './wasm-module.d.ts', default: `./${artifact.tarballPath}` }
      : `./${artifact.tarballPath}`,
  ]))
}

/** Collect third-party Cargo notices for every Rust crate compiled into a bundled WASM artifact. */
export async function wasmCargoNotices(root: string): Promise<string> {
  const parts: string[] = []
  for (const { manifest, target } of WASM_CARGO_MANIFESTS) {
    parts.push(await cargoNotices(root, manifest, target))
  }
  return parts.join('\n')
}

const isMain = process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))
if (isMain) {
  const root = resolve(import.meta.dirname, '../..')
  if (process.argv.includes('--fetch')) {
    const manifests = [...new Set([...WASM_CARGO_MANIFESTS.map(m => m.manifest), ...LEAN_CHECKER_MANIFESTS, HE_CARGO_MANIFEST, HE_LOGIC_CARGO_MANIFEST, HE_PROGRAM_CARGO_MANIFEST, PRIVATE_CARGO_MANIFEST, SECRET_CARGO_MANIFEST, ...HE_WASI_CARGO_MANIFESTS])]
    for (const manifest of manifests) {
      process.stdout.write(`Fetching locked Cargo crates for ${manifest}...\n`)
      execFileSync(process.execPath, ['tools/protocol-cargo.ts', 'fetch', '--locked', '--manifest-path', manifest], {
        cwd: root,
        stdio: 'inherit',
      })
    }
  } else if (process.argv.includes('--list-manifests')) {
    for (const manifest of [...new Set([...WASM_CARGO_MANIFESTS.map(m => m.manifest), ...LEAN_CHECKER_MANIFESTS, HE_CARGO_MANIFEST, HE_LOGIC_CARGO_MANIFEST, HE_PROGRAM_CARGO_MANIFEST, PRIVATE_CARGO_MANIFEST, SECRET_CARGO_MANIFEST, ...HE_WASI_CARGO_MANIFESTS])]) {
      process.stdout.write(`${manifest}\n`)
    }
  } else {
    process.stderr.write('Usage: node tools/lib/wasm-artifacts.ts [--fetch | --list-manifests]\n')
    process.exit(1)
  }
}
