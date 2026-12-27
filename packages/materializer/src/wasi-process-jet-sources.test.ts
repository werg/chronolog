import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { WASI_PROCESS_JET_SOURCES } from './wasi-process-proof-artifact.js'

/**
 * The files the jet guest compiles, from `proofs/wasi` on, as `chronolog_wasi_proof_core::sources`
 * lists them for the jet translator pin: the guest, its runtime and lockfile, and the sources of the core
 * crate and of the run statement (their tests are not compiled into the guest).
 */
const WASI = resolve(import.meta.dirname, '../../../proofs/wasi')
const JET_SOURCES: [string, string[], string[]][] = [
  ['guest-jet', ['build.rs', 'Cargo.lock', 'Cargo.toml'], ['runtime', 'src']],
  ['core', ['Cargo.toml'], ['src']],
  ['../../rust/core/run-statement', ['Cargo.toml'], ['src']],
]
const sha = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('hex')

function jetSources(root: string): [string, string][] {
  const files: [string, string][] = []
  const push = (rel: string) => files.push([rel, sha(readFileSync(join(root, rel)))])
  const walk = (rel: string): void => {
    for (const name of readdirSync(join(root, rel))) {
      const child = `${rel}/${name}`
      if (statSync(join(root, child)).isDirectory()) walk(child)
      else push(child)
    }
  }
  for (const [dir, tops, trees] of JET_SOURCES) {
    for (const top of tops) push(`${dir}/${top}`)
    for (const tree of trees) walk(`${dir}/${tree}`)
  }
  // Rust sorts the (path, hash) pairs by bytes: the paths are ASCII and distinct
  return files.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

describe('the jet translator pin', () => {
  it('names the jet guest\'s compiled files as they are: a change to the core crate without a rebuilt pin fails here', () => {
    const files = jetSources(WASI)
    expect(files.map(([path]) => path)).toEqual(expect.arrayContaining(['core/src/vfs.rs', 'core/src/sources.rs', 'guest-jet/Cargo.lock', 'guest-jet/src/main.rs', '../../rust/core/run-statement/src/lib.rs']))
    expect(files.some(([path]) => path.startsWith('core/tests/'))).toBe(false)
    const digest = `sha256:${sha(JSON.stringify(files))}`
    // On a mismatch: node tools/build-wasi-process-proof.mjs rewrites the pins (and every jet must be rebuilt)
    expect(digest).toBe(WASI_PROCESS_JET_SOURCES)
  })
})
