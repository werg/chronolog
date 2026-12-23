import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'

/** What tools/build-receipt-verifier.mjs compiles. */
const SOURCES = ['proofs/wasi/Cargo.toml', 'proofs/wasi/Cargo.lock', 'proofs/wasi/scripts/rustc-reproducible.sh', 'proofs/wasi/verifier/Cargo.toml', 'proofs/wasi/verifier/src/**', 'proofs/wasi/core/Cargo.toml', 'proofs/wasi/core/src/**']

/** The digest of those files, which the build pins: a change that was not rebuilt fails the ordinary suite. */
export function receiptVerifierSources(root: string): string {
  const listed = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', ...SOURCES.map(s => `:(glob)${s}`)], { cwd: root, encoding: 'utf8' })
  const hash = createHash('sha256')
  for (const path of [...new Set(listed.split('\0'))].filter(path => path !== '' && existsSync(`${root}/${path}`)).sort()) {
    hash.update(`${path}\0${createHash('sha256').update(readFileSync(`${root}/${path}`)).digest('hex')}\n`)
  }
  return hash.digest('hex')
}
