#!/usr/bin/env node
// Fails on a raw `mkdtemp`/`mkdtempSync` in the system temp dir (an argument naming `tmpdir`,
// `TMPDIR` or `/tmp`) in tracked JavaScript or TypeScript outside tools/lib/owned-temp.ts. Such a
// directory outlives a killed process (its afterEach or finally never runs); `ownedTempDir(prefix)`
// removes it on exit and signals and sweeps it after a kill. A `mkdtemp` under another root stays
// allowed. Vendored trees are skipped. Run by `pnpm lint`.
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { pathToFileURL } from 'node:url'

export interface RawTempDirMatch {
  readonly path: string
  readonly line: number
  readonly text: string
}

/** The one module allowed to call mkdtemp in the temp dir. */
export const PRIMITIVE = 'tools/lib/owned-temp.ts'
const SOURCE = /\.(?:[cm]?js|[cm]?ts|tsx)$/u
const SKIPPED = /(?:^|\/)(?:vendor|third_party|node_modules)\//u
const CALL = /\bmkdtemp(?:Sync)?\s*\(/gu
const TEMP_ROOT = /tmpdir|TMPDIR|['"`]\/tmp(?:\/|['"`])/u

/** The text of the parenthesised argument list that starts at `open` (the index of its `(`). */
function argumentsAt(text: string, open: number): string {
  let depth = 0
  for (let i = open; i < text.length && i < open + 2000; i++) {
    if (text[i] === '(') depth++
    else if (text[i] === ')' && --depth === 0) return text.slice(open + 1, i)
  }
  return text.slice(open + 1, open + 2000)
}

/** The raw temp-dir mkdtemp calls of one source file: `{ path, line, text }`, line numbers from 1. */
export function rawTempDirs(path: string, text: string): RawTempDirMatch[] {
  if (path === PRIMITIVE || !SOURCE.test(path) || SKIPPED.test(path)) return []
  const found: RawTempDirMatch[] = []
  const lines = text.split('\n')
  for (const match of text.matchAll(CALL)) {
    const open = match.index + match[0].length - 1
    if (!TEMP_ROOT.test(argumentsAt(text, open))) continue
    const line = text.slice(0, match.index).split('\n').length
    found.push({ path, line, text: (lines[line - 1] ?? '').trim() })
  }
  return found
}

/** Every raw temp-dir mkdtemp call in the tracked files of the checkout at `root`. */
export function trackedRawTempDirs(root: string): RawTempDirMatch[] {
  let candidates: string
  try {
    candidates = execFileSync('git', ['grep', '-I', '-l', '-E', 'mkdtemp(Sync)?[[:space:]]*\\('], { cwd: root, encoding: 'utf8' })
  } catch (error) {
    if ((error as { status?: number }).status === 1) return []
    throw error
  }
  return candidates.split('\n').filter(Boolean).flatMap(path => rawTempDirs(path, readFileSync(join(root, path), 'utf8')))
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const found = trackedRawTempDirs(resolve(import.meta.dirname, '..'))
  for (const f of found) console.error(`${f.path}:${f.line}: raw mkdtemp in the temp dir: ${f.text.slice(0, 100)}`)
  if (found.length) {
    console.error(`${found.length} raw temp dir(s): use ownedTempDir(prefix) from ${PRIMITIVE}, which a killed process does not leak`)
    process.exitCode = 1
  }
}
