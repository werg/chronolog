#!/usr/bin/env node
// Fails on merge conflict markers left in tracked text files: a `<<<<<<< ` or `>>>>>>> ` line
// anywhere, and a bare `=======` line outside Markdown (where it may underline a heading; a
// conflict hunk there still shows its other two markers). Binary files (as git sees them),
// vendored trees and generated files are skipped. Run by `pnpm lint` and tools/mutations.test.mjs.
import { execFileSync } from 'node:child_process'
import console from 'node:console'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { pathToFileURL } from 'node:url'

const MARKER = /^(?:<<<<<<< |=======$|>>>>>>> )/u
/** Upstream sources kept verbatim and generated files, where such lines are not ours to judge. */
const SKIPPED = /(?:^|\/)(?:vendor|third_party|node_modules)\/|\.generated\.[^/]+$/u

/** The marker lines of one text file: `{ path, line, text }`, line numbers from 1. */
export function conflictMarkers(path, text) {
  if (SKIPPED.test(path)) return []
  const markdown = /\.(?:md|markdown)$/iu.test(path)
  const found = []
  text.split(/\r?\n/u).forEach((line, i) => {
    if (!MARKER.test(line)) return
    if (markdown && line === '=======') return
    found.push({ path, line: i + 1, text: line })
  })
  return found
}

/** Every marker line in the tracked text files of the checkout at `root`. */
export function trackedConflictMarkers(root) {
  let candidates
  try {
    // -I: git skips the files it sees as binary; -l: each candidate once, then read whole
    candidates = execFileSync('git', ['grep', '-I', '-l', '-E', '^(<<<<<<< |=======$|>>>>>>> )'], { cwd: root, encoding: 'utf8' })
  } catch (error) {
    if (error.status === 1) return []
    throw error
  }
  return candidates.split('\n').filter(Boolean).flatMap(path => conflictMarkers(path, readFileSync(join(root, path), 'utf8')))
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const found = trackedConflictMarkers(resolve(import.meta.dirname, '..'))
  for (const m of found) console.error(`${m.path}:${m.line}: conflict marker ${JSON.stringify(m.text.slice(0, 40))}`)
  if (found.length) {
    console.error(`${found.length} conflict marker line(s): resolve the merge before committing`)
    process.exitCode = 1
  }
}
