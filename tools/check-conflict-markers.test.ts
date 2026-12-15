import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
// @ts-expect-error: a plain .mjs tool without declarations
import { conflictMarkers, trackedConflictMarkers } from './check-conflict-markers.mjs'

type Marker = { path: string; line: number; text: string }
const check = conflictMarkers as (path: string, text: string) => Marker[]
const tracked = trackedConflictMarkers as (root: string) => Marker[]

const HUNK = 'const a = 1\n<<<<<<< HEAD\nconst b = 2\n=======\nconst b = 3\n>>>>>>> 1234abc (other)\nconst c = 4\n'

describe('conflict markers', () => {
  it('refuses a conflict hunk in code and in Markdown, and a bare separator outside Markdown', () => {
    expect(check('tools/lib/x.mjs', HUNK).map(m => m.line)).toEqual([2, 4, 6])
    expect(check('docs/X.md', HUNK).map(m => m.line)).toEqual([2, 6])
    expect(check('packages/a/src/x.ts', 'a\r\n=======\r\nb\r\n')).toEqual([{ path: 'packages/a/src/x.ts', line: 2, text: '=======' }])
  })

  it('passes a Markdown heading underlined with exactly =======, longer rules, indented or quoted lookalikes, and vendored or generated files', () => {
    expect(check('docs/X.md', 'Title\n=======\n\ntext\n')).toEqual([])
    expect(check('tools/x.mjs', '========\n  <<<<<<< not a marker\n// >>>>>>> nor this\n<<<<<<<\n')).toEqual([])
    expect(check('packages/sqlite-cas/vendor/sqlite3.c', HUNK)).toEqual([])
    expect(check('packages/materializer/src/std-programs.generated.ts', HUNK)).toEqual([])
  })

  it('finds them in the tracked text files of a checkout, skipping binary files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'conflict-markers-'))
    try {
      const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'pipe' })
      git('init', '-q')
      writeFileSync(join(dir, 'ok.md'), 'Title\n=======\n')
      writeFileSync(join(dir, 'blob.bin'), Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from(HUNK)]))
      writeFileSync(join(dir, 'untracked.ts'), HUNK)
      git('add', 'ok.md', 'blob.bin')
      expect(tracked(dir)).toEqual([])
      writeFileSync(join(dir, 'bad.ts'), HUNK)
      git('add', 'bad.ts')
      expect(tracked(dir).map(m => `${m.path}:${m.line}`)).toEqual(['bad.ts:2', 'bad.ts:4', 'bad.ts:6'])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
