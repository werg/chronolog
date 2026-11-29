import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore } from './cas.js'
import {
  computeGitCommitSha1,
  gitBlobHash,
  gitTreeHashFromFiles,
  putSourceTreeToCas,
  readSourceTreeFromCas,
  sha1Hex,
} from './git-source.js'

function git(cwd: string, args: string[], env: Record<string, string> = {}): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, ...env },
  }).trim()
}

describe('git-source canonical Git SHA-1 compatibility', () => {
  it('computes RFC 3174 SHA-1 matching test vectors', () => {
    expect(sha1Hex(utf8(''))).toBe('da39a3ee5e6b4b0d3255bfef95601890afd80709')
    expect(sha1Hex(utf8('abc'))).toBe('a9993e364706816aba3e25717850c26c9cd0d89d')
    expect(sha1Hex(utf8('The quick brown fox jumps over the lazy dog'))).toBe(
      '2fd4e1c67a2d28fced849ee1bb76e7391b93eb12',
    )
  })

  it('produces bit-identical blob, nested tree (with Git sort rules), executable, symlink, and merge commit SHAs vs real git', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'chronolog-git-sha-'))
    try {
      git(dir, ['init', '-b', 'main'])
      // Test Git's subtle directory sorting: 'foo-bar' < 'foo/' < 'foo0' because '-' (45) < '/' (47) < '0' (48)
      mkdirSync(join(dir, 'foo'), { recursive: true })
      mkdirSync(join(dir, 'bin'), { recursive: true })
      writeFileSync(join(dir, 'foo-bar'), 'dash\n')
      writeFileSync(join(dir, 'foo', 'inner.txt'), 'inside foo\n')
      writeFileSync(join(dir, 'foo0'), 'zero\n')
      writeFileSync(join(dir, 'bin', 'run.sh'), '#!/bin/sh\necho hi\n')
      chmodSync(join(dir, 'bin', 'run.sh'), 0o755)
      symlinkSync('foo/inner.txt', join(dir, 'link.txt'))

      git(dir, ['add', '-A'])
      const realTreeSha = git(dir, ['write-tree'])
      const realBlobSha = git(dir, ['hash-object', 'bin/run.sh'])

      const files: Record<string, string> = {
        'foo-bar': 'dash\n',
        'foo/inner.txt': 'inside foo\n',
        'foo0': 'zero\n',
        'bin/run.sh': '#!/bin/sh\necho hi\n',
        'link.txt': 'foo/inner.txt',
      }
      const fileModes = {
        'bin/run.sh': '100755' as const,
        'link.txt': '120000' as const,
      }

      expect(gitBlobHash(utf8('#!/bin/sh\necho hi\n'))).toBe(realBlobSha)
      expect(gitTreeHashFromFiles(files, fileModes)).toBe(realTreeSha)

      const author = { name: 'Alice Dev', email: 'alice@example.com', timestampSec: 1700000000, tzOffset: '+0100' }
      const committer = { name: 'Bob Bot', email: 'bob@example.com', timestampSec: 1700000123, tzOffset: '-0500' }
      const commitEnv = {
        GIT_AUTHOR_NAME: author.name,
        GIT_AUTHOR_EMAIL: author.email,
        GIT_AUTHOR_DATE: `${author.timestampSec} ${author.tzOffset}`,
        GIT_COMMITTER_NAME: committer.name,
        GIT_COMMITTER_EMAIL: committer.email,
        GIT_COMMITTER_DATE: `${committer.timestampSec} ${committer.tzOffset}`,
      }
      const message = 'Initial commit\n\nWith body.\n'
      const realCommit1 = execFileSync('git', ['commit-tree', realTreeSha], {
        cwd: dir,
        input: message,
        encoding: 'utf8',
        env: { ...process.env, ...commitEnv },
      }).trim()

      const computedCommit1 = computeGitCommitSha1({
        treeSha: realTreeSha,
        parents: [],
        author,
        committer,
        message,
      })
      expect(computedCommit1).toBe(realCommit1)

      // Test 2-parent merge commit SHA parity
      const realCommit2 = execFileSync('git', ['commit-tree', realTreeSha, '-p', realCommit1], {
        cwd: dir,
        input: 'Second\n',
        encoding: 'utf8',
        env: { ...process.env, ...commitEnv },
      }).trim()
      const realMerge = execFileSync('git', ['commit-tree', realTreeSha, '-p', realCommit1, '-p', realCommit2], {
        cwd: dir,
        input: 'Merge branch\n',
        encoding: 'utf8',
        env: { ...process.env, ...commitEnv },
      }).trim()
      const computedMerge = computeGitCommitSha1({
        treeSha: realTreeSha,
        parents: [realCommit1, realCommit2],
        author,
        committer,
        message: 'Merge branch\n',
      })
      expect(computedMerge).toBe(realMerge)

      // Round-trip through Chronolog CAS (chronolog-tree/v1 + chronolog-blob/v1)
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const stored = await putSourceTreeToCas(cas, files, 'public', fileModes)
      expect(stored.treeSha).toBe(realTreeSha)
      const loaded = await readSourceTreeFromCas(cas, stored.treeRef, 'public', fileModes)
      expect(loaded.treeSha).toBe(realTreeSha)
      expect(new TextDecoder().decode(loaded.files['bin/run.sh'])).toBe('#!/bin/sh\necho hi\n')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
