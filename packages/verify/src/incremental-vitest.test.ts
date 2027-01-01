import { appendFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { createInputHasher, discoverTestFiles, lookupEntry, saveEntry, sliceShard } from '../../../tools/incremental-vitest.ts'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'

function scaffoldWorkspace(dir: string): void {
  const files: Record<string, string> = {
    'pnpm-lock.yaml': 'lockfileVersion: 9\n',
    'package.json': '{"name":"root"}\n',
    'vitest.config.ts': 'export default {}\n',
    'tsconfig.json': '{}\n',
    'packages/protocol/package.json': '{"name":"@chronolog/protocol"}\n',
    'packages/protocol/src/index.ts': 'export const P = 1\n',
    'packages/protocol/src/index.test.ts': 'export {}\n',
    'packages/ui/package.json': '{"name":"@chronolog/ui","dependencies":{"@chronolog/protocol":"workspace:*"}}\n',
    'packages/ui/src/view.ts': 'export const V = 1\n',
    'packages/ui/src/view.test.ts': 'export {}\n',
    'packages/peer-session/package.json': '{"name":"@chronolog/peer-session","dependencies":{"@chronolog/protocol":"workspace:*"}}\n',
    'packages/peer-session/src/session.ts': 'export const S = 1\n',
    'packages/peer-session/src/guest.test.ts': 'export {}\n',
    'packages/peer-session/src/other.test.ts': 'export {}\n',
  }
  for (const [rel, body] of Object.entries(files)) {
    const abs = join(dir, rel)
    mkdirSync(join(abs, '..'), { recursive: true })
    writeFileSync(abs, body)
  }
}

describe('incremental-vitest', () => {
  it('invalidates only affected packages and test files across the workspace DAG', () => {
    const dir = ownedTempDir('chronolog-inc-vitest-test-')
    try {
      scaffoldWorkspace(dir)
      const h1 = createInputHasher(dir, { platform: 'linux', arch: 'x64', nodeVersion: '24.0.0' })
      const protoTest = h1.digestOf('packages/protocol/src/index.test.ts')
      const uiTest = h1.digestOf('packages/ui/src/view.test.ts')
      const guestTest = h1.digestOf('packages/peer-session/src/guest.test.ts')
      const otherTest = h1.digestOf('packages/peer-session/src/other.test.ts')

      // Editing a single test file invalidates ONLY that test file
      writeFileSync(join(dir, 'packages/peer-session/src/guest.test.ts'), 'export const changed = true\n')
      const h2 = createInputHasher(dir, { platform: 'linux', arch: 'x64', nodeVersion: '24.0.0' })
      expect(h2.digestOf('packages/peer-session/src/guest.test.ts')).not.toBe(guestTest)
      expect(h2.digestOf('packages/peer-session/src/other.test.ts')).toBe(otherTest)
      expect(h2.digestOf('packages/ui/src/view.test.ts')).toBe(uiTest)
      expect(h2.digestOf('packages/protocol/src/index.test.ts')).toBe(protoTest)

      // Editing a leaf package source invalidates ONLY that package's tests
      writeFileSync(join(dir, 'packages/ui/src/view.ts'), 'export const V = 2\n')
      const h3 = createInputHasher(dir, { platform: 'linux', arch: 'x64', nodeVersion: '24.0.0' })
      expect(h3.digestOf('packages/ui/src/view.test.ts')).not.toBe(uiTest)
      expect(h3.digestOf('packages/peer-session/src/other.test.ts')).toBe(otherTest)
      expect(h3.digestOf('packages/protocol/src/index.test.ts')).toBe(protoTest)

      // Editing a root dependency invalidates transitive dependents
      writeFileSync(join(dir, 'packages/protocol/src/index.ts'), 'export const P = 2\n')
      const h4 = createInputHasher(dir, { platform: 'linux', arch: 'x64', nodeVersion: '24.0.0' })
      expect(h4.digestOf('packages/protocol/src/index.test.ts')).not.toBe(protoTest)
      expect(h4.digestOf('packages/peer-session/src/other.test.ts')).not.toBe(otherTest)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('runs a test again when something changes that its package only names in a string or imports without declaring it', () => {
    const dir = ownedTempDir('chronolog-inc-vitest-outside-')
    try {
      scaffoldWorkspace(dir)
      const write = (rel: string, body: string): void => { mkdirSync(join(dir, rel, '..'), { recursive: true }); writeFileSync(join(dir, rel), body) }
      write('packages/ui/src/files.fixture.ts', "export const cases = new URL('../../../proofs/system/cases.json', import.meta.url)\nexport { help } from '../../../scripts/help.js'\n")
      write('packages/ui/src/model.test.ts', "import '@chronolog/peer-session'\nconst spec = (name: string) => `${root}specs/tla/${name}.tla`\n")
      write('proofs/system/cases.json', '[]')
      write('scripts/help.ts', "export { more as help } from './more.ts'\n")
      write('scripts/more.ts', 'export const more = 1\n')
      write('specs/tla/Log.tla', '----')
      const digest = (): string => createInputHasher(dir, { platform: 'linux', arch: 'x64', nodeVersion: '24.0.0' }).digestOf('packages/ui/src/view.test.ts')
      let before = digest()
      for (const named of ['proofs/system/cases.json', 'scripts/help.ts', 'scripts/more.ts', 'specs/tla/Log.tla', 'packages/peer-session/src/session.ts']) {
        // What it imports stays, since the next one is reached only by that
        appendFileSync(join(dir, named), `// ${named} is another one\n`)
        const after = digest()
        expect(after, named).not.toBe(before)
        before = after
      }
      write('notes/nobody-reads.md', 'x')
      expect(digest()).toBe(before)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('partitions shards deterministically and validates saved cache entries and expiry', () => {
    const dir = ownedTempDir('chronolog-inc-vitest-shard-')
    try {
      scaffoldWorkspace(dir)
      const all = discoverTestFiles(dir)
      expect(all.length).toBe(4)
      const union = [...sliceShard(all, 1, 2), ...sliceShard(all, 2, 2)].sort()
      expect(union).toEqual(all)

      const cacheDir = join(dir, '.cache')
      const t0 = new Date('2026-12-30T12:00:00Z')
      const file = 'packages/protocol/src/index.test.ts'
      const digest = createInputHasher(dir).digestOf(file)
      expect(lookupEntry(cacheDir, file, digest, { nowMs: t0.getTime() })).toBeNull()
      saveEntry(cacheDir, file, digest, 'deadbeef', t0)
      expect(lookupEntry(cacheDir, file, digest, { nowMs: t0.getTime() + 1000 })?.commit).toBe('deadbeef')
      expect(lookupEntry(cacheDir, file, digest, { maxAgeDays: 7, nowMs: t0.getTime() + 8 * 86_400_000 })).toBeNull()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
