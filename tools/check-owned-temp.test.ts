import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { PRIMITIVE, rawTempDirs, trackedRawTempDirs } from './check-owned-temp.mjs'
import { ownedTempDir, removeOwnedTemp } from './lib/owned-temp.mjs'

// Spelled apart so this file holds no call the guard would find
const MK = 'mkdtemp', MKS = 'mkdtempSync'

describe('raw temp dirs', () => {
  it('refuses mkdtemp and mkdtempSync in the temp dir however it is named', () => {
    const source = [
      `const a = await ${MK}(join(tmpdir(), 'a-'))`,
      `const b = ${MKS}(path.join(os.tmpdir(), \`b-\${slug}-\`))`,
      `const c = fs.${MK}(\n  join(process.env.TMPDIR ?? '/x', 'c-'),\n  cb)`,
      `const d = ${MKS}('/tmp/d-')`,
    ].join('\n')
    expect(rawTempDirs('packages/x/src/a.test.ts', source).map(f => f.line)).toEqual([1, 2, 3, 6])
    expect(rawTempDirs('tools/x.mjs', source)).toHaveLength(4)
  })

  it('allows mkdtemp under another root, imports, the primitive itself, vendored trees and non-source files', () => {
    const raw = `const a = ${MKS}(join(tmpdir(), 'a-'))\n`
    expect(rawTempDirs('tools/x.mjs', `import { ${MK}, ${MKS} } from 'node:fs'\nconst a = ${MKS}(join(outDir, 'build-'))\nconst t = tmpdir()\n`)).toEqual([])
    expect(rawTempDirs(PRIMITIVE, raw)).toEqual([])
    expect(rawTempDirs('packages/x/vendor/y.js', raw)).toEqual([])
    expect(rawTempDirs('docs/X.md', raw)).toEqual([])
  })

  it('finds them in the tracked files of a checkout and passes this checkout', () => {
    const dir = ownedTempDir('owned-temp-guard-')
    try {
      const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'pipe' })
      git('init', '-q')
      mkdirSync(join(dir, 'tools'))
      writeFileSync(join(dir, 'tools/ok.mjs'), `const d = ownedTempDir('ok-')\n`)
      writeFileSync(join(dir, 'untracked.ts'), `${MKS}(join(tmpdir(), 'u-'))\n`)
      git('add', 'tools/ok.mjs')
      expect(trackedRawTempDirs(dir)).toEqual([])
      writeFileSync(join(dir, 'bad.test.ts'), `\nconst d = await ${MK}(join(tmpdir(), 'bad-'))\n`)
      git('add', 'bad.test.ts')
      expect(trackedRawTempDirs(dir).map(f => `${f.path}:${f.line}`)).toEqual(['bad.test.ts:2'])
    } finally {
      removeOwnedTemp(dir)
    }
    expect(trackedRawTempDirs(resolve(import.meta.dirname, '..'))).toEqual([])
  })
})
