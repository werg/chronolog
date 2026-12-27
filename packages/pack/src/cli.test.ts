import { mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { describe, expect, it } from 'vitest'
import { createLog, createLogIdentity, domainsOf, generateEpochKey, groupEpoch, LogApplicationSession, LogService, MemoryBytesStore } from '@chronolog/peer-session'
import { seedStandardModules } from '@chronolog/materializer'
import { runCli, type deserializePackedBundle } from './index.js'

async function openBundle(bundle: ReturnType<typeof deserializePackedBundle>) {
  const identity = createLogIdentity()
  const host = new LogService()
  const genesis = await createLog(host, { creator: identity })
  const app = await LogApplicationSession.open({ identity, host, genesis, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.sync()
    await app.cas.putManyVerified(bundle.casNodes)
    const imports = { ...await seedStandardModules(app.cas), ...bundle.imports }
    await app.bindTopic({ topic: 'app', module: Object.values(bundle.imports)[0]!, imports })
    app.setOnline(false)
    return app
  } catch (error) {
    await app.close()
    throw error
  }
}

function captureCli(cwd: string, argv: readonly string[]) {
  let stdout = ''
  let stderr = ''
  return runCli(argv, {
    cwd,
    stdout: s => { stdout += s },
    stderr: s => { stderr += s },
  }).then(code => ({ code, stdout, stderr }))
}

describe('chronolog CLI', () => {
  it('scaffolds, checks, packs, verifies, plans upgrades, and inspects a standalone project via runCli', async () => {
    const dir = ownedTempDir('chronolog-cli-init-')
    try {
      const initRes = await captureCli(dir, ['init', 'my-app', '--template', 'counter'])
      expect(initRes.code, initRes.stderr).toBe(0)
      const appDir = join(dir, 'my-app')

      const checkRes = await captureCli(appDir, ['check', '--no-verify', '--json'])
      expect(checkRes.code, checkRes.stderr).toBe(0)
      const checkJson = JSON.parse(checkRes.stdout) as { mode: string; imports: Record<string, string> }
      expect(checkJson.mode).toBe('check')
      expect(checkJson.imports['app/main']).toMatch(/^cas:sha256-/u)

      const packRes = await captureCli(appDir, ['pack', '--no-verify', '--json'])
      expect(packRes.code, packRes.stderr).toBe(0)
      const packJson = JSON.parse(packRes.stdout) as { written: string[] }
      expect(packJson.written.some(f => f.endsWith('reducers.bundle.mjs'))).toBe(true)
      expect(packJson.written.some(f => f.endsWith('reducers.bundle.d.ts'))).toBe(true)
      expect(packJson.written.some(f => f.endsWith('chronolog.lock.json'))).toBe(true)

      // Verify reproducible derivation + lockfile parity
      const verifyRes = await captureCli(appDir, ['verify', '--json'])
      expect(verifyRes.code, verifyRes.stderr).toBe(0)
      const verifyJson = JSON.parse(verifyRes.stdout) as { ok: boolean; entries: Record<string, { verified: boolean }>; lockfileVerified: string }
      expect(verifyJson.ok).toBe(true)
      expect(verifyJson.entries['app/main']?.verified).toBe(true)
      expect(verifyJson.lockfileVerified).toContain('chronolog.lock.json')

      // Plan a change to an older module pin
      await writeFile(
        join(appDir, 'current-reducers.json'),
        JSON.stringify([{ topics: ['app'], module: 'cas:sha256-' + '0'.repeat(64), imports: { 'app/main': 'cas:sha256-' + '0'.repeat(64) } }]),
        'utf8',
      )
      const planRes = await captureCli(appDir, ['plan-upgrade', '--current', 'current-reducers.json', '--json'])
      expect(planRes.code, planRes.stderr).toBe(0)
      const planJson = JSON.parse(planRes.stdout) as { upToDate: boolean; changedImports: string[]; changedTopics: string[] }
      expect(planJson.changedTopics).toEqual(['app'])
      expect(planJson.upToDate).toBe(false)
      expect(planJson.changedImports).toEqual(['app/main'])

      const inspectLock = await captureCli(appDir, ['inspect', 'chronolog.lock.json', '--json'])
      expect(inspectLock.code, inspectLock.stderr).toBe(0)
      const lockInfo = JSON.parse(inspectLock.stdout) as { kind: string; packageCount: number }
      expect(lockInfo.kind).toBe('lockfile')
      expect(lockInfo.packageCount).toBe(1)

      const bundlePath = join(appDir, 'src/generated/reducers.bundle.mjs')
      const loaded = await import(pathToFileURL(bundlePath).href) as { bundle: ReturnType<typeof deserializePackedBundle> }
      const app = await openBundle(loaded.bundle)
      try {
        const change = async (command: string, delta: number) =>
          (await app.write('app', command, { command, arguments: { delta } })).materialized()
        expect((await change('increment', 10)).outcome).toBe('accepted')
        expect((await change('decrement', 3)).outcome).toBe('accepted')
        // The refusal names its code first, then the program's detail
        expect((await change('decrement', 8)).rejectionCode).toMatch(/^underflow: /)
        expect(await app.query('app', { query: 'summary', arguments: {} })).toMatchObject({ count: 7 })
      } finally {
        await app.close()
      }
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('init checks every target before writing so a collision leaves the directory untouched', async () => {
    const dir = ownedTempDir('chronolog-cli-init-collision-')
    try {
      // The colliding file sorts after every other scaffold file, so a check-while-writing loop
      // would already have written package.json, tsconfig.json and the reducer.
      await mkdir(join(dir, 'app/test'), { recursive: true })
      await writeFile(join(dir, 'app/test/app.test.mjs'), 'keep me\n', 'utf8')
      const before = await readdir(join(dir, 'app'), { recursive: true })

      const refused = await captureCli(dir, ['init', 'app', '--template', 'counter'])
      expect(refused.code).toBe(1)
      expect(refused.stderr).toContain('INIT_FILE_EXISTS:test/app.test.mjs')
      expect(await readdir(join(dir, 'app'), { recursive: true })).toEqual(before)
      expect(await readFile(join(dir, 'app/test/app.test.mjs'), 'utf8')).toBe('keep me\n')

      // --force overwrites and completes the scaffold.
      const forced = await captureCli(dir, ['init', 'app', '--template', 'counter', '--force'])
      expect(forced.code, forced.stderr).toBe(0)
      expect(await readFile(join(dir, 'app/package.json'), 'utf8')).toContain('"name": "app"')
      expect(await readFile(join(dir, 'app/test/app.test.mjs'), 'utf8')).not.toBe('keep me\n')
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('the private template seals its domain under its key group', async () => {
    const dir = ownedTempDir('chronolog-cli-init-privacy-')
    try {
      const group = 'ab'.repeat(32)
      const key = generateEpochKey()
      const res = await captureCli(dir, ['init', 'private', '--template', 'private'])
      expect(res.code, res.stderr).toBe(0)
      // The scaffold's settings, as `createApp` passes it to `createLog`
      const source = await readFile(join(dir, 'private/src/app.mjs'), 'utf8')
      const module = join(dir, 'settings.mjs')
      await writeFile(module, `export default group => (${/settings: (\{.*\}),\n/u.exec(source)![1]!})\n`, 'utf8')
      const { default: settingsOf } = await import(pathToFileURL(module).href) as { default: (g: string) => NonNullable<Parameters<typeof createLog>[1]['settings']> }
      const genesis = await createLog(new LogService(), {
        creator: createLogIdentity(), settings: settingsOf(group), initialGroups: [groupEpoch(group, key)],
      })
      expect(domainsOf(genesis).records.map(d => [d.domain, d.privacy.content])).toEqual([['/', { group }]])
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
