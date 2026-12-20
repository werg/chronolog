import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { describe, expect, it } from 'vitest'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogApplicationSession, LogService, MemoryBytesStore } from '@chronolog/peer-session'
import { NativeBytesStore } from '@chronolog/peer-session/native'
import { seedStandardModules } from '@chronolog/materializer'
import {
  createDeterministicTar,
  deserializePackedBundle,
  formatPackedBundleModule,
  formatPackedBundleTypes,
  packReducers,
  runCli,
  serializePackedBundle,
} from './index.js'

async function openBundle(bundle: ReturnType<typeof deserializePackedBundle>, store: MemoryBytesStore | NativeBytesStore = new MemoryBytesStore()) {
  const identity = createLogIdentity()
  const host = new LogService()
  const genesis = await createLog(host, { creator: identity })
  const app = await LogApplicationSession.open({ identity, host, genesis, store, syncIntervalMs: 0 })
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

function captureCli(cwd: string, argv: readonly string[], signal?: AbortSignal) {
  let stdout = ''
  let stderr = ''
  return runCli(argv, {
    cwd,
    stdout: s => { stdout += s },
    stderr: s => { stderr += s },
    ...(signal === undefined ? {} : { signal }),
  }).then(code => ({ code, stdout, stderr }))
}

describe('@chronolog/pack bundle format & chronolog CLI', () => {
  it('round-trips serialized bundles and emits universal ESM + d.ts modules', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-pack-fmt-'))
    try {
      const packed = await packReducers({
        cwd: dir,
        verify: false,
        entries: {
          'app/counter': {
            source: 'export default { reduce(s, tx) { return { ok: true, state: (s ?? 0) + tx.payload } }, query(s) { return s ?? 0 } }',
          },
        },
      })
      const serialized = serializePackedBundle(packed)
      expect(serialized.format).toBe('chronolog-bundle/v1')
      const restored = deserializePackedBundle(JSON.stringify(serialized))
      expect(restored.imports).toEqual(packed.imports)
      expect(restored.casNodes.length).toBe(packed.casNodes.length)

      const esm = formatPackedBundleModule(packed)
      const dts = formatPackedBundleTypes(packed)
      expect(dts).toContain('"app/counter": string')
      const esmPath = join(dir, 'bundle.mjs')
      await writeFile(esmPath, esm, 'utf8')
      const mod = (await import(pathToFileURL(esmPath).href)) as { bundle: typeof restored }

      const app = await openBundle(mod.bundle)
      try {
        expect((await (await app.write('app', 'add', 7)).materialized()).outcome).toBe('accepted')
        expect(await app.query('app', null)).toBe(7)
      } finally {
        await app.close()
      }
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('scaffolds, checks, packs, verifies, plans upgrades, and inspects a standalone project via runCli', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-cli-init-'))
    try {
      const initRes = await captureCli(dir, ['init', 'my-app', '--template', 'counter'])
      expect(initRes.code, initRes.stderr).toBe(0)
      const appDir = join(dir, 'my-app')

      const entry = await readFile(join(appDir, 'src/app.mjs'), 'utf8')
      expect(entry).toContain('LogApplicationSession.open(')
      expect(entry).toContain('defineApplication(')
      expect(entry).toContain('bindApplicationSession(session, definition)')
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
        JSON.stringify([{ topic: 'app', module: 'cas:sha256-' + '0'.repeat(64), imports: { 'app/main': 'cas:sha256-' + '0'.repeat(64) } }]),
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

      // Watch mode starts cleanly and exits on abort signal
      const ac = new AbortController()
      setTimeout(() => ac.abort(), 100)
      const watchRes = await captureCli(appDir, ['pack', '--no-verify', '--watch'], ac.signal)
      expect(watchRes.code, watchRes.stderr).toBe(0)
      expect(watchRes.stdout).toContain('Watching')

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
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-cli-init-collision-'))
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

  it('the private template seals its domain under its key group; the counter and sql templates leave it public', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-cli-init-privacy-'))
    try {
      const group = 'ab'.repeat(32)
      const key = generateEpochKey()
      for (const [template, content] of [['private', { group }], ['counter', 'public'], ['sql', 'public']] as const) {
        const res = await captureCli(dir, ['init', template, '--template', template])
        expect(res.code, res.stderr).toBe(0)
        // The scaffold's domain list, as `createApp` passes it to `createLog`
        const source = await readFile(join(dir, template, 'src/app.mjs'), 'utf8')
        const module = join(dir, `${template}-domains.mjs`)
        await writeFile(module, `export default group => (${/domains: (\[.*\]),\n/u.exec(source)![1]!})\n`, 'utf8')
        const { default: domainsOf } = await import(pathToFileURL(module).href) as { default: (g: string) => NonNullable<Parameters<typeof createLog>[1]['domains']> }
        const domains = domainsOf(group)
        const genesis = await createLog(new LogService(), {
          creator: createLogIdentity(), domains, ...(template === 'private' ? { initialGroups: [groupEpoch(group, key)] } : {}),
        })
        expect(genesis.domains.map(d => [d.domain, d.privacy.content])).toEqual([['app', content]])
      }
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('scaffolds the worker blind-host template and inspects a local SQLite device file', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-cli-worker-'))
    try {
      const initWorker = await captureCli(dir, ['init', 'edge-host', '--template', 'worker'])
      expect(initWorker.code, initWorker.stderr).toBe(0)
      expect(await readFile(join(dir, 'edge-host/wrangler.toml'), 'utf8')).toContain('edge-host')
      expect(await readFile(join(dir, 'edge-host/src/worker.ts'), 'utf8')).toContain('createCasMirrorHandler')

      // Create a local SQLite device, write an op, close it, and inspect via `chronolog inspect`
      const dbPath = join(dir, 'device.sqlite')
      const store = await NativeBytesStore.open(dbPath)
      let logId = ''
      let opId = ''
      try {
        const bundle = await packReducers({ cwd: dir, verify: false, entries: {
          counter: { source: 'export default { reduce(s, tx) { return { ok: true, state: tx.payload } } }' },
        } })
        const app = await openBundle(bundle, store)
        try {
          logId = app.logId
          const op = await app.write('app', 'set', 42)
          expect((await op.materialized()).outcome).toBe('accepted')
          opId = op.id
        } finally {
          await app.close()
        }
      } finally {
        await store.close()
      }

      const inspected = await captureCli(dir, ['inspect', 'device.sqlite', '--log-id', logId, '--op', opId, '--json'])
      expect(inspected.code, inspected.stderr).toBe(0)
      const info = JSON.parse(inspected.stdout) as { kind: string; logId: string; operation: { opId: string; pending: boolean } }
      expect(info.kind).toBe('device')
      expect(info.logId).toBe(logId)
      expect(info.operation.opId).toBe(opId)
      expect(info.operation.pending).toBe(true)
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('packs an npm tarball via `chronolog pack-npm` and fails check on nondeterministic code', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-cli-npm-'))
    try {
      const tgz = createDeterministicTar({
        'package.json': JSON.stringify({ name: 'pure-math', version: '1.0.0', module: 'index.js' }),
        'index.js': 'export function add(a, b) { return a + b; }\n',
      })
      const tgzPath = join(dir, 'pure-math.tgz')
      await writeFile(tgzPath, tgz)

      const res = await captureCli(dir, ['pack-npm', 'pure-math.tgz', '--out', 'out/math.json', '--json'])
      expect(res.code, res.stderr).toBe(0)
      const json = JSON.parse(res.stdout) as { alias: string; pkgRef: string }
      expect(json.alias).toBe('pure-math')
      expect(json.pkgRef).toMatch(/^cas:sha256-/u)

      const inspected = await captureCli(dir, ['inspect', 'out/math.json', '--json'])
      expect(inspected.code, inspected.stderr).toBe(0)
      expect((JSON.parse(inspected.stdout) as { kind: string }).kind).toBe('bundle')

      // Nondeterministic reducer must fail `chronolog check`
      await writeFile(join(dir, 'bad.ts'), 'export default { reduce() { return { ok: true, state: Date.now() } } }\n', 'utf8')
      const badRes = await captureCli(dir, ['check', 'app/bad=bad.ts', '--no-verify'])
      expect(badRes.code).toBe(1)
      expect(badRes.stderr).toContain('DETERMINISM_LINT_FAILED')
      expect(await readFile(join(dir, 'out/math.json'), 'utf8')).toContain('chronolog-bundle/v1')

      // `git-remote mirror-plan` takes the two ref files its help names, --prune anywhere
      const sha = (c: string) => c.repeat(40)
      await writeFile(join(dir, 'canonical.json'), JSON.stringify({ 'refs/heads/main': sha('a'), 'refs/tags/v1': sha('b') }))
      await writeFile(join(dir, 'mirror.json'), JSON.stringify({ 'refs/heads/main': sha('c'), 'refs/tags/v1': sha('b'), 'refs/heads/old': sha('d') }))
      const plan = await captureCli(dir, ['git-remote', 'mirror-plan', '--prune', 'canonical.json', 'mirror.json'])
      expect(plan.code, plan.stderr).toBe(0)
      expect(JSON.parse(plan.stdout)).toEqual({
        pushRefs: [{ ref: 'refs/heads/main', sha: sha('a') }], deleteRefs: ['refs/heads/old'], inSync: ['refs/tags/v1'],
      })
      // A ref map that is not `{ ref: sha }` is refused, and so is a missing file
      await writeFile(join(dir, 'bad.json'), JSON.stringify({ 'refs/heads/main': 1 }))
      const bad = await captureCli(dir, ['git-remote', 'mirror-plan', 'canonical.json', 'bad.json'])
      expect(bad.code).toBe(1)
      expect(bad.stderr).toContain('GIT_REMOTE_REFS_INVALID')
      expect((await captureCli(dir, ['git-remote', 'mirror-plan', 'canonical.json', 'absent.json'])).code).toBe(1)
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
