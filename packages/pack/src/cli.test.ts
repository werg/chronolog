import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { describe, expect, it } from 'vitest'
import { createApplicationSession, createLogGenesis } from '@chronolog/peer-session'
import { openNativeDevice } from '@chronolog/peer-session/native'
import { createReducerTest } from '@chronolog/peer-session/testing'
import {
  createDeterministicTar,
  deserializePackedBundle,
  formatPackedBundleModule,
  formatPackedBundleTypes,
  packReducers,
  runCli,
  serializePackedBundle,
} from './index.js'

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

      const harness = await createReducerTest<number>({ bundle: mod.bundle, initialState: 0 })
      try {
        await harness.expectAccepted(7, { timestampMs: 10 })
        expect(await harness.query()).toBe(7)
      } finally {
        await harness.close()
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

      // Plan upgrade against an older $reducers state
      await writeFile(
        join(appDir, 'current-reducers.json'),
        JSON.stringify({ imports: { 'app/main': 'cas:sha256-0000000000000000000000000000000000000000000000000000000000000000' }, topics: {} }),
        'utf8',
      )
      const planRes = await captureCli(appDir, ['plan-upgrade', '--current', 'current-reducers.json', '--json'])
      expect(planRes.code, planRes.stderr).toBe(0)
      const planJson = JSON.parse(planRes.stdout) as { upToDate: boolean; changedImports: string[] }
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

      // Execute the emitted bundle directly in the consumer reducer test harness
      const bundlePath = join(appDir, 'src/generated/reducers.bundle.mjs')
      const loaded = (await import(pathToFileURL(bundlePath).href)) as { bundle: { imports: Record<string, string>; casNodes: readonly { hash: string; partition: 'public' | 'private'; bytes: Uint8Array }[] } }
      const t = await createReducerTest<{ count: number }>({ bundle: loaded.bundle, peers: ['alice', 'bob'] })
      try {
        await t.command('increment', { delta: 10 }, { as: 'alice', timestampMs: 10 })
        await t.command('decrement', { delta: 3 }, { as: 'bob', timestampMs: 20 })
        await t.syncAll()
        const converged = await t.assertConverged({ query: 'summary', arguments: {} })
        expect((converged.value as { count: number }).count).toBe(7)
      } finally {
        await t.close()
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

  it('scaffolds the worker blind-host template and inspects a local SQLite device file', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'chronolog-cli-worker-'))
    try {
      const initWorker = await captureCli(dir, ['init', 'edge-host', '--template', 'worker'])
      expect(initWorker.code, initWorker.stderr).toBe(0)
      expect(await readFile(join(dir, 'edge-host/wrangler.toml'), 'utf8')).toContain('edge-host')
      expect(await readFile(join(dir, 'edge-host/src/worker.ts'), 'utf8')).toContain('createCasMirrorHandler')

      // Create a local SQLite device, write an op, close it, and inspect via `chronolog inspect`
      const dbPath = join(dir, 'device.sqlite')
      const device = await openNativeDevice({ path: dbPath, create: true })
      let logId = ''
      let opId = ''
      try {
        const created = await createLogGenesis({
          creator: { publicKey: device.identity.publicKey, administrator: true, writer: true, reader: true, publisher: true },
          privateLog: false,
          imports: { 'app/c': 'export default { reduce(s, tx) { return { ok: true, state: (s ?? 0) + tx.payload } }, query(s) { return s ?? 0 } }' },
          topics: { c: { module: 'app/c', initialState: 0 } },
        })
        logId = created.logId
        const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
        try {
          const op = await session.submit({ updates: [{ topic: 'c', input: 42 }] })
          await op.materialized()
          opId = op.id
        } finally {
          await session.close()
        }
      } finally {
        await device.close()
      }

      const inspected = await captureCli(dir, ['inspect', 'device.sqlite', '--log-id', logId, '--op', opId, '--json'])
      expect(inspected.code, inspected.stderr).toBe(0)
      const info = JSON.parse(inspected.stdout) as { kind: string; logId: string; operation: { opId: string; materialized: { outcome: string } } }
      expect(info.kind).toBe('device')
      expect(info.logId).toBe(logId)
      expect(info.operation.opId).toBe(opId)
      expect(info.operation.materialized.outcome).toBe('accepted')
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
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
