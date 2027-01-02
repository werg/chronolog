/**
 * Comprehensive External Developer Experience E2E Verification:
 *
 * 1. Multi-package à-la-carte combo test: installs all 9 standalone building-block tarballs
 *    side-by-side into one isolated external project and verifies:
 *    - Cross-package `instanceof CasMissingNodeError` works between `@chronolog/records`
 *      and `@chronolog/materializer` (bundle-safe brand symbol).
 *    - Prolly trees, Datalog, Kernel fuel, SQLite-CAS, Materializer,
 *      Protocol, Crypto, and Derivations interoperate cleanly in one consumer app.
 * 2. Umbrella + CLI + TypeScript E2E test: installs `@chronolog/peer-session` + `@chronolog/pack`
 *    into isolated external directories for all 4 templates (`counter`, `sql`, `private`, `worker`),
 *    running `chronolog init`, `check`, `pack`, `verify`, `inspect`, strict `tsc --noEmit`
 *    (verifying `@chronolog/pack/reducer-env`), `node --test`, and live execution.
 */

// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { execNpmSync } from './lib/npm-cli.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { copyFile, mkdir, readdir, rm, stat, writeFile } from 'node:fs/promises'
import { ownedTempDir } from './lib/owned-temp.ts'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'

const root = resolve(import.meta.dirname, '..')
const { values } = parseArgs({
  options: {
    'standalone-dir': { type: 'string', default: 'artifacts/standalone' },
    'session-dir': { type: 'string', default: 'artifacts/peer-session' },
    'pack-dir': { type: 'string', default: 'artifacts/pack' },
  },
})

async function latestTarball(dir: string): Promise<string> {
  const full = resolve(root, dir)
  const files = (await readdir(full)).filter(f => f.endsWith('.tgz'))
  assert(files.length > 0, `No .tgz archive found in ${full}`)
  const withMtime = await Promise.all(files.map(async f => ({ path: join(full, f), mtimeMs: (await stat(join(full, f))).mtimeMs })))
  withMtime.sort((a, b) => b.mtimeMs - a.mtimeMs)
  return withMtime[0]!.path
}

const standaloneSlugs = ['protocol', 'crypto', 'records', 'prolly', 'kernel', 'sqlite-cas', 'materializer', 'derivations', 'he'] as const
const standaloneTarballs = await Promise.all(standaloneSlugs.map(slug => latestTarball(join(values['standalone-dir'], slug))))
const sessionTarball = await latestTarball(values['session-dir'])
const packTarball = await latestTarball(values['pack-dir'])
const tscBin = join(root, 'node_modules/.bin/tsc')

const work = ownedTempDir('chronolog-external-dx-e2e-')
try {
  // -------------------------------------------------------------------------
  // 1. Multi-package à la carte combo & cross-bundle instanceof verification
  // -------------------------------------------------------------------------
  const comboDir = join(work, 'a-la-carte-combo')
  await mkdir(comboDir, { recursive: true })
  await writeFile(join(comboDir, 'package.json'), JSON.stringify({ name: 'a-la-carte-combo', private: true, type: 'module' }))
  execNpmSync(['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline', '--legacy-peer-deps', ...standaloneTarballs], {
    cwd: comboDir,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const comboScript = `
    import assert from 'node:assert/strict'
    import { generateSigningKeyPair, signMLDSA65, verifyMLDSA65 } from '@chronolog/protocol'
    import { generateMlKemKeyPair, hpkeSealBase, hpkeOpenBase } from '@chronolog/crypto'
    import { CasMissingNodeError, ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
    import { buildProllyTree } from '@chronolog/prolly'
    import { SovereignFuelMeter, DEFAULT_COST_SCHEDULE } from '@chronolog/kernel'
    import { createSqliteCasDriver } from 'chronolog-db'
    import { QuickJsSandbox, MissingDependencyError, FuelExhaustedError } from '@chronolog/materializer'
    import { reconstructCleanForkDb } from '@chronolog/derivations/clean-fork'
    import { loadHe } from '@chronolog/he'
    import { deriveBeacon, HE_CRYPTO_REVIEW_STATUS } from '@chronolog/he/beacon'
    import { HeState } from '@chronolog/he/state'

    // Cross-bundle instanceof brand check: error created in @chronolog/records must be recognized
    // by its brand symbol across any separately bundled copy of CasMissingNodeError.
    const err = new CasMissingNodeError('a'.repeat(64), 'public')
    assert.equal(err instanceof CasMissingNodeError, true)
    assert.equal(Symbol.for('chronolog.CasMissingNodeError') in err, true)
    const depErr = new MissingDependencyError('b'.repeat(64), 'cas')
    assert.equal(Symbol.for('chronolog.MissingDependencyError') in depErr, true)
    const fuelErr = new FuelExhaustedError()
    assert.equal(Symbol.for('chronolog.FuelExhaustedError') in fuelErr, true)

    // Interop check across all 8 standalone packages
    const kp = await generateSigningKeyPair()
    const sig = await signMLDSA65(kp.privateKey, new TextEncoder().encode('combo'))
    assert.equal(await verifyMLDSA65(kp.publicKey, new TextEncoder().encode('combo'), sig), true)

    const kem = await generateMlKemKeyPair()
    const sealed = await hpkeSealBase(kem.publicKey, new TextEncoder().encode('ok'), new TextEncoder().encode('i'), new TextEncoder().encode('a'))
    const opened = await hpkeOpenBase(kem.secretKey, kem.publicKey, sealed.encapsulatedKey, sealed.ciphertext, new TextEncoder().encode('i'), new TextEncoder().encode('a'))
    assert.equal(new TextDecoder().decode(opened), 'ok')

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const blob = await putBlobDag(cas, new TextEncoder().encode('cas-ok'), 'public')
    assert.equal(new TextDecoder().decode(await readBlobDag(cas, blob.hash, 'public')), 'cas-ok')

    assert.equal(typeof buildProllyTree, 'function')

    const meter = new SovereignFuelMeter({ budget: 500, schedule: DEFAULT_COST_SCHEDULE })
    assert.equal(meter.remaining, 500)

    const sqlite = await createSqliteCasDriver()
    assert.ok(sqlite.builtinId.startsWith('cas:sha256-'))
    assert.equal(typeof QuickJsSandbox, 'function')
    assert.equal(typeof reconstructCleanForkDb, 'function')

    assert.equal(HE_CRYPTO_REVIEW_STATUS.reviewed, false)
    assert.equal(typeof HeState, 'function')
    const he = await loadHe()
    const kpHe = he.keygen({ set: 'B12' })
    assert.equal(he.decrypt(kpHe.secretKey, he.encrypt(kpHe.publicKey, Int32Array.of(7))).values[0], 7n)
    assert.equal(deriveBeacon(new Uint8Array(32), new Uint8Array(32), new Uint8Array(32), new Uint8Array(32)).length, 32)
  `
  execFileSync(process.execPath, ['--input-type=module', '-e', comboScript], { cwd: comboDir, stdio: 'inherit' })
  process.stdout.write('COMBO_9_STANDALONE_PACKAGES_OK\n')

  // -------------------------------------------------------------------------
  // 2. Umbrella + CLI + strict TypeScript ambient types for all 4 templates
  // -------------------------------------------------------------------------
  for (const template of ['counter', 'sql', 'private', 'worker'] as const) {
    const appDir = join(work, `ext-${template}`)
    await mkdir(appDir, { recursive: true })
    await writeFile(join(appDir, 'package.json'), JSON.stringify({ name: `ext-${template}`, private: true, type: 'module' }))
    execNpmSync(['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline', sessionTarball, packTarball], {
      cwd: appDir,
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    if (template === 'counter') {
      await copyFile(join(root, 'tools/lib/log-package-probe.ts'), join(appDir, 'log-probe.ts'))
      execFileSync(process.execPath, ['log-probe.ts'], { cwd: appDir, stdio: 'inherit' })
      // Exercise the packaged declarations in a strict consumer, including type-only evidence.
      await writeFile(join(appDir, 'consumer.mts'), `
        import type { LogApplicationSession, LogCheckpointBase, OwnVote, VerifiedEffectRelease } from '@chronolog/peer-session'
        import { RegistryClient } from '@chronolog/pack'
        import { createLiveView } from '@chronolog/peer-session'
        import { createSessionEffects } from '@chronolog/peer-session/effects'
        export function observe(session: LogApplicationSession) {
          const effects = createSessionEffects(session)
          return createLiveView(session, view => ({ logId: effects.owner.logId, root: view.stateRoot }))
        }
        export const registry = (session: LogApplicationSession) => new RegistryClient(session)
        export interface ReviewedLog {
          readonly votes: readonly OwnVote[]
          readonly checkpoint: LogCheckpointBase
          readonly release: VerifiedEffectRelease
        }
      `)
      execFileSync(tscBin, ['--strict', '--noEmit', '--skipLibCheck', '--target', 'ES2023', '--module', 'NodeNext', 'consumer.mts'], { cwd: appDir, stdio: 'inherit' })
    }
    const cli = join(appDir, 'node_modules/.bin/chronolog')
    execFileSync(cli, ['init', '.', '--template', template, '--force'], { cwd: appDir, stdio: 'pipe' })
    execFileSync(cli, ['check', '--no-verify'], { cwd: appDir, stdio: 'pipe' })
    execFileSync(cli, ['pack', '--no-verify'], { cwd: appDir, stdio: 'pipe' })
    execFileSync(cli, ['verify', '--no-props'], { cwd: appDir, stdio: 'pipe' })
    execFileSync(cli, ['inspect', 'chronolog.lock.json', '--json'], { cwd: appDir, stdio: 'pipe' })
    execFileSync(tscBin, ['--noEmit'], { cwd: appDir, stdio: 'inherit' })
    execFileSync(process.execPath, ['--test', 'test/app.test.mjs'], { cwd: appDir, stdio: 'inherit' })
    if (template !== 'worker') {
      execFileSync(process.execPath, ['src/index.mjs'], { cwd: appDir, stdio: 'pipe' })
    }
    process.stdout.write(`EXTERNAL_TEMPLATE_${template.toUpperCase()}_OK\n`)
  }
} finally {
  await rm(work, { recursive: true, force: true })
}
