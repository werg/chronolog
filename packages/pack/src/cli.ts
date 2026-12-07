import { realpathSync, watch, type FSWatcher } from 'node:fs'
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises'
import { basename, dirname, extname, join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { CHRONOLOG_VERSION, decodeLogGenesis, genesisLogId } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, decodeDerivationNode, parseCasRef } from '@chronolog/records'
import {
  deserializePackedBundle,
  formatPackedBundleModule,
  formatPackedBundleTypes,
  serializePackedBundle,
} from './bundle-format.js'
import { formatLockfile, parseLockfile } from './lockfile.js'
import { packNpmTarball, packReducers, type PackEntryInput } from './packer.js'
import { createPinnedBuildRunner } from './pinned-build.js'

export interface ChronologPackConfig {
  readonly entries: Readonly<Record<string, string | PackEntryInput>>
  readonly out?: string
  readonly lockfile?: string
  readonly lint?: 'error' | 'warn' | 'off'
  readonly includeDerivation?: boolean
  readonly verify?: boolean
  readonly external?: readonly string[]
}

export interface CliIo {
  readonly cwd?: string
  readonly stdout?: (text: string) => void
  readonly stderr?: (text: string) => void
  readonly signal?: AbortSignal
}

const SQLITE_HEADER = 'SQLite format 3\0'

const HELP_TEXT = `chronolog ${CHRONOLOG_VERSION} — deterministic reducer packer & sovereign-log CLI

Usage:
  chronolog init [dir] [--template counter|sql|private|worker] [--name <pkg>]
      Scaffold a standalone TypeScript Chronolog project with reducer types,
      chronolog.config.json, and deterministic multi-peer (or blind-host Worker) tests.

  chronolog pack [alias=path ...] [--config chronolog.config.json]
                 [--out <bundle.mjs|bundle.json>] [--lockfile <chronolog.lock.json>]
                 [--lint error|warn|off] [--verify | --no-verify]
                 [--no-derivation] [--watch] [--json]
      Deterministically compile, lint, and pack reducers into a chronolog-pkg/v1
      CAS bundle + lockfile. Emitting a .mjs file also writes a matching .d.ts.

  chronolog check [alias=path ...] [--config chronolog.config.json]
                  [--lint error|warn] [--verify | --no-verify] [--json]
      Lint reducers for non-determinism, detect minimal chronolog:* capabilities,
      and verify builds without writing output files (ideal for CI).

  chronolog verify [alias=path ...] [--config chronolog.config.json]
                   [--lockfile chronolog.lock.json] [--no-props] [--json]
      Independently re-derive every chronolog-drv/v2 build via createPinnedBuildRunner(),
      assert lockfile parity (when present), and run Tier-0 property checks.

  chronolog plan-upgrade --current <reducers.json> [--bundle <bundle.json>]
                         [--config chronolog.config.json] [--seals <seals.json>]
                         [--include-std] [--json]
      Compute a minimal $reducers upgrade plan via planReducerSync(), reporting
      changed imports/topics, seal blockers, and the exact $reducers input payload.

  chronolog pack-npm <tarball.tgz> [--entry <path>] [--name <pkg>]
                     [--version <ver>] [--integrity <sri>]
                     [--out <bundle.mjs|bundle.json>] [--json]
      Ingest an npm or JSR tarball into CAS and pack it as a deterministic
      chronolog-pkg/v1 module.

  chronolog inspect <file> [--log-id <hex>] [--op <opId>] [--json]
      Inspect a chronolog.lock.json, chronolog-bundle/v1 JSON, snapshot bundle
      (with --log-id), encoded LogGenesis, or local Node SQLite device file.

  chronolog --help | --version
`

function inferAliasFromPath(filePath: string): string {
  const base = basename(filePath, extname(filePath))
  return `app/${base}`
}

function parseEntrySpecs(positionals: readonly string[]): Record<string, string> {
  const entries: Record<string, string> = {}
  for (const raw of positionals) {
    const eq = raw.indexOf('=')
    if (eq > 0) {
      entries[raw.slice(0, eq)] = raw.slice(eq + 1)
    } else {
      entries[inferAliasFromPath(raw)] = raw
    }
  }
  return entries
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await stat(path)
    return true
  } catch {
    return false
  }
}

async function loadConfig(cwd: string, explicitConfig?: string): Promise<ChronologPackConfig | null> {
  const configPath = resolve(cwd, explicitConfig ?? 'chronolog.config.json')
  if (!(await fileExists(configPath))) {
    if (explicitConfig !== undefined) throw new Error(`CHRONOLOG_CONFIG_NOT_FOUND:${configPath}`)
    return null
  }
  const parsed = JSON.parse(await readFile(configPath, 'utf8')) as unknown
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`CHRONOLOG_CONFIG_INVALID:${configPath}`)
  }
  const obj = parsed as Record<string, unknown>
  if (obj.entries === null || typeof obj.entries !== 'object' || Array.isArray(obj.entries)) {
    throw new Error(`CHRONOLOG_CONFIG_ENTRIES_REQUIRED:${configPath}`)
  }
  return parsed as ChronologPackConfig
}

async function writeBundleOutput(
  outPath: string,
  bundle: Parameters<typeof formatPackedBundleModule>[0],
): Promise<readonly string[]> {
  await mkdir(dirname(outPath), { recursive: true })
  if (outPath.endsWith('.json')) {
    await writeFile(outPath, `${JSON.stringify(serializePackedBundle(bundle), null, 2)}\n`, 'utf8')
    return [outPath]
  }
  await writeFile(outPath, formatPackedBundleModule(bundle), 'utf8')
  const dtsPath = outPath.replace(/\.(?:m?js|cjs)$/u, '.d.ts')
  if (dtsPath !== outPath) {
    await writeFile(dtsPath, formatPackedBundleTypes(bundle), 'utf8')
    return [outPath, dtsPath]
  }
  return [outPath]
}

function scaffoldFiles(
  projectName: string,
  template: 'counter' | 'sql' | 'private' | 'worker',
): Readonly<Record<string, string>> {
  const pkgJson = {
    name: projectName,
    version: '0.1.0',
    private: true,
    type: 'module',
    scripts: {
      pack: 'chronolog pack',
      check: 'chronolog check',
      verify: 'chronolog verify',
      typecheck: 'tsc --noEmit',
      test: 'npm run pack && node --test test/*.test.mjs',
      ...(template === 'worker' ? {} : { start: 'npm run pack && node src/index.mjs' }),
    },
    dependencies: {
      '@chronolog/peer-session': `^${CHRONOLOG_VERSION}`,
    },
    devDependencies: {
      '@chronolog/pack': `^${CHRONOLOG_VERSION}`,
      typescript: '^5.8.0',
    },
  }

  const tsconfig = {
    compilerOptions: {
      target: 'ES2023',
      module: 'NodeNext',
      moduleResolution: 'NodeNext',
      strict: true,
      noEmit: true,
      skipLibCheck: true,
      types: ['@chronolog/pack/reducer-env'],
    },
    include: ['src/**/*'],
  }

  const config = {
    entries: {
      'app/main': {
        path: 'src/reducers/main.ts',
        name: `${projectName}-main`,
        version: '0.1.0',
      },
    },
    out: 'src/generated/reducers.bundle.mjs',
    lockfile: 'chronolog.lock.json',
    lint: 'error',
    includeDerivation: true,
  }

  const reducerSource = template === 'sql'
    ? `import { defineSqlReducer, rowsToObjects } from 'chronolog/sqlite-helpers'

export default defineSqlReducer({
  setup(db) {
    db.exec(\`
      CREATE TABLE IF NOT EXISTS items (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        done INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      )
    \`)
  },
  commands: {
    add: {
      description: 'Add a new item',
      input: {
        type: 'object',
        properties: { id: { type: 'string', minLength: 1 }, title: { type: 'string', minLength: 1 } },
        required: ['id', 'title'],
      },
      run(db, args, tx) {
        db.exec(
          'INSERT INTO items (id, title, done, created_by, updated_at) VALUES (?, ?, 0, ?, ?)',
          [args.id as string, args.title as string, tx.author, tx.authorTimestampMs],
        )
      },
    },
    toggle: {
      description: 'Toggle completion state for an item',
      input: {
        type: 'object',
        properties: { id: { type: 'string', minLength: 1 } },
        required: ['id'],
      },
      run(db, args, tx, ctx) {
        const res = db.exec(
          'UPDATE items SET done = CASE WHEN done = 0 THEN 1 ELSE 0 END, updated_at = ? WHERE id = ?',
          [tx.authorTimestampMs, args.id as string],
        )
        if (res.changes === 0) ctx.reject('item_not_found', String(args.id))
      },
    },
  },
  queries: {
    list(db) {
      return rowsToObjects(db.query('SELECT id, title, done, created_by, updated_at FROM items ORDER BY updated_at, id'))
    },
  },
})
`
    : `import { defineReducer } from 'chronolog/reducer'

interface CounterState {
  readonly count: number
  readonly lastAuthor: string | null
}

export default defineReducer<CounterState>({
  initialState: { count: 0, lastAuthor: null },
  commands: {
    increment: {
      description: 'Increment the counter by a positive amount',
      input: {
        type: 'object',
        properties: { delta: { type: 'integer', minimum: 1 } },
        required: ['delta'],
      },
      run(state, args, tx) {
        const delta = Number(args.delta)
        return { count: state.count + delta, lastAuthor: tx.author }
      },
    },
    decrement: {
      description: 'Decrement the counter without dropping below zero',
      input: {
        type: 'object',
        properties: { delta: { type: 'integer', minimum: 1 } },
        required: ['delta'],
      },
      run(state, args, tx, ctx) {
        const delta = Number(args.delta)
        if (state.count - delta < 0) ctx.reject('underflow', 'Counter cannot go below zero')
        return { count: state.count - delta, lastAuthor: tx.author }
      },
    },
  },
  queries: {
    summary: {
      description: 'Read current counter value',
      run(state) {
        return state
      },
    },
  },
})
`

  if (template === 'worker') {
    const workerSource = `import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/peer-session/kernel'
import { createCasAdapterMirrorStore, createCasMirrorHandler } from '@chronolog/peer-session/mirror'

/**
 * WinterCG / Cloudflare Workers zero-key public CAS mirror handler.
 * Serves /cas/:hash (with ETag, Range, and ?subgraph=1), /derivations/:drvHash,
 * /audits/:outputHash, and sandboxed /trees/:treeHash/*path with zero Node dependencies.
 */
export function createWorkerHandler(cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) {
  const mirrorStore = createCasAdapterMirrorStore(cas)
  const handler = createCasMirrorHandler({ store: mirrorStore })
  return {
    cas,
    fetch(request: Request): Promise<Response> {
      const url = new URL(request.url)
      if (url.pathname === '/health') {
        return Promise.resolve(new Response(JSON.stringify({ ok: true }), {
          headers: { 'content-type': 'application/json' },
        }))
      }
      return handler(request)
    },
  }
}

const defaultWorker = createWorkerHandler()
export default {
  fetch: (request: Request) => defaultWorker.fetch(request),
}
`
    const wranglerToml = `name = "${projectName}"
main = "src/worker.ts"
compatibility_date = "2026-01-01"
`
    const workerTest = `import assert from 'node:assert/strict'
import test from 'node:test'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/peer-session/kernel'
import { createCasAdapterMirrorStore, createCasMirrorHandler } from '@chronolog/peer-session/mirror'
import { bundle } from '../src/generated/reducers.bundle.mjs'

test('blind-host WinterCG CAS mirror serves public nodes with zero decryption keys', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await cas.putManyVerified(bundle.casNodes.filter(node => node.partition === 'public'))
  const blob = await putBlobDag(cas, new TextEncoder().encode('hello edge mirror'), 'public')
  const handler = createCasMirrorHandler({ store: createCasAdapterMirrorStore(cas) })

  const res = await handler(new Request(\`https://mirror.example/cas/sha256-\${blob.hash}\`))
  assert.equal(res.status, 200)
  const body = new Uint8Array(await res.arrayBuffer())
  assert.ok(body.byteLength > 0)
})
`
    return {
      'package.json': `${JSON.stringify(pkgJson, null, 2)}\n`,
      'tsconfig.json': `${JSON.stringify(tsconfig, null, 2)}\n`,
      'chronolog.config.json': `${JSON.stringify(config, null, 2)}\n`,
      'wrangler.toml': wranglerToml,
      'src/reducers/main.ts': reducerSource,
      'src/worker.ts': workerSource,
      'test/app.test.mjs': workerTest,
    }
  }

  const isPrivate = template === 'private'
  const indexSource = template === 'sql'
    ? `import { createLogGenesis, createApplicationSession, createSigningIdentity, MemoryBytesStore, openApplicationDevice } from '@chronolog/peer-session'
import { bundle } from './generated/reducers.bundle.mjs'

const identity = await createSigningIdentity()
const created = await createLogGenesis({
  creator: { publicKey: identity.publicKey, administrator: true, writer: true, reader: true, publisher: true },
  privateLog: false,
  bundle,
  topics: { app: { module: 'app/main' } },
})
const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: identity })
const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
try {
  const op = await session.submit({ updates: [{ topic: 'app', input: { command: 'add', arguments: { id: '1', title: 'Ship sovereign app' } } }] })
  await op.materialized()
  const { value } = await session.query('app', { query: 'list', arguments: {} })
  console.log('Items:', value)
} finally {
  await session.close()
}
`
    : `import { createLogGenesis, createApplicationSession, createSigningIdentity, createWrapKeyPair, importWrapPrivateKey, MemoryBytesStore, openApplicationDevice } from '@chronolog/peer-session'
import { bundle } from './generated/reducers.bundle.mjs'

const identity = await createSigningIdentity()
const wrap = await createWrapKeyPair()
const privateLog = ${isPrivate ? 'true' : 'false'}
const epoch0Key = privateLog ? crypto.getRandomValues(new Uint8Array(32)) : undefined
const created = await createLogGenesis({
  creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, administrator: true, writer: true, reader: true, publisher: true },
  privateLog,
  ...(epoch0Key ? { epoch0Key } : {}),
  bundle,
  topics: { app: { module: 'app/main' } },
})
const device = await openApplicationDevice({
  store: new MemoryBytesStore(),
  create: true,
  managedSigner: identity,
  managedWrapKey: { publicKey: wrap.publicKey, privateKey: await importWrapPrivateKey(wrap.privateKey) },
})
const session = await createApplicationSession({
  device,
  genesis: created.genesisBytes,
  casNodes: created.casNodes,
  ...(epoch0Key ? { epochKeys: new Map([[0, epoch0Key]]) } : {}),
})
try {
  const op = await session.submit({ updates: [{ topic: 'app', input: { command: 'increment', arguments: { delta: 3 } } }] })
  await op.materialized()
  const { value } = await session.query('app', { query: 'summary', arguments: {} })
  console.log('Summary:', value)
} finally {
  await session.close()
}
`

  const testSource = template === 'sql'
    ? `import assert from 'node:assert/strict'
import test from 'node:test'
import { createReducerTest } from '@chronolog/peer-session/testing'
import { bundle } from '../src/generated/reducers.bundle.mjs'

test('sql items converge across offline peers', async () => {
  const t = await createReducerTest({ bundle, peers: ['alice', 'bob'] })
  try {
    await t.command('add', { id: 'a', title: 'Alice task' }, { as: 'alice', timestampMs: 10 })
    await t.command('add', { id: 'b', title: 'Bob task' }, { as: 'bob', timestampMs: 20 })
    await t.syncAll()
    const converged = await t.assertConverged({ query: 'list', arguments: {} })
    assert.equal(converged.value.length, 2)
  } finally {
    await t.close()
  }
})
`
    : `import assert from 'node:assert/strict'
import test from 'node:test'
import { createReducerTest, testReplayDeterminism } from '@chronolog/peer-session/testing'
import { bundle } from '../src/generated/reducers.bundle.mjs'

test('counter commands converge across offline peers', async () => {
  const t = await createReducerTest({ bundle, peers: ['alice', 'bob'], privateLog: ${isPrivate ? 'true' : 'false'} })
  try {
    await t.command('increment', { delta: 10 }, { as: 'alice', timestampMs: 10 })
    await t.command('decrement', { delta: 4 }, { as: 'bob', timestampMs: 20 })
    await t.syncAll()
    const converged = await t.assertConverged({ query: 'summary', arguments: {} })
    assert.equal(converged.value.count, 6)
  } finally {
    await t.close()
  }
})

test('replay determinism holds across arrival orders', async () => {
  const res = await testReplayDeterminism({
    bundle,
    steps: [
      { peer: 'alice', input: { command: 'increment', arguments: { delta: 5 } }, timestampMs: 100 },
      { peer: 'bob', input: { command: 'decrement', arguments: { delta: 2 } }, timestampMs: 200 },
    ],
  })
  assert.equal(res.state.count, 3)
})
`

  return {
    'package.json': `${JSON.stringify(pkgJson, null, 2)}\n`,
    'tsconfig.json': `${JSON.stringify(tsconfig, null, 2)}\n`,
    'chronolog.config.json': `${JSON.stringify(config, null, 2)}\n`,
    'src/reducers/main.ts': reducerSource,
    'src/index.mjs': indexSource,
    'test/app.test.mjs': testSource,
  }
}

async function cmdInit(args: readonly string[], cwd: string, out: (s: string) => void): Promise<number> {
  const parsed = parseArgs({
    args: [...args],
    allowPositionals: true,
    options: {
      template: { type: 'string', default: 'counter' },
      name: { type: 'string' },
      force: { type: 'boolean', default: false },
    },
  })
  const template = parsed.values.template
  if (template !== 'counter' && template !== 'sql' && template !== 'private' && template !== 'worker') {
    throw new Error(`INIT_TEMPLATE_INVALID:${template} (expected counter, sql, private, or worker)`)
  }
  const targetDir = resolve(cwd, parsed.positionals[0] ?? '.')
  const projectName = parsed.values.name ?? basename(targetDir).toLowerCase().replace(/[^a-z0-9._-]+/gu, '-')
  const files = scaffoldFiles(projectName, template)
  await mkdir(targetDir, { recursive: true })
  const written: string[] = []
  for (const [rel, content] of Object.entries(files)) {
    const dest = join(targetDir, rel)
    if (!parsed.values.force && (await fileExists(dest))) {
      throw new Error(`INIT_FILE_EXISTS:${rel} (pass --force to overwrite)`)
    }
    await mkdir(dirname(dest), { recursive: true })
    await writeFile(dest, content, 'utf8')
    written.push(rel)
  }
  out(`Initialized Chronolog project "${projectName}" (${template}) in ${targetDir}:\n`)
  for (const rel of written) out(`  + ${rel}\n`)
  out(`\nNext steps:\n  npm install\n  npm run check\n  npm test\n`)
  return 0
}

function collectWatchDirs(cwd: string, entries: Readonly<Record<string, string | PackEntryInput>>): readonly string[] {
  const dirs = new Set<string>()
  for (const raw of Object.values(entries)) {
    const p = typeof raw === 'string' ? raw : raw.path
    if (p !== undefined) dirs.add(dirname(resolve(cwd, p)))
  }
  if (dirs.size === 0) dirs.add(cwd)
  return [...dirs]
}

async function cmdPackOrCheck(
  mode: 'pack' | 'check',
  args: readonly string[],
  cwd: string,
  out: (s: string) => void,
  err: (s: string) => void,
  signal?: AbortSignal,
): Promise<number> {
  const parsed = parseArgs({
    args: [...args],
    allowPositionals: true,
    options: {
      config: { type: 'string' },
      out: { type: 'string' },
      lockfile: { type: 'string' },
      lint: { type: 'string' },
      verify: { type: 'boolean' },
      'no-verify': { type: 'boolean', default: false },
      'no-derivation': { type: 'boolean', default: false },
      watch: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
  })

  const cfg = await loadConfig(cwd, parsed.values.config)
  const cliEntries = parseEntrySpecs(parsed.positionals)
  const entries = Object.keys(cliEntries).length > 0 ? cliEntries : cfg?.entries
  if (entries === undefined || Object.keys(entries).length === 0) {
    throw new Error('PACK_ENTRIES_REQUIRED: pass [alias=]path arguments or create chronolog.config.json')
  }

  const lintRaw = parsed.values.lint ?? cfg?.lint ?? 'error'
  if (lintRaw !== 'error' && lintRaw !== 'warn' && lintRaw !== 'off') {
    throw new Error(`PACK_LINT_MODE_INVALID:${lintRaw}`)
  }
  const verifyOpt = parsed.values['no-verify']
    ? false
    : parsed.values.verify !== undefined
      ? parsed.values.verify
      : cfg?.verify

  const runOnce = async (): Promise<void> => {
    const result = await packReducers({
      cwd,
      entries,
      lint: lintRaw,
      includeDerivation: parsed.values['no-derivation'] ? false : (cfg?.includeDerivation ?? true),
      ...(verifyOpt === undefined ? {} : { verify: verifyOpt }),
      ...(cfg?.external === undefined ? {} : { external: cfg.external }),
    })

    const written: string[] = []
    if (mode === 'pack') {
      const outPath = parsed.values.out ?? cfg?.out
      if (outPath !== undefined) {
        written.push(...(await writeBundleOutput(resolve(cwd, outPath), result)))
      }
      const lockPath = parsed.values.lockfile ?? cfg?.lockfile
      if (lockPath !== undefined) {
        const resolvedLock = resolve(cwd, lockPath)
        await mkdir(dirname(resolvedLock), { recursive: true })
        await writeFile(resolvedLock, formatLockfile(result.lockfile), 'utf8')
        written.push(resolvedLock)
      }
    }

    if (parsed.values.json) {
      out(`${JSON.stringify({
        mode,
        imports: result.imports,
        entries: Object.fromEntries(Object.entries(result.entries).map(([alias, e]) => [alias, {
          pkgRef: e.pkgRef,
          drvRef: e.drvRef ?? null,
          builtins: e.manifest.builtins,
          diagnostics: e.diagnostics,
          verifyVerdict: e.verifyResult?.verdict ?? null,
        }])),
        casNodeCount: result.casNodes.length,
        written,
      }, null, 2)}\n`)
    } else {
      out(`${mode === 'pack' ? 'Packed' : 'Checked'} ${Object.keys(result.entries).length} reducer(s) (${result.casNodes.length} CAS nodes):\n`)
      for (const [alias, entry] of Object.entries(result.entries)) {
        const builtins = entry.manifest.builtins.length === 0 ? 'none' : entry.manifest.builtins.join(', ')
        const verdict = entry.verifyResult ? ` verify=${entry.verifyResult.verdict}` : ''
        out(`  ${alias} -> ${entry.pkgRef} [builtins: ${builtins}]${verdict}\n`)
      }
      for (const diag of result.diagnostics) {
        out(`  warn ${diag.file}:${diag.line}:${diag.column} [${diag.code}] ${diag.message}\n`)
      }
      for (const file of written) {
        out(`  wrote ${file}\n`)
      }
    }
  }

  await runOnce()

  if (mode === 'pack' && parsed.values.watch) {
    const watchDirs = collectWatchDirs(cwd, entries)
    out(`Watching ${watchDirs.join(', ')} for reducer changes...\n`)
    const watchers: FSWatcher[] = []
    let timer: ReturnType<typeof setTimeout> | null = null
    let running = false
    let queued = false

    const trigger = () => {
      if (timer !== null) clearTimeout(timer)
      timer = setTimeout(() => {
        timer = null
        if (running) {
          queued = true
          return
        }
        running = true
        void runOnce()
          .catch(e => { err(`Watch rebuild failed: ${e instanceof Error ? e.message : String(e)}\n`) })
          .finally(() => {
            running = false
            if (queued) {
              queued = false
              trigger()
            }
          })
      }, 120)
    }

    await new Promise<void>(resolveWait => {
      const cleanup = () => {
        if (timer !== null) clearTimeout(timer)
        for (const w of watchers) w.close()
        process.off('SIGINT', cleanup)
        process.off('SIGTERM', cleanup)
        resolveWait()
      }
      if (signal?.aborted) {
        cleanup()
        return
      }
      signal?.addEventListener('abort', cleanup, { once: true })
      process.once('SIGINT', cleanup)
      process.once('SIGTERM', cleanup)
      for (const dir of watchDirs) {
        watchers.push(watch(dir, { recursive: false }, () => trigger()))
      }
    })
  }
  return 0
}

async function cmdVerify(args: readonly string[], cwd: string, out: (s: string) => void): Promise<number> {
  const parsed = parseArgs({
    args: [...args],
    allowPositionals: true,
    options: {
      config: { type: 'string' },
      lockfile: { type: 'string' },
      'no-props': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
  })
  const cfg = await loadConfig(cwd, parsed.values.config)
  const cliEntries = parseEntrySpecs(parsed.positionals)
  const entries = Object.keys(cliEntries).length > 0 ? cliEntries : cfg?.entries
  if (entries === undefined || Object.keys(entries).length === 0) {
    throw new Error('VERIFY_ENTRIES_REQUIRED: pass [alias=]path arguments or create chronolog.config.json')
  }

  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const packed = await packReducers({
    cwd,
    cas,
    entries,
    lint: 'error',
    includeDerivation: true,
    ...(parsed.values['no-props'] ? { verify: false } : {}),
    ...(cfg?.external === undefined ? {} : { external: cfg.external }),
  })

  // 1. Independently re-derive each chronolog-drv/v2 build through createPinnedBuildRunner()
  const runner = createPinnedBuildRunner()
  const rederived: Record<string, { readonly pkgRef: string; readonly drvRef: string; readonly rederivedRef: string; readonly verified: boolean; readonly propVerdict: string | null }> = {}
  for (const [alias, entry] of Object.entries(packed.entries)) {
    if (entry.drvRef === undefined) throw new Error(`VERIFY_MISSING_DERIVATION:${alias}`)
    const drvNode = await cas.get(parseCasRef(entry.drvRef), 'public')
    if (drvNode === null) throw new Error(`VERIFY_DERIVATION_NODE_MISSING:${entry.drvRef}`)
    const drv = decodeDerivationNode(drvNode.bytes)
    const inputsMap: Record<string, string> = {}
    for (const inp of drv.inputs) {
      if ('ref' in inp && typeof inp.ref === 'string') inputsMap[inp.name] = inp.ref
    }
    const rederivedRef = await runner(drv, inputsMap, cas, 'public')
    if (rederivedRef !== entry.pkgRef) {
      throw new Error(`VERIFY_BUILD_NON_REPRODUCIBLE:${alias}: expected ${entry.pkgRef}, re-derived ${rederivedRef}`)
    }
    rederived[alias] = {
      pkgRef: entry.pkgRef,
      drvRef: entry.drvRef,
      rederivedRef,
      verified: true,
      propVerdict: entry.verifyResult?.verdict ?? null,
    }
  }

  // 2. Check lockfile parity if specified or present at default path
  const lockPathRaw = parsed.values.lockfile ?? cfg?.lockfile
  let lockChecked: string | null = null
  if (lockPathRaw !== undefined) {
    const resolvedLock = resolve(cwd, lockPathRaw)
    if (await fileExists(resolvedLock)) {
      const existing = parseLockfile(await readFile(resolvedLock, 'utf8'))
      for (const [alias, entry] of Object.entries(packed.entries)) {
        const locked = existing.packages[alias]
        if (locked === undefined) throw new Error(`LOCKFILE_MISSING_ENTRY:${alias}`)
        if (locked.pkgRef !== entry.pkgRef) {
          throw new Error(`LOCKFILE_DRIFT:${alias}: lockfile has ${locked.pkgRef}, current build produced ${entry.pkgRef}`)
        }
        if (locked.drvRef !== undefined && locked.drvRef !== entry.drvRef) {
          throw new Error(`LOCKFILE_DRV_DRIFT:${alias}: lockfile has ${locked.drvRef}, current build produced ${entry.drvRef ?? 'none'}`)
        }
      }
      lockChecked = resolvedLock
    } else if (parsed.values.lockfile !== undefined) {
      throw new Error(`LOCKFILE_NOT_FOUND:${resolvedLock}`)
    }
  }

  const report = { ok: true, entries: rederived, lockfileVerified: lockChecked }
  if (parsed.values.json) {
    out(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    out(`Verified ${Object.keys(rederived).length} reducer build(s) (reproducible derivation OK):\n`)
    for (const [alias, info] of Object.entries(rederived)) {
      const prop = info.propVerdict ? ` props=${info.propVerdict}` : ''
      out(`  ${alias} -> ${info.pkgRef} [drv=${info.drvRef.slice(0, 22)}...${prop}]\n`)
    }
    if (lockChecked !== null) out(`  lockfile parity OK (${lockChecked})\n`)
  }
  return 0
}

async function cmdPlanUpgrade(args: readonly string[], cwd: string, out: (s: string) => void): Promise<number> {
  const parsed = parseArgs({
    args: [...args],
    allowPositionals: true,
    options: {
      current: { type: 'string' },
      bundle: { type: 'string' },
      config: { type: 'string' },
      seals: { type: 'string' },
      'include-std': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
  })
  if (parsed.values.current === undefined) {
    throw new Error('PLAN_UPGRADE_CURRENT_REQUIRED: pass --current <reducers-state.json>')
  }
  const current = JSON.parse(await readFile(resolve(cwd, parsed.values.current), 'utf8')) as Record<string, unknown>
  const seals = parsed.values.seals === undefined
    ? null
    : (JSON.parse(await readFile(resolve(cwd, parsed.values.seals), 'utf8')) as Record<string, unknown>)

  let bundle: { readonly imports: Readonly<Record<string, string>>; readonly casNodes: readonly { readonly hash: string; readonly partition: 'public' | 'private'; readonly bytes: Uint8Array }[] } | undefined
  if (parsed.values.bundle !== undefined) {
    const raw = await readFile(resolve(cwd, parsed.values.bundle), 'utf8')
    bundle = deserializePackedBundle(raw)
  } else {
    const cfg = await loadConfig(cwd, parsed.values.config)
    const cliEntries = parseEntrySpecs(parsed.positionals)
    const entries = Object.keys(cliEntries).length > 0 ? cliEntries : cfg?.entries
    if (entries !== undefined && Object.keys(entries).length > 0) {
      const packed = await packReducers({ cwd, entries, lint: 'error', verify: false })
      bundle = { imports: packed.imports, casNodes: packed.casNodes }
    }
  }

  const kernelMod = await import('@chronolog/peer-session/kernel')
  const plan = await kernelMod.planReducerSync({
    current,
    ...(seals === null ? {} : { seals }),
    ...(bundle === undefined ? {} : { bundle }),
    ...(parsed.values['include-std'] ? { includeStandardModules: true } : {}),
  })

  const report = {
    upToDate: plan.input === null,
    changedImports: plan.changedImports,
    changedTopics: plan.changedTopics,
    blockedBySeals: plan.blockedBySeals,
    casNodeCount: plan.casNodes.length,
    input: plan.input,
  }
  if (parsed.values.json) {
    out(`${JSON.stringify(report, null, 2)}\n`)
  } else if (plan.input === null) {
    out('Log reducers are already up to date.\n')
    if (plan.blockedBySeals.length > 0) {
      out(`  blocked by seals: ${plan.blockedBySeals.join(', ')}\n`)
    }
  } else {
    out(`Upgrade plan (${plan.casNodes.length} CAS nodes):\n`)
    if (plan.changedImports.length > 0) out(`  changed imports: ${plan.changedImports.join(', ')}\n`)
    if (plan.changedTopics.length > 0) out(`  changed topics:  ${plan.changedTopics.join(', ')}\n`)
    if (plan.blockedBySeals.length > 0) out(`  blocked by seals: ${plan.blockedBySeals.join(', ')}\n`)
  }
  return 0
}

async function cmdPackNpm(args: readonly string[], cwd: string, out: (s: string) => void): Promise<number> {
  const parsed = parseArgs({
    args: [...args],
    allowPositionals: true,
    options: {
      entry: { type: 'string' },
      name: { type: 'string' },
      version: { type: 'string' },
      integrity: { type: 'string' },
      out: { type: 'string' },
      lint: { type: 'string', default: 'error' },
      json: { type: 'boolean', default: false },
    },
  })
  const tarballArg = parsed.positionals[0]
  if (tarballArg === undefined) throw new Error('PACK_NPM_TARBALL_REQUIRED')
  const lintRaw = parsed.values.lint
  if (lintRaw !== 'error' && lintRaw !== 'warn' && lintRaw !== 'off') {
    throw new Error(`PACK_LINT_MODE_INVALID:${lintRaw}`)
  }
  const tarball = new Uint8Array(await readFile(resolve(cwd, tarballArg)))
  const res = await packNpmTarball({
    tarball,
    lint: lintRaw,
    ...(parsed.values.entry === undefined ? {} : { entry: parsed.values.entry }),
    ...(parsed.values.name === undefined ? {} : { name: parsed.values.name }),
    ...(parsed.values.version === undefined ? {} : { version: parsed.values.version }),
    ...(parsed.values.integrity === undefined ? {} : { integrity: parsed.values.integrity }),
  })
  const written: string[] = []
  if (parsed.values.out !== undefined) {
    const lockfile = {
      format: 'chronolog-lock/v1' as const,
      packages: {
        [res.alias]: {
          pkgRef: res.pkgRef,
          ...(res.drvRef === undefined ? {} : { drvRef: res.drvRef }),
          runtime: res.manifest.runtime,
          builtins: res.manifest.builtins,
          dependencies: res.manifest.dependencies,
        },
      },
    }
    written.push(...(await writeBundleOutput(resolve(cwd, parsed.values.out), {
      imports: { [res.alias]: res.pkgRef },
      casNodes: res.casNodes,
      lockfile,
    })))
  }
  if (parsed.values.json) {
    out(`${JSON.stringify({
      alias: res.alias,
      pkgRef: res.pkgRef,
      drvRef: res.drvRef ?? null,
      sourceTreeRef: res.sourceTreeRef,
      builtins: res.manifest.builtins,
      casNodeCount: res.casNodes.length,
      written,
    }, null, 2)}\n`)
  } else {
    out(`Packed npm tarball ${res.alias} -> ${res.pkgRef} (sourceTree=${res.sourceTreeRef}, ${res.casNodes.length} CAS nodes)\n`)
    for (const file of written) out(`  wrote ${file}\n`)
  }
  return 0
}

async function inspectSqliteDevice(
  devicePath: string,
  logId?: string,
  opId?: string,
): Promise<Record<string, unknown>> {
  const nativeMod = await import('@chronolog/peer-session/native')
  const device = await nativeMod.openNativeDevice({ path: devicePath })
  try {
    const info: Record<string, unknown> = {
      kind: 'device',
      path: devicePath,
      publicKey: device.identity.publicKey,
    }
    if (logId !== undefined) {
      const session = await nativeMod.createApplicationSession({ device, logId })
      try {
        const view = await session.readView()
        try {
          info.logId = session.logId
          info.stateRoot = view.revision.stateRoot
          info.historyDigest = view.revision.historyDigest
          info.orderLength = view.revision.orderLength
          info.partitionRoots = session.partitionRoots()
        } finally {
          view.release()
        }
        if (opId !== undefined) {
          info.operation = await session.inspectOperation(opId)
        }
      } finally {
        await session.close()
      }
    }
    return info
  } finally {
    await device.close()
  }
}

async function cmdInspect(args: readonly string[], cwd: string, out: (s: string) => void): Promise<number> {
  const parsed = parseArgs({
    args: [...args],
    allowPositionals: true,
    options: {
      'log-id': { type: 'string' },
      op: { type: 'string' },
      json: { type: 'boolean', default: false },
    },
  })
  const target = parsed.positionals[0]
  if (target === undefined) throw new Error('INSPECT_FILE_REQUIRED')
  const fullPath = resolve(cwd, target)
  const rawBytes = new Uint8Array(await readFile(fullPath))

  let report: Record<string, unknown> | null = null

  // 1. SQLite device file detection
  if (rawBytes.byteLength >= 16 && new TextDecoder().decode(rawBytes.subarray(0, 16)) === SQLITE_HEADER) {
    report = await inspectSqliteDevice(fullPath, parsed.values['log-id'], parsed.values.op)
  }

  // 2. JSON lockfile / bundle detection
  if (report === null) {
    const text = new TextDecoder('utf-8', { fatal: false }).decode(rawBytes).trim()
    if (text.startsWith('{')) {
      try {
        const obj = JSON.parse(text) as Record<string, unknown>
        if (obj.format === 'chronolog-lock/v1') {
          const lock = parseLockfile(text)
          report = {
            kind: 'lockfile',
            format: lock.format,
            packageCount: Object.keys(lock.packages).length,
            packages: lock.packages,
          }
        } else if (obj.format === 'chronolog-bundle/v1') {
          const bundle = deserializePackedBundle(text)
          report = {
            kind: 'bundle',
            format: 'chronolog-bundle/v1',
            imports: bundle.imports,
            casNodeCount: bundle.casNodes.length,
            totalCasBytes: bundle.casNodes.reduce((sum, n) => sum + n.bytes.byteLength, 0),
            packages: bundle.lockfile.packages,
          }
        }
      } catch {
        // Fall through to binary inspection
      }
    }
  }

  // 3. Binary LogGenesis or SnapshotBundle detection
  if (report === null) {
    try {
      const genesis = decodeLogGenesis(rawBytes)
      report = {
        kind: 'genesis',
        logId: genesisLogId(genesis),
        privateLog: genesis.privateLog,
        topics: Object.keys(genesis.initialTopics),
      }
    } catch {
      if (parsed.values['log-id'] !== undefined) {
        try {
          const kernelMod = await import('@chronolog/peer-session/kernel')
          const header = await kernelMod.readSnapshotBundleHeader(rawBytes, parsed.values['log-id'])
          if (header !== null) {
            report = { kind: 'snapshot', header }
          }
        } catch {
          // Fall through to unrecognized format error
        }
      }
      if (report === null) {
        throw new Error(`INSPECT_UNRECOGNIZED_FORMAT:${fullPath} (for snapshot bundles, pass --log-id <hex>)`)
      }
    }
  }

  if (parsed.values.json) {
    out(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    out(`Kind: ${String(report.kind)}\n`)
    out(`${JSON.stringify(report, null, 2)}\n`)
  }
  return 0
}

/** Programmatic entry point for the `chronolog` CLI (used by both the binary and tests). */
export async function runCli(argv: readonly string[], io: CliIo = {}): Promise<number> {
  const cwd = io.cwd ?? process.cwd()
  const out = io.stdout ?? (text => { process.stdout.write(text) })
  const err = io.stderr ?? (text => { process.stderr.write(text) })

  const [cmd, ...rest] = argv
  if (cmd === undefined || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    out(HELP_TEXT)
    return 0
  }
  if (cmd === '--version' || cmd === '-v') {
    out(`${CHRONOLOG_VERSION}\n`)
    return 0
  }

  try {
    switch (cmd) {
      case 'init': return await cmdInit(rest, cwd, out)
      case 'pack': return await cmdPackOrCheck('pack', rest, cwd, out, err, io.signal)
      case 'check': return await cmdPackOrCheck('check', rest, cwd, out, err, io.signal)
      case 'verify': return await cmdVerify(rest, cwd, out)
      case 'plan-upgrade': return await cmdPlanUpgrade(rest, cwd, out)
      case 'pack-npm': return await cmdPackNpm(rest, cwd, out)
      case 'inspect': return await cmdInspect(rest, cwd, out)
      default:
        err(`Unknown command: ${cmd}\nRun "chronolog --help" for usage.\n`)
        return 1
    }
  } catch (error) {
    err(`${error instanceof Error ? error.message : String(error)}\n`)
    return 1
  }
}

function isMainEntry(): boolean {
  if (process.argv[1] === undefined) return false
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))
  }
}
if (isMainEntry()) {
  const code = await runCli(process.argv.slice(2))
  process.exitCode = code
}
