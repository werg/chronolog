import { watch, type FSWatcher } from 'node:fs'
import { mkdir, open, readFile, stat, writeFile } from 'node:fs/promises'
import { basename, dirname, extname, join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'
import type { BindRegister } from '@chronolog/peer-session'
import { parseChronologGitUrl, parseGitRemotePushOptions, planGitMirror } from './git-remote-chronolog.js'
import { parseReleaseChannelEntry, verifyOuterShellArtifact } from './release-channel-client.js'
import { verifyUpdatePushBundle, type VerifiedUpdatePush } from './update-push.js'
import { buildAgenticUpgradePlan } from './agentic-upgrade.js'
import { CHRONOLOG_VERSION } from '@chronolog/protocol'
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
      chronolog.config.json, and tests for the application or its Worker mirror.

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
                         [--config chronolog.config.json] [--include-std] [--json]
      Compare a log's current topic bindings with packed imports, reporting
      changed pins and affected topics for review.

  chronolog pack-npm <tarball.tgz> [--entry <path>] [--name <pkg>]
                     [--version <ver>] [--integrity <sri>]
                     [--out <bundle.mjs|bundle.json>] [--json]
      Ingest an npm or JSR tarball into CAS and pack it as a deterministic
      chronolog-pkg/v1 module.

  chronolog inspect <file> [--log-id <hex>] [--op <opId>] [--json]
      Inspect a lockfile, bundle, encoded log genesis, or local SQLite log store.

  chronolog release verify-shell --file <path> --entry <entry.json>
  chronolog release verify-push --bundle <bundle.cbor> --channel-log-id <64-hex> [--stream <stream>] [--last-seq <n>]
  chronolog release plan-push --bundle <bundle.cbor> [--bundle ...] --channel-log-id <64-hex> [--installed <state.json>] [--allow-auto-apply]
  chronolog release push-options <opt...>
      Verify an outer-shell archive or proof-carrying UpdatePushBundle(s) against a pinned
      Release Channel genesis logId, emit an agentic upgrade plan, and parse push options.

  chronolog git-remote parse-url <chronolog://...>
  chronolog git-remote mirror-plan <canonical-refs.json> <mirror-refs.json> [--prune]
      Parse Chronolog-as-Git remote URLs and plan lossless Git mirror updates.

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
 * Serves /cas/:hash (with ETag, Range, and ?subgraph=1) and sandboxed
 * /trees/:treeHash/*path with zero Node dependencies.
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

  const sql = template === 'sql'
  const isPrivate = template === 'private'
  const command = sql ? 'add' : 'increment'
  const query = sql ? 'list' : 'summary'
  const args = sql ? "{ id: '1', title: 'Ship the app' }" : '{ delta: 3 }'
  const appSource = `import {
  bindApplicationSession, createLog, createLogIdentity, defineApplication,
  LogApplicationSession, LogService, MemoryBytesStore,${isPrivate ? ' bytesToHex, generateEpochKey, groupEpoch,' : ''}
} from '@chronolog/peer-session'
import { seedStandardModules } from '@chronolog/peer-session/kernel'
import { bundle } from './generated/reducers.bundle.mjs'

const input = ${sql ? `{
  type: 'object',
  properties: { id: { type: 'string', minLength: 1 }, title: { type: 'string', minLength: 1 } },
  required: ['id', 'title'],
}` : `{
  type: 'object',
  properties: { delta: { type: 'integer', minimum: 1 } },
  required: ['delta'],
}`}
const definition = defineApplication({
  id: 'app', version: '1',
  commands: {
    ${command}: { topic: 'app', command: '${command}', description: '${sql ? 'Add an item' : 'Increase the count'}', input },
    ${sql ? "toggle: { topic: 'app', command: 'toggle', description: 'Toggle an item', input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } }," : "decrement: { topic: 'app', command: 'decrement', description: 'Decrease the count', input },"}
  },
  queries: {
    ${query}: { topic: 'app', query: '${query}', description: '${sql ? 'List items' : 'Read the counter'}', input: { type: 'object', properties: {} } },
  },
})

export async function createApp() {
  const host = new LogService()
  const identity = createLogIdentity()
${isPrivate ? `  const group = bytesToHex(crypto.getRandomValues(new Uint8Array(32)))
  const key = generateEpochKey()
` : ''}  const genesis = await createLog(host, {
    creator: identity,
${isPrivate ? "    settings: { '/': { readers: { group } } },\n    initialGroups: [groupEpoch(group, key)],\n" : ''}  })
  const session = await LogApplicationSession.open({ host, genesis, identity, store: new MemoryBytesStore() })
  try {
${isPrivate ? '    session.session.setGroupKey(group, key)\n' : ''}    await session.sync()
    await session.cas.putManyVerified(bundle.casNodes)
    const imports = { ...await seedStandardModules(session.cas), ...bundle.imports }
    await session.bindTopic({ topic: 'app', module: imports['app/main'], imports })
    return bindApplicationSession(session, definition)
  } catch (error) {
    await session.close()
    throw error
  }
}
`
  const indexSource = `import { createApp } from './app.mjs'

const app = await createApp()
try {
  const operation = await app.command('${command}', ${args})
  const result = await operation.materialized()
  if (result.outcome === 'rejected') throw new Error(result.rejectionCode)
  const { value } = await app.query('${query}', {})
  console.log('${sql ? 'Items' : 'Summary'}', value)
} finally {
  await app.close()
}
`
  const testSource = `import assert from 'node:assert/strict'
import test from 'node:test'
import { createApp } from '../src/app.mjs'

test('the packed app handles commands offline and retries only once', async () => {
  const app = await createApp()
  try {
    app.setOnline(false)
    const submit = () => app.command('${command}', ${args}, { operationId: 'first' })
    const operation = await submit()
    assert.equal((await operation.materialized()).outcome, 'accepted')
    assert.equal((await submit()).id, operation.id)
${sql ? `    const toggle = await app.command('toggle', { id: '1' })
    assert.equal((await toggle.materialized()).outcome, 'accepted')
    const { value } = await app.query('list', {})
    assert.equal(value.length, 1)
    assert.equal(value[0].done, 1)` : `    const tooMuch = await app.command('decrement', { delta: 4 })
    const refused = await tooMuch.materialized()
    assert.equal(refused.outcome, 'rejected')
    assert.equal(refused.rejectionCode, 'underflow: Counter cannot go below zero')
    const { value } = await app.query('summary', {})
    assert.equal(value.count, 3)`}
  } finally {
    await app.close()
  }
})
`

  return {
    'package.json': `${JSON.stringify(pkgJson, null, 2)}\n`,
    'tsconfig.json': `${JSON.stringify(tsconfig, null, 2)}\n`,
    'chronolog.config.json': `${JSON.stringify(config, null, 2)}\n`,
    'src/reducers/main.ts': reducerSource,
    'src/app.mjs': appSource,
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
  // Check every target before writing anything: a collision must never leave a half-written scaffold.
  if (!parsed.values.force) {
    const existing: string[] = []
    for (const rel of Object.keys(files)) {
      if (await fileExists(join(targetDir, rel))) existing.push(rel)
    }
    if (existing.length > 0) {
      throw new Error(`INIT_FILE_EXISTS:${existing.join(',')} (pass --force to overwrite)`)
    }
  }
  await mkdir(targetDir, { recursive: true })
  const written: string[] = []
  for (const [rel, content] of Object.entries(files)) {
    const dest = join(targetDir, rel)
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
      'include-std': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
  })
  if (parsed.values.current === undefined) {
    throw new Error('PLAN_UPGRADE_CURRENT_REQUIRED: pass --current <reducers-state.json>')
  }
  // Accept an exported session.bindings() array or a single binding's import map.
  type Binding = Pick<BindRegister, 'topics' | 'module' | 'imports'>
  const current = JSON.parse(await readFile(resolve(cwd, parsed.values.current), 'utf8')) as Binding[] | Pick<Binding, 'imports'>
  const bindings = Array.isArray(current) ? current : []
  const maps = Array.isArray(current) ? bindings.map(binding => binding.imports) : [current.imports]
  if (maps.some(map => !map || typeof map !== 'object' || Array.isArray(map))) throw new Error('PLAN_UPGRADE_INVALID_IMPORTS')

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

  const wanted = new Map<string, string>()
  if (parsed.values['include-std']) {
    const { STANDARD_MODULE_IMPORTS } = await import('@chronolog/peer-session')
    for (const map of maps) for (const alias of Object.keys(map)) {
      if (Object.hasOwn(STANDARD_MODULE_IMPORTS, alias)) wanted.set(alias, STANDARD_MODULE_IMPORTS[alias]!)
    }
  }
  for (const [alias, ref] of Object.entries(bundle?.imports ?? {})) wanted.set(alias, ref)
  const changedImports = [...wanted.keys()].filter(alias => {
    const existing = maps.filter(map => Object.hasOwn(map, alias))
    return !existing.length || existing.some(map => map[alias] !== wanted.get(alias))
  }).sort()
  const changedTopics: string[] = []
  for (const binding of bindings) {
    if (changedImports.some(alias => Object.hasOwn(binding.imports, alias) && binding.imports[alias] !== wanted.get(alias))) changedTopics.push(...binding.topics)
  }
  const report = {
    upToDate: changedImports.length === 0, changedImports, changedTopics,
    casNodeCount: bundle?.casNodes.length ?? 0,
    pins: Object.fromEntries(changedImports.map(alias => [alias, wanted.get(alias)])),
  }
  if (parsed.values.json) {
    out(`${JSON.stringify(report, null, 2)}\n`)
  } else if (report.upToDate) {
    out('Log reducers are already up to date.\n')
  } else {
    out(`Upgrade plan (${report.casNodeCount} CAS nodes)\n`)
    for (const alias of changedImports) out(`  ${alias} -> ${wanted.get(alias)}\n`)
    if (changedTopics.length) out(`  affected topics: ${changedTopics.join(', ')}\n`)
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
  const { NativeBytesStore } = await import('@chronolog/peer-session/native')
  const { domainsOf, LogSessionStore, isGenesisOf } = await import('@chronolog/peer-session')
  const store = await NativeBytesStore.open(devicePath)
  try {
    if (logId === undefined) {
      if (opId !== undefined) throw new Error('INSPECT_LOG_ID_REQUIRED: pass --log-id with --op')
      const logs: string[] = []
      for await (const { key } of store.iteratePrefix('ls/')) {
        const match = /^ls\/([0-9a-f]{64})\/g$/u.exec(key)
        if (match) logs.push(match[1]!)
      }
      return { kind: 'device', path: devicePath, logs }
    }
    const state = await new LogSessionStore(store, logId).load(() => undefined)
    if (state === null) throw new Error(`INSPECT_LOG_NOT_FOUND:${logId}`)
    const genesis = state.genesis
    if (!isGenesisOf(genesis, logId)) throw new Error('INSPECT_GENESIS_MISMATCH')
    const domains = domainsOf(genesis).records.map(({ domain }) => ({
      domain, facts: new Set(state.domains.get(domain)?.entries.map(row => row.id)).size, checkpoint: state.checkpointBases.has(domain),
    }))
    const info: Record<string, unknown> = { kind: 'device', path: devicePath, logId, domains, pending: state.outbox.length }
    if (opId !== undefined) {
      for (const [domain, { entries }] of state.domains) {
        const row = entries.find(row => row.id === opId)
        if (row === undefined) continue
        info.operation = { opId, domain, authorTimeMs: row.at, pending: state.outbox.some(entry => entry.factId === opId) }
        break
      }
      if (!info.operation) throw new Error(`INSPECT_FACT_NOT_FOUND:${opId}`)
    }
    return info
  } finally {
    await store.close()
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
  // Read only the header of a potentially large SQLite file before opening the log store.
  const file = await open(fullPath, 'r')
  const header = new Uint8Array(SQLITE_HEADER.length)
  try {
    await file.read(header, 0, header.length, 0)
  } finally {
    await file.close()
  }
  const sqlite = new TextDecoder().decode(header) === SQLITE_HEADER
  let report: Record<string, unknown> | null = sqlite
    ? await inspectSqliteDevice(fullPath, parsed.values['log-id'], parsed.values.op)
    : null
  const rawBytes = sqlite ? new Uint8Array() : await readFile(fullPath)

  // JSON lockfile / bundle detection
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

  if (report === null) {
    const { readGenesis } = await import('@chronolog/peer-session')
    try {
      const genesis = readGenesis(rawBytes)
      report = { kind: 'genesis', logId: genesis.logId, settings: genesis.settings }
    } catch {
      throw new Error(`INSPECT_UNRECOGNIZED_FORMAT:${fullPath}`)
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
async function cmdRelease(
  args: readonly string[],
  cwd: string,
  out: (text: string) => void,
  err: (text: string) => void,
): Promise<number> {
  const [sub, ...rest] = args
  if (!sub || sub === '--help' || sub === '-h') {
    out(
      'Usage: chronolog release <subcommand>\n'
      + '  verify-shell --file <path> --entry <json-path>                   Verify outer-shell archive against a release entry\n'
      + '  verify-push --bundle <cbor> --channel-log-id <hex> [--stream s]  Verify a proof-carrying UpdatePushBundle\n'
      + '  plan-push --bundle <cbor> --channel-log-id <hex> [--installed f] Verify push bundle(s) and emit an agentic upgrade plan\n'
      + '  push-options <opt...>                                            Parse git push -o options for channel staging\n',
    )
    return 0
  }
  if (sub === 'verify-push') {
    const parsed = parseArgs({
      args: [...rest],
      allowPositionals: false,
      options: {
        bundle: { type: 'string' },
        'channel-log-id': { type: 'string' },
        stream: { type: 'string' },
        'last-seq': { type: 'string' },
        'allow-expired': { type: 'boolean', default: false },
      },
    })
    if (!parsed.values.bundle || !parsed.values['channel-log-id']) {
      err('Usage: chronolog release verify-push --bundle <bundle.cbor> --channel-log-id <64-hex> [--stream <stream>] [--last-seq <n>]\n')
      return 1
    }
    const bytes = await readFile(resolve(cwd, parsed.values.bundle))
    const lastSeenSeq = parsed.values['last-seq'] !== undefined ? Number(parsed.values['last-seq']) : undefined
    if (lastSeenSeq !== undefined && !Number.isSafeInteger(lastSeenSeq)) {
      err('--last-seq takes a whole number\n')
      return 1
    }
    const checked = await verifyUpdatePushBundle(bytes, {
      channelLogId: parsed.values['channel-log-id'],
      ...(parsed.values.stream !== undefined ? { allowedStreams: [parsed.values.stream] } : {}),
      ...(lastSeenSeq !== undefined ? { lastSeenSeq } : {}),
      allowExpired: parsed.values['allow-expired'],
    })
    if (checked.ok) {
      const { bundle: _, casNodes, ...summary } = checked.verified
      out(JSON.stringify({ ok: true, ...summary, casNodeCount: casNodes.length }, null, 2) + '\n')
      return 0
    }
    out(JSON.stringify(checked, null, 2) + '\n')
    return 1
  }
  if (sub === 'plan-push') {
    const parsed = parseArgs({
      args: [...rest],
      allowPositionals: false,
      options: {
        bundle: { type: 'string', multiple: true },
        'channel-log-id': { type: 'string' },
        stream: { type: 'string' },
        installed: { type: 'string' },
        'allow-auto-apply': { type: 'boolean', default: false },
        'allow-expired': { type: 'boolean', default: false },
      },
    })
    const bundles = parsed.values.bundle ?? []
    if (bundles.length === 0 || !parsed.values['channel-log-id']) {
      err('Usage: chronolog release plan-push --bundle <bundle.cbor> [--bundle ...] --channel-log-id <64-hex> [--stream <stream>] [--installed <state.json>] [--allow-auto-apply]\n')
      return 1
    }
    const verifiedUpdates: VerifiedUpdatePush[] = []
    for (const bundlePath of bundles) {
      const bytes = await readFile(resolve(cwd, bundlePath))
      const checked = await verifyUpdatePushBundle(bytes, {
        channelLogId: parsed.values['channel-log-id'],
        ...(parsed.values.stream !== undefined ? { allowedStreams: [parsed.values.stream] } : {}),
        allowExpired: parsed.values['allow-expired'],
      })
      if (!checked.ok) {
        out(JSON.stringify({ ...checked, bundle: bundlePath }, null, 2) + '\n')
        return 1
      }
      verifiedUpdates.push(checked.verified)
    }
    let installedVersions: Record<string, string> | undefined
    let installedHashes: Record<string, string> | undefined
    let activeSeqs: Record<string, number> | undefined
    let schemaVersions: Record<string, string> | undefined
    let shellProduct: string | undefined
    let shellPlatform: string | undefined
    let installedShellVersion: string | undefined
    if (parsed.values.installed !== undefined) {
      const rawInstalled: unknown = JSON.parse(await readFile(resolve(cwd, parsed.values.installed), 'utf8'))
      if (rawInstalled === null || typeof rawInstalled !== 'object' || Array.isArray(rawInstalled)) {
        err('Invalid --installed JSON: expected an object\n')
        return 1
      }
      const inst = rawInstalled as Record<string, unknown>
      if (inst['versions'] !== undefined && typeof inst['versions'] === 'object' && inst['versions'] !== null) {
        installedVersions = inst['versions'] as Record<string, string>
      }
      if (inst['hashes'] !== undefined && typeof inst['hashes'] === 'object' && inst['hashes'] !== null) {
        installedHashes = inst['hashes'] as Record<string, string>
      }
      if (inst['seqs'] !== undefined && typeof inst['seqs'] === 'object' && inst['seqs'] !== null) {
        activeSeqs = inst['seqs'] as Record<string, number>
      }
      if (inst['schemaVersions'] !== undefined && typeof inst['schemaVersions'] === 'object' && inst['schemaVersions'] !== null) {
        schemaVersions = inst['schemaVersions'] as Record<string, string>
      }
      if (typeof inst['shellProduct'] === 'string') shellProduct = inst['shellProduct']
      if (typeof inst['shellPlatform'] === 'string') shellPlatform = inst['shellPlatform']
      if (typeof inst['installedShellVersion'] === 'string') installedShellVersion = inst['installedShellVersion']
    }
    const streams = new Set(verifiedUpdates.map(v => v.stream))
    if (streams.size > 1) {
      err(`The bundles are of several streams (${[...streams].join(', ')}): a plan is for one, so name it with --stream\n`)
      return 1
    }
    const plan = buildAgenticUpgradePlan({
      verifiedUpdates,
      channelLogId: parsed.values['channel-log-id'],
      stream: verifiedUpdates[0]!.stream,
      ...(installedVersions !== undefined ? { installedVersions } : {}),
      ...(installedHashes !== undefined ? { installedHashes } : {}),
      ...(activeSeqs !== undefined ? { activeSeqs } : {}),
      ...(schemaVersions !== undefined ? { schemaVersions } : {}),
      ...(shellProduct !== undefined ? { shellProduct } : {}),
      ...(shellPlatform !== undefined ? { shellPlatform } : {}),
      ...(installedShellVersion !== undefined ? { installedShellVersion } : {}),
      policy: { allowAutoApply: parsed.values['allow-auto-apply'] },
    })
    out(JSON.stringify({
      ok: true,
      plan: {
        generatedAtMs: plan.generatedAtMs,
        channelLogId: plan.channelLogId,
        stream: plan.stream,
        summary: plan.summary,
        notifications: plan.notifications,
        shellUpdate: plan.shellUpdate,
        nextActions: plan.nextActions,
      },
    }, null, 2) + '\n')
    return plan.summary.haltedYanked > 0 ? 2 : 0
  }
  if (sub === 'verify-shell') {
    const fileIdx = rest.indexOf('--file')
    const entryIdx = rest.indexOf('--entry')
    if (fileIdx < 0 || entryIdx < 0 || !rest[fileIdx + 1] || !rest[entryIdx + 1]) {
      err('Usage: chronolog release verify-shell --file <path> --entry <entry.json>\n')
      return 1
    }
    const bytes = await readFile(resolve(cwd, rest[fileIdx + 1]!))
    const entry = parseReleaseChannelEntry(await readFile(resolve(cwd, rest[entryIdx + 1]!)))
    if (entry === null) {
      err('Invalid release channel entry\n')
      return 1
    }
    const checked = verifyOuterShellArtifact(bytes, entry)
    out(JSON.stringify(checked, null, 2) + '\n')
    return checked.ok ? 0 : 1
  }
  if (sub === 'push-options') {
    const parsed = parseGitRemotePushOptions(rest)
    out(JSON.stringify({ ...parsed, forceWithLease: Object.fromEntries(parsed.forceWithLease) }, null, 2) + '\n')
    return 0
  }
  err(`Unknown release subcommand: ${sub}\n`)
  return 1
}

/** A `{ ref: sha }` JSON object read from a file (`git-remote mirror-plan`). */
async function readRefMap(path: string): Promise<Record<string, string>> {
  const parsed: unknown = JSON.parse(await readFile(path, 'utf8'))
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed) ||
      Object.values(parsed).some(sha => typeof sha !== 'string')) {
    throw new Error(`GIT_REMOTE_REFS_INVALID: ${path} must hold a JSON object of ref -> sha`)
  }
  return parsed as Record<string, string>
}

async function cmdGitRemote(
  args: readonly string[],
  cwd: string,
  out: (text: string) => void,
  err: (text: string) => void,
): Promise<number> {
  const [sub, ...rest] = args
  if (sub === 'parse-url' && rest[0]) {
    out(JSON.stringify(parseChronologGitUrl(rest[0]), null, 2) + '\n')
    return 0
  }
  // The two ref files, as the help names them; --prune may come anywhere
  const files = rest.filter(arg => arg !== '--prune')
  if (sub === 'mirror-plan' && files.length === 2) {
    const canonical = await readRefMap(resolve(cwd, files[0]!))
    const mirror = await readRefMap(resolve(cwd, files[1]!))
    out(JSON.stringify(planGitMirror(canonical, mirror, { prune: rest.includes('--prune') }), null, 2) + '\n')
    return 0
  }
  err('Usage: chronolog git-remote <parse-url <url> | mirror-plan <canonical-refs.json> <mirror-refs.json> [--prune]>\n')
  return 1
}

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
      case 'release': return await cmdRelease(rest, cwd, out, err)
      case 'git-remote': return await cmdGitRemote(rest, cwd, out, err)
      default:
        err(`Unknown command: ${cmd}\nRun "chronolog --help" for usage.\n`)
        return 1
    }
  } catch (error) {
    err(`${error instanceof Error ? error.message : String(error)}\n`)
    return 1
  }
}
