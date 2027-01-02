import { describe, expect, it } from 'vitest'
import { BuiltinRuntime, seedStandardModules, type BuiltinProvider } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { PrincipalId } from '@chronolog/canonical'
import type { BindRegister } from './authority-registers.js'
import { bindingProgramHash } from './named-bytes.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from './program-registry.js'
import { LogBuiltinHints } from './log-builtin-hints.js'
import type { BootResponse, LogSession } from './log-session.js'
import { SQLITE_PROVIDER_ID } from './builtin-providers.js'

const LOG = 'ab'.repeat(32)

function binding({ topic, ...b }: { readonly topic: string } & Omit<BindRegister, 'topics' | 'programHash' | 'exportName' | 'initialState' | 'builtins' | 'revision' | 'boundMs' | 'sinceMs' | 'interpreter' | 'interpreterRef' | 'owner' | 'made'> & Partial<BindRegister>): BindRegister {
  const full = { exportName: 'default', builtins: {}, initialState: null, revision: 0, boundMs: [0], sinceMs: 0, interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF, owner: 'acct:ann', made: { key: 'cd'.repeat(32) as PrincipalId, atMs: 0, by: [] }, ...b, topics: [topic] }
  return { ...full, programHash: bindingProgramHash(full) }
}

function fakeSqlite(): { provider: BuiltinProvider<'chronolog:sqlite'>; loads: () => number } {
  let loads = 0
  return { loads: () => loads, provider: { builtin: 'chronolog:sqlite', id: SQLITE_PROVIDER_ID, label: 'SQLite', load: async () => { loads++; return { builtinId: SQLITE_PROVIDER_ID } as never } } }
}

/**
 * What the hints read of a session: its bindings and content fetches. With `remote`,
 * a fetch copies the named nodes (alone, or with what they link) from it into `local`. `awaiting`:
 * the domains whose bindings wait for the checkpoint being installed.
 */
function stubSession(bindings: readonly BindRegister[], remote?: { from: ContentAddressedStore; into: ContentAddressedStore }, awaiting: ReadonlySet<string> = new Set()) {
  const code: { hash: string; links: boolean }[] = []
  const copy = async (hash: string, links: boolean): Promise<void> => {
    const node = await remote?.from.get(hash, 'any')
    if (node == null || remote === undefined) return
    remote.into.putSync(node.bytes, node.links, 'public')
    if (links) for (const link of node.links) await copy(link, true)
  }
  const session = {
    bindings: () => bindings,
    bindingsAwaitCheckpoint: (domain: string) => awaiting.has(domain),
    fetchContent: async (hashes: readonly string[], _limits?: unknown, progress?: { links?: false }) => {
      for (const hash of hashes) { code.push({ hash, links: progress?.links !== false }); await copy(hash, progress?.links !== false) }
      return 0
    },
  }
  return { session: session as unknown as LogSession, code }
}

const settle = () => new Promise(resolve => setTimeout(resolve, 5))
const now = (work: () => void): void => work()

async function hintsFor(options: {
  bindings: readonly BindRegister[]
  cas?: ContentAddressedStore
  store?: MemoryBytesStore
  saveData?: boolean
  prefetch?: readonly string[] | false
  clock?: () => number
  remote?: ContentAddressedStore
  /** Domains whose bindings wait for the checkpoint being installed. */
  awaiting?: ReadonlySet<string>
}) {
  const sqlite = fakeSqlite()
  const builtins = new BuiltinRuntime({ providers: [sqlite.provider], schedule: now, saveData: options.saveData ?? false })
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { session, code } = stubSession(options.bindings, options.remote === undefined ? undefined : { from: options.remote, into: cas }, options.awaiting)
  const hints = new LogBuiltinHints({
    logId: LOG, session, builtins, cas, store: options.store ?? new MemoryBytesStore(),
    now: options.clock ?? Date.now,
    ...(options.prefetch !== undefined ? { prefetch: options.prefetch } : {}),
  })
  await hints.open()
  await settle()
  return { hints, builtins, code, sqliteLoads: sqlite.loads }
}

describe('page-log builtin hints', () => {
  it('declared: a binding whose program imports SQL prefetches SQLite; others never load it', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const sql = binding({ topic: 'db', domain: 'app', module: imports['chronolog/sql']!, imports })
    const counter = binding({ topic: 'count', domain: 'app', module: imports['chronolog/crdt']!, exportName: 'pnCounter', imports })
    const plain = await hintsFor({ bindings: [counter], cas })
    expect(plain.sqliteLoads()).toBe(0)
    const declared = await hintsFor({ bindings: [counter, sql], cas })
    expect(declared.sqliteLoads()).toBe(1)
    expect(declared.builtins.state().find(s => s.builtin === 'chronolog:sqlite')).toMatchObject({ reason: 'declared', phase: 'ready' })
    // A binding that names its builtins and leaves SQLite out declares none
    const denied = await hintsFor({ bindings: [binding({ ...sql, topic: sql.topics[0]!, builtins: { 'chronolog:crypto': 'crypto@5' } })], cas })
    expect(denied.sqliteLoads()).toBe(0)
  })

  it('a binding whose domain waits for its checkpoint is read once it binds, from the bundle, not fetched before', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const sql = binding({ topic: 'db', domain: 'app', module: imports['chronolog/sql']!, imports })
    const awaiting = new Set(['app'])
    const waiting = await hintsFor({ bindings: [sql], cas, awaiting })
    expect(waiting.sqliteLoads()).toBe(0)
    expect(waiting.code).toEqual([])
    // The checkpoint is installed and the domain binds: the session calls onBindings again
    awaiting.clear()
    waiting.hints.bindingsChanged()
    await settle()
    // Read from the store the bundle filled: nothing fetched, before or after
    expect(waiting.sqliteLoads()).toBe(1)
    expect(waiting.code).toEqual([])
  })

  it('declared: the scan fetches only the modules the program imports, each alone, never the rest of its import map', async () => {
    const remote = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(remote)
    const sql = binding({ topic: 'db', domain: 'app', module: imports['chronolog/sql']!, imports })
    const { code, sqliteLoads } = await hintsFor({ bindings: [sql], remote })
    expect(sqliteLoads()).toBe(1)
    expect(code.length).toBeGreaterThan(0)
    expect(code.every(c => !c.links)).toBe(true)
    expect(code[0]!.hash).toBe(imports['chronolog/sql']!.slice('cas:sha256-'.length))
    // The map names every standard module; the program imports few of them
    expect(code.length).toBeLessThan(Object.keys(imports).length)
    expect(code.map(c => c.hash)).not.toContain(imports['chronolog/crdt']!.slice('cas:sha256-'.length))
  })

  it('explicit and the service: the option and the boot answer prefetch code; save-data and prefetch: false prefetch nothing', async () => {
    const explicit = await hintsFor({ bindings: [], prefetch: ['chronolog:sqlite'] })
    expect(explicit.builtins.state().find(s => s.builtin === 'chronolog:sqlite')).toMatchObject({ reason: 'explicit', phase: 'ready' })
    const served = await hintsFor({ bindings: [] })
    served.hints.bootAnswer({ deltaEntries: {}, prefetch: ['chronolog:sqlite'] } as unknown as BootResponse)
    await settle()
    expect(served.sqliteLoads()).toBe(1)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const sql = binding({ topic: 'db', domain: 'app', module: imports['chronolog/sql']!, imports })
    for (const off of [{ saveData: true }, { prefetch: false as const }]) {
      const quiet = await hintsFor({ bindings: [sql], cas, prefetch: ['chronolog:sqlite'], ...off })
      quiet.hints.bootAnswer({ deltaEntries: {}, prefetch: ['chronolog:sqlite'] } as unknown as BootResponse)
      await settle()
      expect(quiet.sqliteLoads()).toBe(0)
      expect(quiet.code).toEqual([])
    }
  })
})
