import { describe, expect, it } from 'vitest'
import { BuiltinRuntime, seedStandardModules, type BuiltinProvider } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { BindRegister } from './datalog-authority.js'
import { bindingProgramHash } from './named-bytes.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from './program-registry.js'
import { LogBuiltinHints, RECENT_USE_MS } from './log-builtin-hints.js'
import type { BootResponse, LogSession } from './log-session.js'
import { machineProvider } from './machine-provider.js'
import { SQLITE_PROVIDER_ID } from './builtin-providers.js'
import { written } from './entries.fixture.js'
import { createLogIdentity } from './log-session.js'

const LOG = 'ab'.repeat(32)
const hex = (n: number) => n.toString(16).padStart(2, '0').repeat(32)
// Hints classify metadata only; execution validates the descriptor's full profile later.
const MACHINE_DESCRIPTOR = new TextEncoder().encode(JSON.stringify({ format: 'chronolog-machine-descriptor/v1', profile: 'riscv-linux-v1' }))
const descriptorCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const DESCRIPTOR = descriptorCas.putSync(MACHINE_DESCRIPTOR, [], 'public')
const IMAGE = hex(2), RAM_S1 = hex(3), RAM_S2 = hex(4)

function binding({ topic, ...b }: { readonly topic: string } & Omit<BindRegister, 'topics' | 'programHash' | 'exportName' | 'initialState' | 'builtins' | 'revision' | 'boundMs' | 'sinceMs' | 'interpreter' | 'interpreterRef'> & Partial<BindRegister>): BindRegister {
  const full = { exportName: 'default', builtins: {}, initialState: null, revision: 0, boundMs: [0], sinceMs: 0, interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF, ...b, topics: [topic] }
  return { ...full, programHash: bindingProgramHash(full) }
}

function fakeSqlite(): { provider: BuiltinProvider<'chronolog:sqlite'>; loads: () => number } {
  let loads = 0
  return { loads: () => loads, provider: { builtin: 'chronolog:sqlite', id: SQLITE_PROVIDER_ID, label: 'SQLite', load: async () => { loads++; return { builtinId: SQLITE_PROVIDER_ID } as never } } }
}

/**
 * What the hints read of a session: its bindings, topic states, and content fetches. With `remote`,
 * a fetch copies the named nodes (alone, or with what they link) from it into `local`. `awaiting`:
 * the domains whose bindings wait for the checkpoint being installed.
 */
function stubSession(bindings: readonly BindRegister[], states: Readonly<Record<string, unknown>> = {}, remote?: { from: ContentAddressedStore; into: ContentAddressedStore }, awaiting: ReadonlySet<string> = new Set()) {
  const fetched: { hashes: readonly string[]; links: boolean }[] = []
  const acting = new Set<string>()
  const code: { hash: string; links: boolean }[] = [], asks: number[] = []
  const copy = async (hash: string, links: boolean): Promise<void> => {
    const node = await remote?.from.get(hash, 'any')
    if (node == null || remote === undefined) return
    remote.into.putSync(node.bytes, node.links, 'public')
    if (links) for (const link of node.links) await copy(link, true)
  }
  const session = {
    bindings: () => bindings,
    bindingsAwaitCheckpoint: (domain: string) => awaiting.has(domain),
    demand: { actsOn: (_domain: string, topics: readonly string[]) => topics.some(t => acting.has(t)) },
    getEngine: () => ({ getTopicState: (topic: string) => states[topic] ?? null }),
    fetchContent: async (hashes: readonly string[], _limits?: unknown, progress?: { onBytes?: (n: number) => void; links?: false }) => {
      // A program's own code (read to see what it imports) is not a prefetch
      if (progress?.onBytes === undefined) {
        asks.push(hashes.length)
        for (const hash of hashes) { code.push({ hash, links: progress?.links !== false }); await copy(hash, progress?.links !== false) }
        return 0
      }
      fetched.push({ hashes, links: progress.links !== false })
      progress?.onBytes?.(1000)
      return hashes.length
    },
  }
  return { session: session as unknown as LogSession, fetched, code, asks, acting }
}

const settle = () => new Promise(resolve => setTimeout(resolve, 5))
const now = (work: () => void): void => work()

async function hintsFor(options: {
  bindings: readonly BindRegister[]
  states?: Readonly<Record<string, unknown>>
  cas?: ContentAddressedStore
  store?: MemoryBytesStore
  policy?: 'execute' | 'trust' | 'claims-only'
  attest?: boolean
  saveData?: boolean
  prefetch?: readonly string[] | false
  clock?: () => number
  remote?: ContentAddressedStore
  /** Domains whose bindings wait for the checkpoint being installed. */
  awaiting?: ReadonlySet<string>
}) {
  const sqlite = fakeSqlite()
  const builtins = new BuiltinRuntime({ providers: [sqlite.provider, machineProvider()], schedule: now, saveData: options.saveData ?? false })
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { session, fetched, code, asks, acting } = stubSession(options.bindings, options.states, options.remote === undefined ? undefined : { from: options.remote, into: cas }, options.awaiting)
  cas.putSync(MACHINE_DESCRIPTOR, [], 'public')
  const policy = options.policy === undefined || options.policy === 'execute' ? { mode: 'execute' as const } : { mode: options.policy, trustedSigners: new Set<string>(), threshold: 1 }
  const hints = new LogBuiltinHints({
    logId: LOG, session, builtins, cas, store: options.store ?? new MemoryBytesStore(),
    derive: { policy, ...(options.attest === true ? { attest: 'all' as const } : {}) }, now: options.clock ?? Date.now,
    ...(options.prefetch !== undefined ? { prefetch: options.prefetch } : {}),
  })
  await hints.open()
  await settle()
  return { hints, builtins, fetched, code, asks, acting, sqliteLoads: sqlite.loads }
}

const vmBinding = binding({ topic: 'vm', domain: 'app', module: `cas:sha256-${hex(9)}`, imports: {}, config: { derive: { descriptors: [`cas:sha256-${DESCRIPTOR}`] } } })
const vmState = {
  image: { root: `cas:sha256-${IMAGE}` },
  sessions: { s1: { machine: { checkpointRoot: `cas:sha256-${hex(6)}`, ramRoot: RAM_S1 } }, s2: { machine: { ramRoot: RAM_S2 } } },
}
const fetchedRoots = (fetched: readonly { hashes: readonly string[] }[]) => fetched.flatMap(f => f.hashes)

function tail(topic: string): BootResponse {
  return { deltaEntries: { app: [written(createLogIdentity(), { logId: 'ab'.repeat(32), domain: 'app', at: 1, commands: [{ topic, command: 'run', input: {} }] })] } } as unknown as BootResponse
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
    expect(declared.builtins.state().find(s => s.key === 'chronolog:sqlite')).toMatchObject({ reason: 'declared', phase: 'ready' })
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
    expect(explicit.builtins.state().find(s => s.key === 'chronolog:sqlite')).toMatchObject({ reason: 'explicit', phase: 'ready' })
    const served = await hintsFor({ bindings: [] })
    served.hints.bootAnswer({ deltaEntries: {}, prefetch: ['chronolog:sqlite'] } as unknown as BootResponse)
    await settle()
    expect(served.sqliteLoads()).toBe(1)
    for (const off of [{ saveData: true }, { prefetch: false as const }]) {
      const quiet = await hintsFor({ bindings: [vmBinding], states: { vm: vmState }, prefetch: ['chronolog:sqlite'], ...off })
      quiet.hints.bootAnswer({ ...tail('vm'), prefetch: ['chronolog:sqlite'] })
      quiet.hints.authored([{ topic: 'vm', input: { session: 's1' } }])
      quiet.hints.afterSync()
      await settle()
      expect(quiet.sqliteLoads()).toBe(0)
      expect(quiet.fetched).toEqual([])
    }
  })

  it('a bound but idle vm topic fetches its descriptor (code), never its images', async () => {
    const { hints, fetched } = await hintsFor({ bindings: [vmBinding], states: { vm: vmState } })
    hints.afterSync()
    await settle()
    expect(fetchedRoots(fetched)).toEqual([DESCRIPTOR])
  })

  it('twenty descriptors are one request, and one that nobody has hides none of the others', async () => {
    const remote = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const machines = Array.from({ length: 20 }, (_, i) => remote.putSync(new TextEncoder().encode(JSON.stringify({ format: 'chronolog-machine-descriptor/v1', profile: 'riscv-linux-v1', i })), [], 'public'))
    const descriptors = [...machines, hex(7)].map(hash => `cas:sha256-${hash}`)
    const { hints, fetched, asks } = await hintsFor({ remote, bindings: [binding({ topic: 'vm', domain: 'app', module: `cas:sha256-${hex(9)}`, imports: {}, config: { derive: { descriptors } } })] })
    hints.afterSync()
    await settle()
    expect(asks[0]).toBe(21)
    expect(asks.filter(count => count === 1).length).toBeLessThanOrEqual(1)
    expect(fetchedRoots(fetched)).toEqual(machines)
  })

  it('a run in the boot tail fetches the images when this device executes, not under trust even when it attests', async () => {
    for (const [options, expected] of [[{}, [DESCRIPTOR, IMAGE]], [{ policy: 'trust' as const, attest: true }, []], [{ policy: 'trust' as const }, []]] as const) {
      const { hints, fetched } = await hintsFor({ bindings: [vmBinding], states: { vm: vmState }, ...options })
      hints.bootAnswer(tail('vm'))
      hints.afterSync()
      await settle()
      expect(fetchedRoots(fetched)).toEqual(expected)
    }
  })

  it('a topic the user acts on fetches its images under trust; one merely bound does not', async () => {
    const { hints, fetched, acting } = await hintsFor({ bindings: [vmBinding], states: { vm: vmState }, policy: 'trust' })
    hints.afterSync()
    await settle()
    expect(fetchedRoots(fetched)).toEqual([])
    acting.add('vm')
    hints.afterSync()
    await settle()
    expect(fetchedRoots(fetched)).toContain(IMAGE)
  })

  it('this device\'s recent runs fetch the image and the sessions it ran, remembered across reopen for 14 days', async () => {
    const store = new MemoryBytesStore()
    let t = 1_000_000
    const first = await hintsFor({ bindings: [vmBinding], states: { vm: vmState }, policy: 'trust', store, clock: () => t })
    first.hints.authored([{ topic: 'vm', input: { session: 's1' } }])
    first.hints.afterSync()
    await settle()
    const roots = fetchedRoots(first.fetched)
    expect(roots).toEqual(expect.arrayContaining([IMAGE, RAM_S1, hex(6)]))
    expect(roots).not.toContain(RAM_S2)
    // Reopened later: the memory holds, until the window passes
    t += RECENT_USE_MS - 1
    const again = await hintsFor({ bindings: [vmBinding], states: { vm: vmState }, policy: 'trust', store, clock: () => t })
    again.hints.afterSync()
    await settle()
    expect(fetchedRoots(again.fetched)).toContain(RAM_S1)
    t += 2
    const later = await hintsFor({ bindings: [vmBinding], states: { vm: vmState }, policy: 'trust', store, clock: () => t })
    later.hints.afterSync()
    await settle()
    // Neither the emulator nor images: a trusting replica takes others' claims
    expect(fetchedRoots(later.fetched)).toEqual([])
  })
})
