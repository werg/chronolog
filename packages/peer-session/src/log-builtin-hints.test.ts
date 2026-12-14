import { describe, expect, it } from 'vitest'
import { BuiltinRuntime, seedStandardModules, type BuiltinProvider } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { bindingProgramHash, type BindRegister } from './datalog-authority.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from './program-registry.js'
import { LogBuiltinHints, RECENT_USE_MS } from './log-builtin-hints.js'
import type { BootResponse, LogSession } from './log-session.js'
import { machineProvider } from './machine-provider.js'
import { SQLITE_PROVIDER_ID } from './builtin-providers.js'

const LOG = 'ab'.repeat(32)
const hex = (n: number) => n.toString(16).padStart(2, '0').repeat(32)
// Hints classify metadata only; execution validates the descriptor's full profile later.
const MACHINE_DESCRIPTOR = new TextEncoder().encode(JSON.stringify({ format: 'chronolog-machine-descriptor/v1', profile: 'riscv-linux-v1' }))
const descriptorCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const DESCRIPTOR = descriptorCas.putSync(MACHINE_DESCRIPTOR, [], 'public')
const IMAGE = hex(2), RAM_S1 = hex(3), RAM_S2 = hex(4), HOT = hex(5)

function binding(b: Omit<BindRegister, 'programHash' | 'exportName' | 'initialState' | 'builtins' | 'revision' | 'interpreter' | 'interpreterRef'> & Partial<BindRegister>): BindRegister {
  const full = { exportName: 'default', builtins: {}, initialState: null, revision: 0, interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF, ...b }
  return { ...full, programHash: bindingProgramHash(full) }
}

function fakeSqlite(): { provider: BuiltinProvider<'chronolog:sqlite'>; loads: () => number } {
  let loads = 0
  return { loads: () => loads, provider: { builtin: 'chronolog:sqlite', id: SQLITE_PROVIDER_ID, label: 'SQLite', load: async () => { loads++; return { builtinId: SQLITE_PROVIDER_ID } as never } } }
}

/** What the hints read of a session: its bindings, topic states, and content fetches. */
function stubSession(bindings: readonly BindRegister[], states: Readonly<Record<string, unknown>> = {}, awaiting: ReadonlySet<string> = new Set()) {
  const fetched: { hashes: readonly string[]; links: boolean }[] = []
  const programReads: (readonly string[])[] = []
  const session = {
    bindings: () => bindings,
    bindingsAwaitCheckpoint: (domain: string) => awaiting.has(domain),
    getEngine: () => ({ getTopicState: (topic: string) => states[topic] ?? null }),
    fetchContent: async (hashes: readonly string[], _limits?: unknown, progress?: { onBytes?: (n: number) => void; links?: false }) => {
      // A program's own code (read to see what it imports) is not a prefetch
      if (progress === undefined) { programReads.push(hashes); return 0 }
      fetched.push({ hashes, links: progress.links !== false })
      progress?.onBytes?.(1000)
      return hashes.length
    },
  }
  return { session: session as unknown as LogSession, fetched, programReads }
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
  /** Domains whose bindings wait for the checkpoint being installed. */
  awaiting?: ReadonlySet<string>
}) {
  const sqlite = fakeSqlite()
  const builtins = new BuiltinRuntime({ providers: [sqlite.provider, machineProvider()], schedule: now, saveData: options.saveData ?? false })
  const { session, fetched, programReads } = stubSession(options.bindings, options.states, options.awaiting)
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  cas.putSync(MACHINE_DESCRIPTOR, [], 'public')
  const policy = options.policy === undefined || options.policy === 'execute' ? { mode: 'execute' as const } : { mode: options.policy, trustedSigners: new Set<string>(), threshold: 1 }
  const hints = new LogBuiltinHints({
    logId: LOG, session, builtins, cas, store: options.store ?? new MemoryBytesStore(),
    derive: { policy, ...(options.attest === true ? { attest: true } : {}) }, now: options.clock ?? Date.now,
    ...(options.prefetch !== undefined ? { prefetch: options.prefetch } : {}),
  })
  await hints.open()
  await settle()
  return { hints, builtins, fetched, programReads, sqliteLoads: sqlite.loads }
}

const vmBinding = binding({ topic: 'vm', domain: 'app', module: `cas:sha256-${hex(9)}`, imports: {}, config: { derive: { descriptors: [`cas:sha256-${DESCRIPTOR}`] } } })
const vmState = {
  image: { root: `cas:sha256-${IMAGE}` },
  sessions: { s1: { machine: { checkpointRoot: `cas:sha256-${hex(6)}`, ramRoot: RAM_S1 } }, s2: { machine: { ramRoot: RAM_S2 } } },
}
const fetchedRoots = (fetched: readonly { hashes: readonly string[] }[]) => fetched.flatMap(f => f.hashes)

function tail(topic: string): BootResponse {
  return { deltaEntries: { app: [{ publicFact: { parts: [{ kind: 'command', topic, command: 'run', input: {} }] } }] } } as unknown as BootResponse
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
    const denied = await hintsFor({ bindings: [binding({ ...sql, builtins: { 'chronolog:crypto': 'crypto@5' } })], cas })
    expect(denied.sqliteLoads()).toBe(0)
  })

  it('a binding whose domain waits for its checkpoint is read once it binds, from the bundle, not fetched before', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const sql = binding({ topic: 'db', domain: 'app', module: imports['chronolog/sql']!, imports })
    const awaiting = new Set(['app'])
    const waiting = await hintsFor({ bindings: [sql], cas, awaiting })
    expect(waiting.sqliteLoads()).toBe(0)
    expect(waiting.programReads).toEqual([])
    // The checkpoint is installed and the domain binds: the session calls onBindings again
    awaiting.clear()
    waiting.hints.bindingsChanged()
    await settle()
    expect(waiting.programReads).toHaveLength(1)
    expect(waiting.sqliteLoads()).toBe(1)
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

  it('direct WASI descriptors neither load the machine builtin nor prefetch machine images', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasm = cas.putSync(new Uint8Array([0, 97, 115, 109]), [], 'public')
    const descriptor = cas.putSync(new TextEncoder().encode(JSON.stringify({
      format: 'chronolog-wasi-process-descriptor/v1', profile: 'wasi-proc-v2',
      program: `cas:sha256-${wasm}`, maxMemoryBytes: 65_536, maxFuel: 1000,
    })), [wasm], 'public')
    const wasi = binding({ ...vmBinding, topic: 'wasi', config: { derive: { descriptors: [`cas:sha256-${descriptor}`] } } })
    const { hints, builtins, fetched } = await hintsFor({ bindings: [wasi], states: { wasi: vmState }, cas })
    hints.bootAnswer(tail('wasi'))
    hints.authored([{ topic: 'wasi', input: { session: 's1' } }])
    hints.afterSync()
    await settle()
    expect(builtins.progress('chronolog:machine').phase).toBe('idle')
    expect(fetched).toEqual([])

    const mixed = binding({ ...wasi, config: { derive: { descriptors: [`cas:sha256-${descriptor}`, `cas:sha256-${DESCRIPTOR}`] } } })
    const both = await hintsFor({ bindings: [mixed], cas })
    expect(fetchedRoots(both.fetched)).toEqual([DESCRIPTOR])
    expect(both.builtins.progress('chronolog:machine').phase).toBe('ready')
  })

  it('claims-only replicas fetch neither code nor images of a machine others ran', async () => {
    const { hints, fetched } = await hintsFor({ bindings: [vmBinding], states: { vm: vmState }, policy: 'claims-only' })
    hints.bootAnswer(tail('vm'))
    hints.afterSync()
    await settle()
    expect(fetched).toEqual([])
  })

  it('a run in the boot tail fetches the images when this device executes (or attests), not under trust', async () => {
    for (const [options, expected] of [[{}, [DESCRIPTOR, IMAGE]], [{ policy: 'trust' as const, attest: true }, [DESCRIPTOR, IMAGE]], [{ policy: 'trust' as const }, [DESCRIPTOR]]] as const) {
      const { hints, fetched } = await hintsFor({ bindings: [vmBinding], states: { vm: vmState }, ...options })
      hints.bootAnswer(tail('vm'))
      hints.afterSync()
      await settle()
      expect(fetchedRoots(fetched)).toEqual(expected)
    }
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
    // The descriptor still (a trusting replica may run it), no images
    expect(fetchedRoots(later.fetched)).toEqual([DESCRIPTOR])
  })

  it('a working set (hotPages) comes first, page by page, and the rest is left to on-demand fetches', async () => {
    const state = { image: { root: `cas:sha256-${IMAGE}`, hotPages: [HOT] } }
    const { hints, fetched } = await hintsFor({ bindings: [vmBinding], states: { vm: state } })
    hints.bootAnswer(tail('vm'))
    hints.afterSync()
    await settle()
    expect(fetched.filter(f => f.hashes[0] !== DESCRIPTOR)).toEqual([{ hashes: [HOT], links: false }, { hashes: [IMAGE], links: false }])
  })

  it('recent use of SQLite on this log prefetches it at the next open', async () => {
    const store = new MemoryBytesStore()
    const first = await hintsFor({ bindings: [], store })
    first.builtins.noteUse('chronolog:sqlite', LOG)
    await settle()
    first.hints.close()
    const next = await hintsFor({ bindings: [], store })
    expect(next.builtins.state().find(s => s.key === 'chronolog:sqlite')).toMatchObject({ reason: 'recent', phase: 'ready' })
  })
})
