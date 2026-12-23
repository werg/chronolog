/**
 * Reducer host parity on page logs (docs/KERNEL_WORKER.md).
 *
 * 1. Cross-host determinism: a page-log program run in process (a bare `QuickJsSandbox`), on a
 *    reducer worker, and on a spill worker (the pool's first worker busy, so the call goes to a
 *    second) folds to the same outcome, state and fuel for a plain write, a derive-enabled binding
 *    (`chronolog:derive` resolved through the session, its run on another worker), an ephemeral
 *    local-view read (`ctx.importLocalView` answered through the host-read channel), and the
 *    nearest refusals: a durable `importLocalView`, and a derivation the session cannot run. WASI
 *    derivations (`wasi-proc-v3`, `wasi-process`) run as derivation jobs where the host runs calls
 *    (`ReducerSandbox.runJob`), and fold alike too, with their refusals (invalid input, fuel
 *    exhausted) and an interrupted run (an input the device does not hold).
 * 2. End to end: the same through `LogSession` folds (the kernel's own refusal of a durable local
 *    view read crosses the worker boundary as the same refusal).
 * 3. Branch read ACL: the TypeScript `evaluateBranchRead` / `resolveBranchForPrincipal` and the
 *    `chronolog/publications` program's `canRead` / `resolveBranch` queries answer alike, in the
 *    exact invocation shape of a page-log fold and end to end on a page log.
 * 4. Closed imports: a worker-hosted fold and an in-process fold of the same facts agree on every
 *    outcome, refusal and state, including an import outside the closed set and nested `ctx.query`.
 */
import { readFileSync } from 'node:fs'
import { afterAll, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import {
  branchAdmissionFromMembers, evaluateBranchRead, resolveBranchForPrincipal,
  type BranchAdmissionMemberLike, type BranchPolicyLike, type BranchReadPrincipal, type BranchStateLike, type JsonValue,
} from '@chronolog/protocol'
import {
  CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PAGE_SIZE, MACHINE_PROFILE,
  putMachineDescriptor, QuickJsSandbox, seedStandardModules, type DeriveHost, type DeriveView, type ReducerSandbox,
} from '@chronolog/materializer'
import type { WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import { DerivationTable } from '@chronolog/materializer/derivation-table'
import { COMPUTE_PRIORITIES, DEFAULT_COST_SCHEDULE, FoldInterruptedError, JetRegistry, ProgramRejectedError, registerTopicMirror, SovereignFuelMeter, TopicPage, type ComputePriority } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, MerklePageFile, putBlobDag, putPackageDag, type ChronologBuiltinName } from '@chronolog/records'
import {
  clearPureWasiProcV3Memo, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '../../materializer/src/wasi-proc-v3.js'
import { putWasiProcessDescriptor, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE } from '../../materializer/src/wasi-process-derivation.js'
import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { topicDigest } from '../../kernel/src/topic-state.js'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { wasiLogQueryWasm, wasiSpinWasm } from './wasi-spin-fixture.js'
import { registerIdleMachineJet, registerSpinJet } from './worker-jets-fixture.js'
import { bindingProgramHash, type BindRegister } from '../../peer-session/src/datalog-authority.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from '../../peer-session/src/program-registry.js'
import { ModulePrograms, type ModuleProgram } from '../../peer-session/src/log-programs.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from '../../peer-session/src/log-session.js'
import { createSourceReducerHost } from '../../peer-session/src/test-reducer-host.js'

const LOG_ID = 'ab'.repeat(32)
const EMULATOR = new Uint8Array(readFileSync(new URL('../../materializer/assets/machine/riscv-reactor.wasm', import.meta.url)))

const hosts: WorkerReducerHost[] = []
const sandboxes: ReducerSandbox[] = []
afterAll(async () => {
  for (const s of sandboxes.splice(0)) s.dispose()
  for (const h of hosts.splice(0)) await h.close()
})

/** A Node worker host whose first worker runs (a host still starting runs calls in process, which would prove nothing). */
/** A Node worker host with its first worker listening; at most `maxWorkers` (a test counting workers never depends on the core count). */
async function readyWorkerHost(maxWorkers = 2): Promise<WorkerReducerHost> {
  const host = createSourceReducerHost({ maxWorkers })
  hosts.push(host)
  sandboxes.push(host.sandbox({}))
  for (let i = 0; i < 3_000 && !host.workersReady && !host.degraded; i++) await new Promise(resolve => setTimeout(resolve, 10))
  expect([host.workersReady, host.degraded]).toEqual([true, false])
  return host
}

// ---------------------------------------------------------------------------------------------
// 1. Cross-host determinism of page-log programs
// ---------------------------------------------------------------------------------------------

/** A counter; a local-view reader (the guest's catch never sees a pending host read); a deriving reducer. */
const COUNTER = `export default {
  reduce(state, tx) { return { ok: true, state: { n: ((state && state.n) || 0) + Number(tx.payload.by) } }; },
  query(state) { return state; },
};`
const VIEWER = `export default {
  reduce(state, tx, ctx) {
    let entry, caught = null;
    try { entry = ctx.importLocalView('vfs', 'dentry', String(tx.payload.path)); } catch (e) { caught = String(e && e.message); }
    if (caught !== null && tx.payload.strict) throw new Error(caught);
    return { ok: true, state: { seen: [...((state && state.seen) || []), { path: tx.payload.path, entry: entry === undefined ? null : entry, caught }] } };
  },
  query(state) { return state; },
};`
const DERIVER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { a: tx.payload.a, spin: tx.payload.spin || 0 }, context: ctx.topic('kv') });
    return { ok: true, state: { out, k: ((state && state.k) || 0) + 1 } };
  },
  query(state) { return state; },
};`
/** The descriptor's host: adds its input to what `kv` holds, after `spin` rounds of work (it imports the machine, opens none). */
const HOST = `import { open } from 'chronolog:machine';
export default {
  derive({ inputs, context }) {
    if (typeof open !== 'function') throw new Error('no machine');
    const b = context && typeof context.b === 'number' ? context.b : 0;
    let x = 0;
    for (let i = 0; i < inputs.spin; i++) x = (x * 31 + i) % 1000003;
    return { output: { sum: inputs.a + b, x }, reads: { b } };
  },
  query(context, q) { const b = context && typeof context.b === 'number' ? context.b : 0; return q.query === 'valid' && q.reads.b === b; },
};`
/** Runs the WASI descriptor `which` of its config on the inputs it is given. */
const WASI_DERIVER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[tx.payload.which], inputs: tx.payload.inputs, context: null });
    return { ok: true, state: { out } };
  },
  query(state) { return state; },
};`
/** Reads another topic in every way SQL and queries offer; `careful` catches what that throws. */
const ASKER = `import { openDb } from 'chronolog:sqlite';
const ways = {
  query: ctx => ctx.query('files', null),
  sqlTopic: () => openDb(null).query("SELECT chronolog_topic('files')").rows[0][0],
  sqlQuery: () => openDb(null).query("SELECT chronolog_topic_query('files', 'null')").rows[0][0],
  sqlTable: () => openDb(null).query("SELECT state_json FROM chronolog_topics WHERE topic = 'files'").rows[0][0],
};
export default {
  reduce(state, tx, ctx) {
    if (!tx.payload.careful) return { ok: true, state: ways[tx.payload.way](ctx) };
    try { return { ok: true, state: ways[tx.payload.way](ctx) }; } catch (e) { return { ok: true, state: { caught: String(e && e.message) } }; }
  },
};`
/** A pure WASM reducer: gets every topic with its input and answers the same whatever they hold. */
const PURE_WASM = `(module (memory (export "memory") 2 2) (data (i32.const 16) "{\\"ok\\":true,\\"state\\":42}")
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "reduce") (param i32 i32) (result i64) (i64.const ${(16n << 32n) | 22n})))`
/** Reads another topic, and catches what that throws when asked to. */
const READER = `export default {
  reduce(state, tx, ctx) {
    if (!tx.payload.careful) return { ok: true, state: { entry: ctx.topic('files')[tx.payload.path] } };
    try { return { ok: true, state: { entry: ctx.topic('files')[tx.payload.path] } }; } catch (e) { return { ok: true, state: { caught: String(e && e.message) } }; }
  },
};`
/** Holds its worker until the gate opens: a host read the session answers late. */
const GATE = `export default { reduce(state, tx, ctx) { ctx.importLocalView('gate', 'gate', 'open'); return { ok: true, state: 1 }; } };`

async function programSetup() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const pkg = async (name: string, source: string, builtins: readonly ChronologBuiltinName[]) =>
    (await putPackageDag(cas, { name, version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': source }, exports: { '.': 'index.mjs' }, builtins }, 'public')).ref
  const emulator = await cas.put(EMULATOR, [], 'public')
  const descriptor = await putMachineDescriptor(cas, {
    format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: `cas:sha256-${emulator}`, builtin: MACHINE_BUILTIN_ID,
    host: { module: await pkg('test/host', HOST, ['chronolog:machine']), imports: {} }, maxRamBytes: 1 << 20, maxFuel: 50_000_000,
  })
  const wasiV3 = await putWasiProcV3Descriptor(cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: `cas:sha256-${await cas.put(wasiSpinWasm('hello from wasi', 1_000), [], 'public')}`,
    maxMemoryBytes: 2 * 1024 * 1024, maxFuel: 10_000_000,
  })
  const wasiProcess = await putWasiProcessDescriptor(cas, {
    format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE,
    program: `cas:sha256-${(await putBlobDag(cas, buildInvocationWasiProcWasm(0), 'public')).hash}`,
    maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
  })
  const stdin = `cas:sha256-${(await putBlobDag(cas, utf8('process input'), 'public')).hash}`
  const bind = (topic: string, module: string, config?: JsonValue): BindRegister => {
    const b = { topic, domain: 'app', module, exportName: 'default', imports: {}, builtins: {}, initialState: null, interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF, ...(config === undefined ? {} : { config }) }
    return { ...b, programHash: bindingProgramHash(b), revision: 0 }
  }
  return {
    cas, descriptor, wasiV3, wasiProcess, stdin,
    wasi: bind('wasi', await pkg('test/wasi', WASI_DERIVER, ['chronolog:derive']), { derive: { descriptors: [wasiV3, wasiProcess] } }),
    counter: bind('counter', await pkg('test/counter', COUNTER, [])),
    viewer: bind('viewer', await pkg('test/viewer', VIEWER, [])),
    reader: bind('reader', await pkg('test/reader', READER, [])),
    asker: bind('asker', await pkg('test/asker', ASKER, ['chronolog:sqlite'])),
    pureWasm: bind('pureWasm', (await putPackageDag(cas, {
      name: 'test/pure', version: '1.0.0', runtime: 'wasm-pure', files: { 'main.wasm': wat(PURE_WASM) },
      wasm: { entry: 'main.wasm', abi: 'chronolog-wasm/v1' }, builtins: [],
    }, 'public')).ref),
    deriver: bind('calc', await pkg('test/calc', DERIVER, ['chronolog:derive']), { derive: { descriptors: [descriptor] } }),
    gate: bind('gate', await pkg('test/gate', GATE, [])),
  }
}

type Setup = Awaited<ReturnType<typeof programSetup>>
type FoldContext = Parameters<ModuleProgram['reduce']>[3]

interface FoldCase {
  readonly binding: (s: Setup) => BindRegister
  readonly payload: JsonValue | ((s: Setup) => JsonValue)
  readonly state?: unknown
  readonly topics?: Record<string, unknown>
  readonly localView?: (domain: string, view: string, key: string) => unknown
  /** Topics whose state is loaded when it is first read. */
  readonly paged?: () => Readonly<Record<string, TopicPage>>
  readonly derive?: (s: Setup, sandbox: ReducerSandbox) => DeriveHost
}

/** The topics a case may read, as a fold hands them over: a page is asked for its state only when read. */
function readable(c: Pick<FoldCase, 'topics' | 'paged'>): Record<string, JsonValue> {
  const topics: Record<string, JsonValue> = { ...c.topics as Record<string, JsonValue> }
  for (const [name, page] of Object.entries(c.paged?.() ?? {})) {
    Object.defineProperty(topics, name, { enumerable: true, get: () => page.read() as JsonValue })
    registerTopicMirror(topics, name, page)
  }
  return topics
}

/** A topic state that is loaded when it is first read. */
const paged = (value: JsonValue, load: () => Promise<JsonValue> = () => Promise.resolve(value)): TopicPage => new TopicPage(topicDigest(value), load)

/** Fold one fact's command through a program on `sandbox`, as `log-programs.ts` does: outcome, meter and usage. */
async function foldOn(s: Setup, sandbox: ReducerSandbox, c: FoldCase) {
  const payload = typeof c.payload === 'function' ? c.payload(s) : c.payload
  const derive = c.derive?.(s, sandbox)
  const programs = new ModulePrograms({ logId: LOG_ID, cas: s.cas, sandbox, ...(derive === undefined ? {} : { deriveHost: () => derive }) })
  const program = programs.forBinding(c.binding(s))
  const meter = new SovereignFuelMeter({ budget: 200_000_000, schedule: DEFAULT_COST_SCHEDULE })
  const topics = readable(c)
  const ctx = {
    label: 'public', domain: 'app', topic: c.binding(s).topic, settled: true, meter,
    beforeWork: () => undefined, resultOf: () => undefined, readableTopics: () => topics,
    topicPrograms: () => new Map<string, string>(),
    authorityGrants: () => undefined,
    foldHeads: () => undefined,
    importLocalView: c.localView ?? (() => undefined),
    intentId: 'aa'.repeat(32), factId: 'bb'.repeat(32), authorHex: 'cc'.repeat(32), commandId: 'stable-op',
    effectiveTimeMs: 1_000, updates: [{ topic: c.binding(s).topic, command: 'do', input: payload }], updateIndex: 0, content: [],
  } as unknown as FoldContext
  let outcome: unknown
  try {
    outcome = { state: (await program.reduce(c.state ?? null, 'do', payload, ctx)).state }
  } catch (err) {
    outcome = { error: err instanceof ProgramRejectedError ? 'rejected' : err instanceof FoldInterruptedError ? 'interrupted' : 'thrown', name: (err as Error).name, message: (err as Error).message }
  }
  return { outcome, totalFuel: meter.totalFuel, usage: meter.snapshotUsage(), exhausted: meter.exhausted }
}

/** The binding's derivations, run by a table on the sandbox under test (a WASI run goes where it runs calls). */
function wasiTable(s: Setup, sandbox: ReducerSandbox): DeriveHost {
  return new DerivationTable({ cas: s.cas, sandbox, allowed: new Set([s.wasiV3, s.wasiProcess]), policy: { mode: 'execute' }, logId: LOG_ID })
}

const VFS: Record<string, JsonValue> = { '/etc/motd': [['/etc/motd', 'ino-7', 'sha256-abc']] }

const FILES: Record<string, JsonValue> = { '/etc/motd': ['ino-7', 'sha256-abc'] }
const unreadable = (): TopicPage => paged(FILES, () => Promise.reject(new Error('NOT_NOW')))

const CASES: Readonly<Record<string, FoldCase>> = {
  'plain write': { binding: s => s.counter, payload: { by: 5 }, state: { n: 2 } },
  'derive-enabled binding': {
    binding: s => s.deriver, payload: { a: 2, spin: 1_000 }, topics: { kv: { b: 40 } },
    derive: (s, sandbox) => new DerivationTable({ cas: s.cas, sandbox, allowed: new Set([s.descriptor]), policy: { mode: 'execute' }, logId: LOG_ID }),
  },
  'ephemeral local-view read': {
    binding: s => s.viewer, payload: { path: '/etc/motd' },
    localView: (domain, view, key) => domain === 'vfs' && view === 'dentry' ? VFS[key] : undefined,
  },
  'ephemeral local-view miss': {
    binding: s => s.viewer, payload: { path: '/nope' },
    localView: (domain, view, key) => domain === 'vfs' && view === 'dentry' ? VFS[key] : undefined,
  },
  'a topic not loaded yet': { binding: s => s.reader, payload: { path: '/etc/motd' }, paged: () => ({ files: paged(FILES) }) },
  'a topic that cannot be loaded': { binding: s => s.reader, payload: { path: '/etc/motd' }, paged: () => ({ files: unreadable() }) },
  'a topic that cannot be loaded, and a program that catches': {
    binding: s => s.reader, payload: { path: '/etc/motd', careful: true }, paged: () => ({ files: unreadable() }),
  },
  ...Object.fromEntries(['query', 'sqlTopic', 'sqlQuery', 'sqlTable'].flatMap(way => [
    [`${way}: a topic not loaded yet`, { binding: (s: Setup) => s.asker, payload: { way }, paged: () => ({ files: paged(FILES) }) }],
    ...[false, true].map(careful => [`${way}: a topic that cannot be loaded${careful ? ', caught' : ''}`,
      { binding: (s: Setup) => s.asker, payload: { way, careful }, paged: () => ({ files: unreadable() }) }] as const),
  ])),
  'WASM: a topic not loaded yet': { binding: s => s.pureWasm, payload: {}, paged: () => ({ files: paged(FILES) }) },
  'WASM: a topic that cannot be loaded': { binding: s => s.pureWasm, payload: {}, paged: () => ({ files: unreadable() }) },
  'refused: durable importLocalView': {
    binding: s => s.viewer, payload: { path: '/etc/motd', strict: true },
    localView: () => { throw new ProgramRejectedError('LOCAL_VIEW_IN_DURABLE_REDUCE', 'ctx.importLocalView is for ephemeral topics only') },
  },
  'refused: a derivation this device cannot run': {
    binding: s => s.deriver, payload: { a: 1 }, topics: { kv: { b: 1 } },
    derive: () => ({
      answer: () => undefined,
      resolve: async () => { throw new FoldInterruptedError({ reason: 'host-fault', detail: 'DERIVATION_RUN_FAILED:test' }) },
    }),
  },
  'wasi-proc-v3 derivation': {
    binding: s => s.wasi, payload: { which: 0, inputs: { args: ['main'], timeMs: 1, intentId: '1'.repeat(64) } }, derive: wasiTable,
  },
  'wasi-process derivation': {
    binding: s => s.wasi, derive: wasiTable,
    payload: s => ({ which: 1, inputs: { inputs: { stdin: s.stdin }, params: { args: ['echo'], env: { LANG: 'C' }, intentId: 'invocation-1', authorTimestampMs: 42, pageRoots: [] } } }),
  },
  'refused: wasi-proc-v3 invalid input': { binding: s => s.wasi, payload: { which: 0, inputs: 5 }, derive: wasiTable },
  'refused: wasi-proc-v3 out of fuel': {
    binding: s => s.wasi, payload: { which: 0, inputs: { args: ['main'], timeMs: 1, intentId: '2'.repeat(64), maxFuel: 500 } }, derive: wasiTable,
  },
  'interrupted: wasi-process input missing': {
    binding: s => s.wasi, derive: wasiTable,
    payload: { which: 1, inputs: { inputs: { stdin: `cas:sha256-${'e'.repeat(64)}` }, params: { args: ['echo'], env: {}, intentId: 'invocation-2', authorTimestampMs: 42, pageRoots: [] } } },
  },
}

let salts = 0
/**
 * `c` with wasi-proc-v3 inputs no thread has run before. The pure wasi-proc-v3 memo is per thread:
 * each worker keeps its own, which this thread cannot clear, so a fold compared across hosts must
 * not repeat a run's inputs, or a worker answers from its memo and nothing is compared.
 */
function fresh(c: FoldCase): FoldCase {
  const salt = (++salts).toString(16).padStart(64, '0')
  return {
    ...c,
    payload: (s: Setup): JsonValue => {
      const payload = typeof c.payload === 'function' ? c.payload(s) : c.payload
      if (!isJsonObject(payload) || payload['which'] !== 0) return payload
      const inputs = payload['inputs']
      if (inputs === undefined || !isJsonObject(inputs) || typeof inputs['intentId'] !== 'string') return payload
      return { ...payload, inputs: { ...inputs, intentId: salt } }
    },
  }
}

/** A JSON object (`Array.isArray` does not narrow a readonly array out of `JsonValue`). */
function isJsonObject(v: JsonValue): v is { readonly [key: string]: JsonValue } {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/**
 * The wasi-proc-v3 programs that ran (a jet's engine or the canonical one) and the pure-memo hits,
 * counted on the thread that ran them: a worker's counters come back with its job's reply.
 */
function wasiRuns(): { readonly ran: number; readonly engine: number; readonly memo: number } {
  const c = perfCounters()
  return { ran: (c['wasi-proc-v3.run.canonical'] ?? 0) + (c['wasi-proc-v3.run.engine'] ?? 0), engine: c['wasi-proc-v3.run.engine'] ?? 0, memo: c['wasi-proc-v3.memo-hit'] ?? 0 }
}

/**
 * Fold `c` with fresh inputs in process, then on `sandbox`: the same outcome, meter and usage, and
 * the same number of WASI programs really ran on each (no memo answered either). The reference.
 */
async function foldAlike(s: Setup, c: FoldCase, inProcess: ReducerSandbox, sandbox: ReducerSandbox, label: unknown) {
  const f = fresh(c)
  clearPureWasiProcV3Memo()
  const r0 = wasiRuns()
  const reference = await foldOn(s, inProcess, f)
  // This thread's memo too: the in-process endpoint, or a job kept on this thread, would answer from it
  clearPureWasiProcV3Memo()
  const r1 = wasiRuns()
  const other = await foldOn(s, sandbox, f)
  const r2 = wasiRuns()
  expect([label, other]).toEqual([label, reference])
  expect([label, 'runs', r2.ran - r1.ran, 'memo hits', r1.memo - r0.memo, r2.memo - r1.memo]).toEqual([label, 'runs', r1.ran - r0.ran, 'memo hits', 0, 0])
  return reference
}

describe('page-log programs fold alike in process, on a reducer worker and on a spill worker', () => {
  it('outcome, state and fuel agree for writes, derivations, local-view reads and their refusals', async () => {
    const s = await programSetup()
    const inProcess = new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() })
    sandboxes.push(inProcess)
    const host = await readyWorkerHost()
    const onWorker = host.sandbox({ sqliteDriver: await createSqliteCasDriver() })
    sandboxes.push(onWorker)

    const results: Record<string, unknown> = {}
    const before = wasiRuns()
    for (const [name, c] of Object.entries(CASES)) results[name] = await foldAlike(s, c, inProcess, onWorker, name)
    // Each WASI case that runs a program ran it twice (in process, on the worker): the comparison is real
    expect(wasiRuns().ran - before.ran).toBe(2 * 2)
    // The calls crossed: a reducer worker ran them, not the in-process endpoint
    expect(host.poolStats()).toMatchObject({ inProcessCalls: 0 })
    expect(host.poolStats().workerCalls).toBeGreaterThanOrEqual(Object.keys(CASES).length)

    // A spill worker: the first worker held by a call waiting on the session, so every case runs on another
    let open!: () => void
    const gate = new Promise<void>(resolve => { open = resolve })
    const held = foldOn(s, onWorker, { binding: x => x.gate, payload: null, localView: () => gate.then(() => true) })
    for (const [name, c] of Object.entries(CASES)) await foldAlike(s, c, inProcess, onWorker, ['spill', name])
    const stats = host.poolStats()
    expect(stats.spawned).toBeGreaterThanOrEqual(2)
    expect(stats.waited).toBeGreaterThanOrEqual(1)
    expect(stats.inProcessCalls).toBe(0)
    open()
    expect((await held).outcome).toEqual({ state: 1 })

    // What each case decided (the in-process reference)
    expect(results['plain write']).toMatchObject({ outcome: { state: { n: 7 } } })
    expect(results['derive-enabled binding']).toMatchObject({ outcome: { state: { out: { sum: 42 }, k: 1 } } })
    expect(results['ephemeral local-view read']).toMatchObject({ outcome: { state: { seen: [{ path: '/etc/motd', entry: VFS['/etc/motd'], caught: null }] } } })
    expect(results['ephemeral local-view miss']).toMatchObject({ outcome: { state: { seen: [{ path: '/nope', entry: null, caught: null }] } } })
    expect(results['a topic not loaded yet']).toMatchObject({ outcome: { state: { entry: FILES['/etc/motd'] } } })
    expect(results['WASM: a topic not loaded yet']).toMatchObject({ outcome: { state: 42 } })
    expect(results['query: a topic not loaded yet']).toMatchObject({ outcome: { state: FILES } })
    for (const way of ['sqlTopic', 'sqlQuery', 'sqlTable']) expect(results[`${way}: a topic not loaded yet`], way).toMatchObject({ outcome: { state: JSON.stringify(FILES) } })
    for (const name of Object.keys(CASES).filter(n => n.includes('cannot be loaded'))) {
      expect(results[name], name).toMatchObject({ outcome: { error: 'thrown', message: 'NOT_NOW' } })
    }
    expect(results['refused: durable importLocalView']).toMatchObject({ outcome: { error: 'rejected', message: expect.stringContaining('LOCAL_VIEW_IN_DURABLE_REDUCE') } })
    expect(results['refused: a derivation this device cannot run']).toMatchObject({ outcome: { error: 'interrupted', name: 'FoldInterruptedError' } })
    expect(results['wasi-proc-v3 derivation']).toMatchObject({ outcome: { state: { out: { exitCode: 0, stdout: 'hello from wasi' } } } })
    expect(results['wasi-process derivation']).toMatchObject({ outcome: { state: { out: { exitCode: 0 } } } })
    expect(results['refused: wasi-proc-v3 invalid input']).toMatchObject({ outcome: { state: { out: { rejected: 'wasi:invalid_input' } } } })
    console.log('[host-parity] wasi refusals', JSON.stringify({ fuel: results['refused: wasi-proc-v3 out of fuel'], missing: results['interrupted: wasi-process input missing'] }))
    for (const name of ['plain write', 'derive-enabled binding', 'ephemeral local-view read']) {
      expect((results[name] as { totalFuel: number }).totalFuel, name).toBeGreaterThan(0)
    }
  }, 180_000)

  // The in-process endpoint runs a worker's code (`reducer-worker.ts`) on this thread: its host reads go
  // through the proxies a worker uses (`HOST_READ_PROXIES`), and the sandbox suspends the call until
  // the session answers. A local-view read, a refused one and a derivation check those proxies here.
  it('the in-process endpoint (a host without workers) folds alike too: a host read waits for the session and the guest never catches it pending, a session refusal rethrows, a derivation\'s answer comes back', async () => {
    const s = await programSetup()
    const inProcess = new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() })
    sandboxes.push(inProcess)
    const { createWorkerReducerHost } = await import('@chronolog/materializer/reducer-host')
    const host = createWorkerReducerHost()
    hosts.push(host)
    const sandbox = host.sandbox({ sqliteDriver: await createSqliteCasDriver() })
    sandboxes.push(sandbox)
    for (const [name, c] of Object.entries(CASES)) await foldAlike(s, c, inProcess, sandbox, name)
    expect(host.poolStats()).toMatchObject({ spawned: 0, workerCalls: 0 })
    expect(host.poolStats().inProcessCalls).toBeGreaterThanOrEqual(Object.keys(CASES).length)
  }, 120_000)

  it('where the pool runs a call never changes it: each priority, waiting at the cap, and own work run in process beside a long one', async () => {
    const s = await programSetup()
    const inProcess = new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() })
    sandboxes.push(inProcess)
    /** `sandbox` with every call it makes (and the derivations it runs) under `priority`. */
    const under = (sandbox: ReducerSandbox, priority: ComputePriority): ReducerSandbox => new Proxy(sandbox, {
      get: (target, key) => {
        if (key === 'invoke') return (input: Parameters<ReducerSandbox['invoke']>[0]) => target.invoke({ ...input, priority })
        const value: unknown = Reflect.get(target, key, target)
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    })
    const host = createSourceReducerHost({ maxWorkers: 1, spareAfterMs: 0 })
    hosts.push(host)
    const sandbox = host.sandbox({ sqliteDriver: await createSqliteCasDriver() })
    sandboxes.push(sandbox)
    for (let i = 0; i < 3_000 && !host.workersReady && !host.degraded; i++) await new Promise(resolve => setTimeout(resolve, 10))
    expect([host.workersReady, host.degraded]).toEqual([true, false])
    for (const priority of COMPUTE_PRIORITIES) {
      for (const [name, c] of Object.entries(CASES)) await foldAlike(s, c, inProcess, under(sandbox, priority), [priority, name])
    }
    expect(host.poolStats().byPriority).toMatchObject({ own: expect.any(Number), ingest: expect.any(Number), verify: expect.any(Number), long: expect.any(Number) })
    for (const priority of COMPUTE_PRIORITIES) expect(host.poolStats().byPriority[priority], priority).toBeGreaterThan(0)

    // On a phone (one worker), that worker held by a call waiting on the session: own work runs in
    // process (it never waits behind a long call), backlog work waits at the cap; both fold alike
    const phone = createSourceReducerHost({ maxWorkers: 1, spareAfterMs: 0 })
    hosts.push(phone)
    const one = phone.sandbox({ sqliteDriver: await createSqliteCasDriver() })
    sandboxes.push(one)
    for (let i = 0; i < 3_000 && !phone.workersReady && !phone.degraded; i++) await new Promise(resolve => setTimeout(resolve, 10))
    let open!: () => void
    const gate = new Promise<void>(resolve => { open = resolve })
    const held = foldOn(s, one, { binding: x => x.gate, payload: null, localView: () => gate.then(() => true) })
    await new Promise(resolve => setTimeout(resolve, 20))
    const before = phone.poolStats()
    // Every case, WASI ones too: a derivation an own write waits on takes its priority and never
    // queues behind the held worker (it runs in process beside it)
    const cases = Object.entries(CASES)
    for (const [name, c] of cases) await foldAlike(s, c, inProcess, under(one, 'own'), ['own', name])
    const fellBack = phone.poolStats()
    expect(fellBack.longInProcess - before.longInProcess).toBeGreaterThanOrEqual(cases.length)
    // The two WASI derivations that run (and the wasi-process one) went in process, never queued
    expect(fellBack.nestedInProcess - before.nestedInProcess).toBeGreaterThanOrEqual(3)
    expect(fellBack).toMatchObject({ spawned: before.spawned, workerCalls: before.workerCalls, waited: before.waited })
    const plain = await foldOn(s, inProcess, CASES['plain write']!)
    const waiting = foldOn(s, under(one, 'verify'), CASES['plain write']!)
    await new Promise(resolve => setTimeout(resolve, 20))
    expect(phone.poolStats().waited).toBe(fellBack.waited + 1)
    open()
    expect((await held).outcome).toEqual({ state: 1 })
    expect(await waiting).toEqual(plain)
    expect(phone.poolStats()).toMatchObject({ spawned: 1 })
  }, 180_000)

  it('a WASI job on a worker stores what it wrote in the session CAS before it answers, as in process', async () => {
    const host = await readyWorkerHost()
    const onWorker = host.sandbox({})
    sandboxes.push(onWorker)
    const inProcess = new QuickJsSandbox()
    sandboxes.push(inProcess)
    const c = CASES['wasi-process derivation']!
    // Each run on a CAS of its own: the session's must hold the run's result and streams afterwards
    const [w, p] = [await programSetup(), await programSetup()]
    const worker = await foldOn(w, onWorker, c)
    const local = await foldOn(p, inProcess, c)
    expect(worker).toEqual(local)
    const out = (worker.outcome as { state: { out: { resultRef: string; derivationRef: string; stdoutRef: string } } }).state.out
    for (const ref of [out.resultRef, out.derivationRef, out.stdoutRef]) {
      expect(await w.cas.get(ref.slice('cas:sha256-'.length), 'public'), ref).not.toBeNull()
    }
    expect(host.poolStats().inProcessCalls).toBe(0)
  }, 120_000)

  it('a WASI job asking the log (topicQuery host read) gets the same answers, output and fuel on a worker as in process; a refused query too', async () => {
    const s = await programSetup()
    const REFUSER = `export default { reduce(state) { return { ok: true, state }; }, query(state, q) { throw new Error('refused ' + q.key); } };`
    const refuser = (await putPackageDag(s.cas, { name: 'test/refuser', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': REFUSER }, exports: { '.': 'index.mjs' }, builtins: [] }, 'public')).ref
    // Two topics still in storage: one is loaded when it is asked for, one cannot be
    const view = (): DeriveView => ({
      topics: readable({ topics: { kv: { n: 7 }, raw: { b: 1 } }, paged: () => ({ stored: paged({ c: 3 }), lost: unreadable() }) }),
      topicBindings: { kv: { module: s.counter.module }, refuser: { module: refuser } },
      imports: {},
    })
    // A bound topic through its program; an unbound one (its raw state, or none); a query its program refuses
    const queries: Record<string, [string, string]> = { bound: ['kv', '{}'], unbound: ['raw', '{}'], absent: ['missing', '{}'], refused: ['refuser', '{"key":"x"}'], stored: ['stored', '{}'], lost: ['lost', '{}'] }
    const fns: Record<string, string> = {}
    for (const [name, [topic, query]] of Object.entries(queries)) {
      fns[name] = await putWasiProcV3Descriptor(s.cas, {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, queriesLog: true,
        program: `cas:sha256-${await s.cas.put(wasiLogQueryWasm(topic, query), [], 'public')}`,
        maxMemoryBytes: 2 * 1024 * 1024, maxFuel: 10_000_000,
      })
    }
    const run = async (sandbox: ReducerSandbox) => {
      const table = new DerivationTable({ cas: s.cas, sandbox, allowed: new Set(Object.values(fns)), policy: { mode: 'execute' }, logId: LOG_ID })
      const out: Record<string, unknown> = {}
      for (const [name, fn] of Object.entries(fns)) {
        const request = { fn, inputs: { args: ['main'], timeMs: 1, intentId: '3'.repeat(64) }, context: null }
        clearPureWasiProcV3Memo()
        // A job that throws is compared by its error, as `foldOn` compares a fold's
        try {
          const v = view()
          await table.resolve(request, v)
          out[name] = table.answer(request, v)
        } catch (error) {
          out[name] = { thrown: (error as Error).name, message: (error as Error).message }
        }
      }
      return out
    }
    const inProcess = new QuickJsSandbox()
    sandboxes.push(inProcess)
    const reference = await run(inProcess)
    const host = await readyWorkerHost()
    const onWorker = host.sandbox({})
    sandboxes.push(onWorker)
    const before = host.poolStats()
    const runsBefore = wasiRuns()
    expect(await run(onWorker)).toEqual(reference)
    // Six jobs and the two queries a program answers ran on workers, none in process; each job's program really ran
    const runsAfter = wasiRuns()
    expect([runsAfter.ran - runsBefore.ran, runsAfter.memo - runsBefore.memo]).toEqual([6, 0])
    const after = host.poolStats()
    expect(after.workerCalls - before.workerCalls).toBe(8)
    expect(after.inProcessCalls).toBe(before.inProcessCalls)

    const stdout = (name: string): unknown => JSON.parse((reference[name] as { output: { stdout: string } }).output.stdout)
    expect(stdout('bound')).toEqual({ ok: true, value: { n: 7 } })
    expect(stdout('unbound')).toEqual({ ok: true, value: { b: 1 } })
    expect(stdout('absent')).toEqual({ ok: true, value: null })
    expect(stdout('stored')).toEqual({ ok: true, value: { c: 3 } })
    expect(reference['lost']).toMatchObject({ thrown: expect.any(String), message: expect.stringContaining('NOT_NOW') })
    expect(stdout('refused')).toEqual({ ok: false, error: expect.stringContaining('refused x') })
    expect((reference['bound'] as { output: { usage: { wasmOps: number } } }).output.usage.wasmOps).toBeGreaterThan(0)
  }, 120_000)

  it('a machine derivation on a worker loads chronolog:machine through the session runtime: its state and use show there', async () => {
    const { BuiltinRuntime } = await import('@chronolog/materializer/builtin-runtime')
    const { machineProvider } = await import('../../peer-session/src/machine-provider.js')
    // A CAS each, so each table runs the derivation itself
    const setups = [await programSetup(), await programSetup()]
    const c = CASES['derive-enabled binding']!
    const runtime = new BuiltinRuntime({ prefetch: false, providers: [machineProvider()] })
    const phases: string[] = []
    runtime.subscribe(states => { for (const st of states) if (st.builtin === 'chronolog:machine') phases.push(st.phase) })
    const host = await readyWorkerHost()
    const onWorker = host.sandbox({ builtins: runtime })
    sandboxes.push(onWorker)
    const inProcess = new QuickJsSandbox()
    sandboxes.push(inProcess)
    expect(await foldOn(setups[0]!, onWorker, c)).toEqual(await foldOn(setups[1]!, inProcess, c))
    // The worker's import of the machine loaded it through the session's runtime: ready, used on the log, its phases seen
    expect(runtime.ready('chronolog:machine')).toBeDefined()
    expect(runtime.usedBy(LOG_ID)).toContain('chronolog:machine')
    expect(phases).toEqual(expect.arrayContaining(['fetching', 'ready']))
    expect(host.poolStats().inProcessCalls).toBe(0)
  }, 120_000)

  it('a machine run on a worker reports the pages it touched, as in process: the same answer and the same advice', async () => {
    const { BuiltinRuntime } = await import('@chronolog/materializer/builtin-runtime')
    const { machineProvider } = await import('../../peer-session/src/machine-provider.js')
    // A guest that counts in x5 and stores the count to RAM_BASE + 256: it touches the first pages alone
    const program = new Uint8Array(new Uint32Array([0x00000317, 0x00128293, 0x10533023, 0xff9ff06f]).buffer)
    const host = `import { open } from 'chronolog:machine';
export default {
  derive({ inputs, emulator }) {
    const m = open({ emulator, snapshot: null, ramRoot: inputs.ramRoot, ramSize: 1048576 });
    m.step(inputs.cycles);
    const roots = m.checkpoint();
    m.close();
    return { output: roots, reads: {} };
  },
  query() { return true; },
};`
    const run = async (sandbox: ReducerSandbox) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const emulator = await cas.put(EMULATOR, [], 'public')
      const fn = await putMachineDescriptor(cas, {
        format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: `cas:sha256-${emulator}`, builtin: MACHINE_BUILTIN_ID,
        host: { module: `cas:sha256-${await cas.put(utf8(host), [], 'public')}`, imports: {} }, maxRamBytes: 1 << 20, maxFuel: 1_000_000,
      })
      const ram = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: MACHINE_PAGE_SIZE, onMissingCas: h => { throw new Error(`missing ${h}`) } })
      ram.writeFrom(0, program)
      ram.writeFrom((1 << 20) - MACHINE_PAGE_SIZE, new Uint8Array(MACHINE_PAGE_SIZE))
      const request = { fn, inputs: { ramRoot: `cas:sha256-${ram.commit()}`, cycles: 2000 }, context: null }
      const table = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' }, logId: LOG_ID })
      await table.resolve(request)
      const answer = table.known(request)!
      const advice = answer.hotPagesRef === undefined ? null : new TextDecoder().decode((await cas.get(answer.hotPagesRef.slice('cas:sha256-'.length), 'public'))!.bytes)
      return { outputRoot: answer.outputRoot, advice }
    }
    const pool = await readyWorkerHost()
    const onWorker = pool.sandbox({ builtins: new BuiltinRuntime({ prefetch: false, providers: [machineProvider()] }) })
    sandboxes.push(onWorker)
    const inProcess = new QuickJsSandbox()
    sandboxes.push(inProcess)
    const reference = await run(inProcess)
    expect(reference.advice).not.toBeNull()
    // The sets cross back with the call's answer: a callback cannot be posted to a worker
    expect(await run(onWorker)).toEqual(reference)
    expect(pool.poolStats().inProcessCalls).toBe(0)
  }, 120_000)
})

describe('jets on workers: the session registry decides, a worker runs them', () => {
  /** The spin program's hash, a registry (audit rate `rate`) and a worker sandbox using it. */
  async function jetted(s: Setup, rate = 0) {
    const programHash = await s.cas.put(wasiSpinWasm('hello from wasi', 1_000), [], 'public')
    const divergences: unknown[] = []
    const registry = new JetRegistry({ auditSampleRate: rate, onDivergence: d => { divergences.push(d) } })
    const host = await readyWorkerHost()
    const sandbox = host.sandbox({ jetRegistry: registry })
    sandboxes.push(sandbox)
    return { programHash, registry, host, sandbox, divergences }
  }

  /**
   * Fold the wasi-proc-v3 case with fresh inputs (no thread's pure memo holds its run): canonically
   * in process (the reference), then on `sandbox`. What the second fold did: its result, the jet's
   * runs, which engines really ran the program (`engine`: through a jet; `canonical`), its memo
   * hits, and the calls each side ran.
   */
  async function foldJetted(s: Setup, host: WorkerReducerHost, sandbox: ReducerSandbox) {
    const c = fresh(CASES['wasi-proc-v3 derivation']!)
    const inProcess = new QuickJsSandbox()
    sandboxes.push(inProcess)
    clearPureWasiProcV3Memo()
    const reference = await foldOn(s, inProcess, c)
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    const before = host.poolStats()
    const result = await foldOn(s, sandbox, c)
    const after = host.poolStats()
    const counters = perfCounters()
    const runs = wasiRuns()
    return {
      reference,
      run: {
        result, jetRuns: counters['test.jet.invoke'] ?? 0, hits: counters['jet.hit'] ?? 0, audits: counters['jet.audit'] ?? 0,
        engine: runs.engine, canonical: runs.ran - runs.engine, memo: runs.memo,
        workerCalls: after.workerCalls - before.workerCalls, inProcessCalls: after.inProcessCalls - before.inProcessCalls,
      },
    }
  }

  it('a wasi-proc-v3 job runs its jet on a worker with the outcome, fuel and meter of a canonical run; quarantined, it runs canonical there', async () => {
    const s = await programSetup()
    const j = await jetted(s)
    registerSpinJet(j.registry, j.programHash)
    // The reduce and the job both ran on workers, the job through the jet
    const first = await foldJetted(s, j.host, j.sandbox)
    expect(first.run).toEqual({ result: first.reference, jetRuns: 1, hits: 1, audits: 0, engine: 1, canonical: 0, memo: 0, workerCalls: 2, inProcessCalls: 0 })
    expect(j.registry.diagnostics().hits).toBe(1)

    // Nearest contrast: quarantined at the session, the jet is not sent; the job runs canonical on a worker
    j.registry.quarantine('spin-v3', 'test')
    const second = await foldJetted(s, j.host, j.sandbox)
    expect(second.run).toEqual({ result: second.reference, jetRuns: 0, hits: 0, audits: 0, engine: 0, canonical: 1, memo: 0, workerCalls: 2, inProcessCalls: 0 })
  }, 120_000)

  it('a divergence a worker audit finds quarantines the jet at the session, with the canonical answer; the next job runs canonical', async () => {
    const s = await programSetup()
    const j = await jetted(s, 1)
    registerSpinJet(j.registry, j.programHash, { diverge: true })
    // The jet ran, and its audit ran the program canonically: the canonical answer is the result
    const audited = await foldJetted(s, j.host, j.sandbox)
    expect(audited.run).toEqual({ result: audited.reference, jetRuns: 1, hits: 1, audits: 1, engine: 1, canonical: 1, memo: 0, workerCalls: 2, inProcessCalls: 0 })
    expect(j.registry.isQuarantined('spin-v3')).toBe(true)
    expect(j.divergences).toEqual([expect.objectContaining({ jetId: 'spin-v3', programHash: j.programHash, profileId: WASI_PROC_V3_PROFILE })])
    expect(j.registry.diagnostics()).toMatchObject({ audits: 1, hits: 1 })
    const next = await foldJetted(s, j.host, j.sandbox)
    expect(next.run).toEqual({ result: next.reference, jetRuns: 0, hits: 0, audits: 0, engine: 0, canonical: 1, memo: 0, workerCalls: 2, inProcessCalls: 0 })
  }, 120_000)

  it('a wasi-proc-v3 jet that is not worker-safe runs its job here; once quarantined the job goes to a worker', async () => {
    const s = await programSetup()
    const j = await jetted(s)
    registerSpinJet(j.registry, j.programHash, { sessionOnly: true })
    // Only the reduce crossed to a worker; the job ran on this thread, through the jet
    const here = await foldJetted(s, j.host, j.sandbox)
    expect(here.run).toEqual({ result: here.reference, jetRuns: 1, hits: 1, audits: 0, engine: 1, canonical: 0, memo: 0, workerCalls: 1, inProcessCalls: 0 })
    j.registry.quarantine('spin-v3', 'test')
    const there = await foldJetted(s, j.host, j.sandbox)
    expect(there.run).toEqual({ result: there.reference, jetRuns: 0, hits: 0, audits: 0, engine: 0, canonical: 1, memo: 0, workerCalls: 2, inProcessCalls: 0 })
  }, 120_000)

  it('a sandbox holding a live machine jet that is not worker-safe runs its calls in process; a worker-safe one, or a quarantined one, on a worker', async () => {
    const s = await programSetup()
    const c = CASES['plain write']!
    const host = await readyWorkerHost()
    const bare = new QuickJsSandbox()
    sandboxes.push(bare)
    const reference = await foldOn(s, bare, c)
    const on = async (registry: JetRegistry) => {
      const sandbox = host.sandbox({ jetRegistry: registry })
      sandboxes.push(sandbox)
      const { inProcessCalls, workerCalls } = host.poolStats()
      expect(await foldOn(s, sandbox, c)).toEqual(reference)
      const after = host.poolStats()
      return { inProcess: after.inProcessCalls - inProcessCalls, onWorker: after.workerCalls - workerCalls }
    }
    const sessionOnly = new JetRegistry()
    registerIdleMachineJet(sessionOnly, false)
    expect(await on(sessionOnly)).toEqual({ inProcess: 1, onWorker: 0 })
    sessionOnly.quarantine('riscv-test', 'test')
    expect(await on(sessionOnly)).toEqual({ inProcess: 0, onWorker: 1 })
    const workerSafe = new JetRegistry()
    registerIdleMachineJet(workerSafe, true)
    expect(await on(workerSafe)).toEqual({ inProcess: 0, onWorker: 1 })
  }, 120_000)
})

// ---------------------------------------------------------------------------------------------
// 2. End to end through LogSession folds
// ---------------------------------------------------------------------------------------------

describe('LogSession folds on a worker host agree with in-process folds', () => {
  it('a write, a derivation and a durable local-view read refused alike, to the same state root', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['kv', 'calc', 'viewer'] }] })
    const s = await programSetup()
    const KV = `export default { reduce(state, tx) { return { ok: true, state: { b: tx.payload.b } }; }, query(state) { return state; } };`
    const kv = (await putPackageDag(s.cas, { name: 'test/kv', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': KV }, exports: { '.': 'index.mjs' }, builtins: [] }, 'public')).ref
    const writerSandbox = new QuickJsSandbox()
    sandboxes.push(writerSandbox)
    const writer = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas: s.cas, sandbox: writerSandbox, derive: { policy: { mode: 'execute' }, attest: false } } })
    await writer.bootFromHost()
    for (const [topic, module, config] of [['kv', kv, {}], ['calc', s.deriver.module, { derive: { descriptors: [s.descriptor] } }], ['viewer', s.viewer.module, {}]] as const) {
      expect((await writer.bindTopic({ domain: 'app', topic, module, imports: {}, config })).ok, topic).toBe(true)
    }
    const ids: string[] = []
    const base = Date.now()
    ids.push((await writer.authorCommand({ domain: 'app', topic: 'kv', command: 'set', input: { b: 10 }, authorTimeMs: base + 1 })).factId)
    ids.push((await writer.authorCommand({ domain: 'app', topic: 'calc', command: 'calc', input: { a: 5, spin: 10 }, authorTimeMs: base + 2 })).factId)
    ids.push((await writer.authorCommand({ domain: 'app', topic: 'viewer', command: 'read', input: { path: '/etc/motd' }, authorTimeMs: base + 3 })).factId)
    await writer.syncWithHost()
    const engine = writer.getEngine('app')
    expect(engine.getTopicState('calc')).toMatchObject({ out: { sum: 15 } })
    // The kernel refuses a durable local-view read; the reader catches nothing and records the error it saw
    expect(engine.getTopicState('viewer')).toMatchObject({ seen: [{ path: '/etc/motd', entry: null, caught: expect.stringContaining('LOCAL_VIEW_IN_DURABLE_REDUCE') }] })

    const host = await readyWorkerHost()
    const sandbox = host.sandbox({})
    sandboxes.push(sandbox)
    const reader = new LogSession({ logId: genesis.logId, identity: createLogIdentity(), host: service, domains: genesis.domains,
      modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox, derive: { policy: { mode: 'execute' }, attest: false } } })
    await reader.bootFromHost()
    await reader.syncWithHost()
    const onWorker = reader.getEngine('app')
    for (const id of ids) expect(onWorker.getOutcome(id, 0)).toEqual(engine.getOutcome(id, 0))
    for (const topic of ['kv', 'calc', 'viewer']) expect([topic, onWorker.getTopicState(topic)]).toEqual([topic, engine.getTopicState(topic)])
    expect(onWorker.computeStateRoot()).toBe(engine.computeStateRoot())
    expect(host.poolStats().inProcessCalls).toBe(0)
  }, 180_000)
})

// ---------------------------------------------------------------------------------------------
// 3. Branch read ACL (in process)
// ---------------------------------------------------------------------------------------------

const ADMIN_GRANTS = ['administrator', 'publisher', 'writer', 'reader', 'member']
const MEMBER_GRANTS = ['writer', 'reader', 'member']
const pks = ['aa', 'bb', 'cc', 'dd'].map(b => b.repeat(1952))
const accounts = ['acc-1', 'acc-2', 'acc-3']
const groups = ['eng', 'Ops', 'design', 'VIP']
const links = ['lnk-1', 'lnk-2']
const invites = ['11111111111111111111111111111111', '22222222222222222222222222222222']
const branchNames = ['main', 'preview', 'alice', 'team', 'hidden-x']

const policyArb: fc.Arbitrary<BranchPolicyLike> = fc.record({
  kind: fc.constantFrom<'shared' | 'personal'>('shared', 'personal'),
  owner: fc.option(fc.record({
    accountId: fc.option(fc.constantFrom(...accounts), { nil: undefined }),
    publicKey: fc.option(fc.constantFrom(...pks), { nil: undefined }),
  }), { nil: undefined }),
  read: fc.record({
    mode: fc.constantFrom<'all' | 'members' | 'restricted'>('all', 'members', 'restricted'),
    keys: fc.subarray(pks),
    accounts: fc.subarray(accounts),
    links: fc.subarray([...links, ...invites.map(i => `invite:${i}`)]),
    groups: fc.subarray(groups),
    hidden: fc.boolean(),
  }),
}).map(r => ({
  kind: r.kind,
  ...(r.owner === undefined ? {} : { owner: {
    ...(r.owner.accountId === undefined ? {} : { accountId: r.owner.accountId }),
    ...(r.owner.publicKey === undefined ? {} : { publicKey: r.owner.publicKey }),
  } }),
  read: r.read,
}))

const memberArb: fc.Arbitrary<BranchAdmissionMemberLike> = fc.record({
  publicKey: fc.constantFrom(...pks),
  administrator: fc.boolean(),
  attested: fc.option(fc.record({
    accountId: fc.option(fc.constantFrom(...accounts), { nil: undefined }),
    groups: fc.subarray(groups),
  }), { nil: undefined }),
}).map(m => ({
  publicKey: m.publicKey,
  administrator: m.administrator,
  ...(m.attested === undefined ? {} : { attested: {
    ...(m.attested.accountId === undefined ? {} : { accountId: m.attested.accountId }),
    attestation: { payload: { publicKey: m.publicKey, groups: m.attested.groups } },
  } }),
}))

const principalArb: fc.Arbitrary<BranchReadPrincipal> = fc.record({
  accountId: fc.option(fc.constantFrom(...accounts), { nil: null }),
  keys: fc.subarray(pks),
  linkId: fc.option(fc.constantFrom(...links), { nil: null }),
  inviteIds: fc.subarray(invites),
  isOwner: fc.boolean(),
  isAnonymous: fc.boolean(),
})

const routeTargets = [...accounts.map(a => `account:${a}`), ...pks.map(k => `pk:${k}`), ...invites.map(i => `invite:${i}`), ...links.map(l => `link:${l}`)]

const caseArb = fc.record({
  members: fc.array(memberArb, { minLength: 0, maxLength: 4 }),
  defaultBranch: fc.constantFrom('main', 'preview'),
  branches: fc.array(fc.tuple(fc.constantFrom(...branchNames), policyArb), { minLength: 1, maxLength: 5 }),
  routes: fc.array(fc.tuple(fc.constantFrom(...routeTargets), fc.constantFrom(...branchNames, 'nonexistent')), { minLength: 0, maxLength: 6 }),
  principal: principalArb,
  queryBranch: fc.constantFrom(...branchNames, 'missing-branch', 'toString'),
  availableBranches: fc.option(fc.subarray(branchNames), { nil: undefined }),
})

/** The `$publications` state and the TS view of the same branches and routes. */
function publicationsState(defaultBranch: string, branches: readonly (readonly [string, BranchPolicyLike])[], routes: readonly (readonly [string, string])[]) {
  const stored: Record<string, JsonValue> = {}
  const ts: Record<string, { readonly policy?: BranchPolicyLike }> = {}
  for (const [name, policy] of branches) {
    stored[name] = { name, revision: 0, current: null, history: [], policy: policy as unknown as JsonValue }
    ts[name] = { policy }
  }
  const routeMap: Record<string, string> = {}
  for (const [target, branch] of routes) routeMap[target] = branch
  const state = { format: 'chronolog-publications/v2', defaultBranch, branches: stored, routes: routeMap } as unknown as JsonValue
  return { state, ts: { defaultBranch, branches: ts, routes: routeMap } satisfies BranchStateLike }
}

describe('branch read ACL: TypeScript and chronolog/publications in QuickJS answer alike on page logs', () => {
  /** A query of the publications program in the invocation shape of a page-log fold (`log-programs.ts`). */
  async function publications() {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const sandbox = new QuickJsSandbox()
    sandboxes.push(sandbox)
    return async (state: JsonValue, payload: JsonValue, opts: { grants: Record<string, readonly string[]> }) => {
      const res = await sandbox.invoke({
        imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID },
        moduleSpecifier: 'chronolog/publications', exportName: 'signedReleases', method: 'query', logId: LOG_ID,
        state, payload, topics: {}, authorityGrants: opts.grants,
        cas, casPartition: 'public', readOnly: true, publicOnly: false, executionState: null,
        maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 5_000_000,
      })
      if (!res.ok) throw new Error(`${res.code}: ${res.detail ?? ''}`)
      return res.value
    }
  }

  it('hides prototype-property branch names in both, and never routes to one', async () => {
    const query = await publications()
    const { state, ts } = publicationsState('main', [['main', { kind: 'shared', read: { mode: 'all' } }]], [['account:evil', 'toString']])
    const admission = branchAdmissionFromMembers([])
    for (const bad of ['toString', 'constructor', '__proto__', 'valueOf', 'hasOwnProperty']) {
      expect(evaluateBranchRead(ts, bad, {}, admission)).toEqual({ allowed: false, hidden: true })
      expect(await query(state, { kind: 'canRead', branch: bad, principal: {} }, { grants: {} })).toEqual({ allowed: false, hidden: true })
      expect(await query(state, { branch: bad }, { grants: {} })).toMatchObject({ revision: 0, current: null })
    }
    // The nearest accepted read: the existing branch is readable to anyone in both
    expect(evaluateBranchRead(ts, 'main', {}, admission)).toEqual({ allowed: true, hidden: false })
    expect(await query(state, { kind: 'canRead', branch: 'main', principal: {} }, { grants: {} })).toEqual({ allowed: true, hidden: false })
    const evil = { accountId: 'evil' }
    expect(resolveBranchForPrincipal(ts, evil, admission).branch).toBe('main')
    expect(await query(state, { kind: 'resolveBranch', principal: evil }, { grants: {} })).toEqual(resolveBranchForPrincipal(ts, evil, admission))
  })

  it('fast-check: canRead and resolveBranch match 1-to-1 across random policies, members, grants and principals', async () => {
    const query = await publications()
    await fc.assert(fc.asyncProperty(caseArb, async scenario => {
      const byKey = new Map<string, BranchAdmissionMemberLike>()
      for (const m of scenario.members) byKey.set(m.publicKey, m)
      const members = [...byKey.values()]
      const { state, ts } = publicationsState(scenario.defaultBranch, scenario.branches, scenario.routes)
      // The authority answers ctx.can: an administrator holds `administrator`, as a page log grants it
      const grants = Object.fromEntries(members.map(m => [m.publicKey, m.administrator === true ? ADMIN_GRANTS : MEMBER_GRANTS]))
      // What a page-log program knows of them: who administers (ctx.can), no attested account or group
      const admission = branchAdmissionFromMembers(members.map(m => ({ publicKey: m.publicKey, administrator: m.administrator === true })))
      const principal = scenario.principal as unknown as JsonValue
      expect(await query(state, { kind: 'canRead', branch: scenario.queryBranch, principal }, { grants }))
        .toEqual(evaluateBranchRead(ts, scenario.queryBranch, scenario.principal, admission))
      expect(await query(state, {
        kind: 'resolveBranch', principal, ...(scenario.availableBranches === undefined ? {} : { availableBranches: scenario.availableBranches }),
      }, { grants })).toEqual(resolveBranchForPrincipal(ts, scenario.principal, admission, scenario.availableBranches))
    }), { numRuns: 40, seed: 20261130 })
  }, 120_000)

  it('end to end on a page log: the bound program answers as TypeScript over the log\'s own authority', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), writer = createLogIdentity(), outsider = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['releases'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    sandboxes.push(sandbox)
    const session = await LogSession.open({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
    await session.bootFromHost()
    const imports = await seedStandardModules(cas)
    const { state, ts } = publicationsState('main', [
      ['main', { kind: 'shared', read: { mode: 'restricted', keys: [writer.publicKeyHex] } }],
      ['team', { kind: 'shared', read: { mode: 'members', hidden: true } }],
      ['alice', { kind: 'personal', owner: { accountId: 'acc-1' }, read: { mode: 'restricted', groups: ['eng'] } }],
    ], [['account:acc-1', 'alice'], [`pk:${outsider.publicKeyHex}`, 'team']])
    expect((await session.bindTopic({ domain: 'app', topic: 'releases', module: imports['chronolog/publications']!, exportName: 'signedReleases', imports, initialState: state })).ok).toBe(true)
    await session.syncWithHost()
    // The page log grants the creator administration; its programs see no admitted records
    const admission = branchAdmissionFromMembers([{ publicKey: owner.publicKeyHex, administrator: true }])
    const principals: BranchReadPrincipal[] = [
      { keys: [owner.publicKeyHex] }, { keys: [writer.publicKeyHex] }, { keys: [outsider.publicKeyHex] },
      { accountId: 'acc-1', keys: [] }, { keys: [], isAnonymous: true }, {},
    ]
    const answers: unknown[] = []
    for (const principal of principals) {
      for (const branch of ['main', 'team', 'alice', 'toString']) {
        const got = await session.query('app', 'releases', { kind: 'canRead', branch, principal })
        expect(got).toEqual(evaluateBranchRead(ts, branch, principal, admission))
        answers.push(got)
      }
      expect(await session.query('app', 'releases', { kind: 'resolveBranch', principal })).toEqual(resolveBranchForPrincipal(ts, principal, admission))
    }
    // The nearest refusals hold on the log: an outsider key is refused the restricted branch the
    // owner reads. A page log gives programs no admitted records, so a `groups` read policy
    // grants nobody (no attested groups to match) while its owner account still reads it
    expect(await session.query('app', 'releases', { kind: 'canRead', branch: 'main', principal: { keys: [outsider.publicKeyHex] } })).toEqual({ allowed: false, hidden: false })
    expect(await session.query('app', 'releases', { kind: 'canRead', branch: 'main', principal: { keys: [owner.publicKeyHex] } })).toEqual({ allowed: true, hidden: false })
    expect(await session.query('app', 'releases', { kind: 'canRead', branch: 'alice', principal: { keys: [writer.publicKeyHex] } })).toEqual({ allowed: false, hidden: false })
    expect(await session.query('app', 'releases', { kind: 'canRead', branch: 'alice', principal: { accountId: 'acc-1', keys: [] } })).toEqual({ allowed: true, hidden: false })
    expect(answers).toContainEqual({ allowed: false, hidden: true })
  }, 120_000)
})

// ---------------------------------------------------------------------------------------------
// 4. Closed imports across a worker host and the in-process sandbox
// ---------------------------------------------------------------------------------------------

describe('closed imports: a worker-hosted fold and an in-process fold of the same facts agree', () => {
  it('direct, transitive package dependencies and nested ctx.query; an import outside the closed set is refused alike', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [
      { domain: 'app', isDefaultDomain: true, topics: ['openLeak', 'closedLeak', 'closedOk', 'caller'] },
    ] })
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const std = await seedStandardModules(cas)
    const ambient = 'cas:sha256-' + await cas.put(utf8('export const secret = "AMBIENT_OK";'), [], 'public')
    const leaker = await putPackageDag(cas, {
      name: 'ambient-leaker',
      files: { 'index.js': `import { secret } from '@app/ambient';
        export default {
          reduce(state, tx) { return { ok: true, state: { v: secret + ':' + String(tx.payload) } }; },
          query(state) { return { secret, state }; },
        };` },
      exports: { '.': 'index.js' },
    })
    const helper = await putPackageDag(cas, {
      name: 'closed-helper',
      files: { 'index.js': `import { validate } from 'chronolog/schema';
        export function checkDelta(input) {
          return validate({ type: 'object', properties: { delta: { type: 'number' } }, required: ['delta'] }, input);
        }` },
      exports: { '.': 'index.js' },
      dependencies: { 'chronolog/schema': std['chronolog/schema']! },
    })
    const closed = await putPackageDag(cas, {
      name: 'closed-self-contained-pinned',
      files: { 'index.js': `import { checkDelta } from 'closed-helper';
        export default {
          reduce(state, tx) {
            const cur = state || { count: 0, log: [] };
            const v = checkDelta(tx.payload);
            if (!v.ok) return v;
            const n = Number(tx.payload.delta);
            return { ok: true, state: { count: cur.count + n, log: cur.log.concat([n]) } };
          },
          query(state, input) { const cur = state || { count: 0, log: [] }; return input && input.kind === 'sum' ? cur.count : cur; },
        };` },
      exports: { '.': 'index.js' },
      dependencies: { 'closed-helper': helper.ref },
    })
    const caller = 'cas:sha256-' + await cas.put(utf8(`export default {
      reduce(state, tx, ctx) {
        if (tx.payload === 'call-closed-leaker') return { ok: true, state: { res: ctx.query('closedLeak', null) } };
        if (tx.payload === 'call-closed-ok') return { ok: true, state: { res: ctx.query('closedOk', { kind: 'sum' }) } };
        return { ok: true, state: { res: ctx.query('openLeak', null) } };
      },
      query(state) { return state; },
    };`), [], 'public')

    const writerSandbox = new QuickJsSandbox()
    sandboxes.push(writerSandbox)
    const writer = await LogSession.open({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: writerSandbox } })
    await writer.bootFromHost()
    // The binding's import map is the whole world of its program: the open binding names
    // `@app/ambient`, the closed one does not; the closed package brings its own dependencies
    for (const [topic, module, imports] of [
      ['openLeak', leaker.ref, { '@app/ambient': ambient }],
      ['closedLeak', leaker.ref, {}],
      ['closedOk', closed.ref, {}],
      ['caller', caller, {}],
    ] as const) {
      expect((await writer.bindTopic({ domain: 'app', topic, module, imports, initialState: topic === 'closedOk' ? { count: 0, log: [] } : null })).ok, topic).toBe(true)
    }
    const base = Date.now()
    const steps = [
      { topic: 'openLeak', input: 'hi', rejected: false },
      { topic: 'closedLeak', input: 'hi', rejected: true },
      { topic: 'closedOk', input: { delta: 7 }, rejected: false },
      { topic: 'closedOk', input: { nope: 1 }, rejected: true },
      { topic: 'caller', input: 'call-open', rejected: false },
      { topic: 'caller', input: 'call-closed-ok', rejected: false },
      { topic: 'caller', input: 'call-closed-leaker', rejected: true },
    ]
    const ids: string[] = []
    for (const [i, step] of steps.entries()) {
      const res = await writer.authorCommand({ domain: 'app', topic: step.topic, command: 'do', input: step.input, authorTimeMs: base + i })
      ids.push(res.factId)
    }
    await writer.syncWithHost()

    const workerHost = await readyWorkerHost()
    const workerSandbox = workerHost.sandbox({})
    sandboxes.push(workerSandbox)
    const onWorker = await LogSession.open({ logId: genesis.logId, identity: createLogIdentity(), host, domains: genesis.domains,
      modules: { cas: new ContentAddressedStore({ store }), sandbox: workerSandbox } })
    await onWorker.bootFromHost()
    await onWorker.syncWithHost()

    const engines = [writer.getEngine('app'), onWorker.getEngine('app')]
    for (const [i, step] of steps.entries()) {
      const [inProc, worker] = engines.map(e => e.getOutcome(ids[i]!, 0))
      expect(worker, `${step.topic} ${JSON.stringify(step.input)}`).toEqual(inProc)
      expect(inProc?.status, `${step.topic} ${JSON.stringify(step.input)}: ${inProc?.reason ?? ''}`).toBe(step.rejected ? 'rejected' : 'accepted')
    }
    // An import outside the closed set fails to load; the nested query of it fails the caller alike
    expect(engines[0]!.getOutcome(ids[1]!, 0)?.reason).toMatch(/^vm:module_load_error/u)
    expect(engines[0]!.getOutcome(ids[3]!, 0)?.reason).toMatch(/^schema:required/u)
    expect(engines[0]!.getOutcome(ids[6]!, 0)?.reason).toMatch(/TOPIC_QUERY_FAILED:vm:module_load_error/u)
    for (const topic of ['openLeak', 'closedLeak', 'closedOk', 'caller']) {
      expect([topic, engines[1]!.getTopicState(topic)]).toEqual([topic, engines[0]!.getTopicState(topic)])
    }
    expect(engines[0]!.getTopicState('openLeak')).toEqual({ v: 'AMBIENT_OK:hi' })
    expect(engines[0]!.getTopicState('caller')).toEqual({ res: 7 })
    expect(await onWorker.query('app', 'closedOk', { kind: 'sum' })).toBe(7)
    expect(engines[1]!.computeStateRoot()).toBe(engines[0]!.computeStateRoot())
    expect([workerHost.workersReady, workerHost.degraded, workerHost.poolStats().inProcessCalls]).toEqual([true, false, 0])
  }, 120_000)
})
