// A domain that an earlier version could not fold goes on once a device runs this one. Up to 0.3.5 a
// program that printed bytes that are no text, crashed, or was too large once metered had no outcome,
// nor had a file tree run as a program: its write stopped the topic and the finality of the domain, on every device.
import { MemoryBytesStore, ContentAddressedStore, casRef, putBlobDag, putPackageDag, putTreeDag } from '@chronolog/records'
import type * as WasiProcV3 from '../../materializer/src/wasi-proc-v3.js'
import { QuickJsSandbox, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, putWasiProcV3Descriptor } from '@chronolog/materializer'
import { expect, it, onTestFinished, vi } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { admitPrincipal, createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

/** While set, a run of any program but the first ends as in 0.3.5: it throws. */
const old = vi.hoisted(() => ({ program: null as string | null }))
vi.mock('../../materializer/src/wasi-proc-v3.js', async original => {
  const module = await original<typeof WasiProcV3>()
  return { ...module, executeWasiProcV3: async (options: Parameters<typeof module.executeWasiProcV3>[0]) => {
    if (old.program !== null && options.descriptor.program !== old.program) throw new Error('Bytes are not valid UTF-8')
    return module.executeWasiProcV3(options)
  } }
})

const SLACK_MS = 1_000
const section = (id: number, body: readonly number[]): number[] => [id, body.length, ...body]
const name = (s: string): number[] => [s.length, ...Buffer.from(s)]
/** A program whose `_start` (function 1) has `body`; function 0 is `fd_write`. */
const program = (body: readonly number[], locals: readonly number[] = [0]): Uint8Array => new Uint8Array([
  0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
  ...section(1, [2, 0x60, 0, 0, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]),
  ...section(2, [1, ...name('wasi_snapshot_preview1'), ...name('fd_write'), 0, 1]),
  ...section(3, [1, 0]), ...section(5, [1, 1, 1, 1]), ...section(7, [2, ...name('_start'), 0, 1, ...name('memory'), 2, 0]),
  ...section(10, [1, body.length + locals.length + 1, ...locals, ...body, 0x0b]),
  // An iovec at 0 naming the two bytes at 16
  ...section(11, [1, 0, 0x41, 0, 0x0b, 18, 16, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe]),
])
const PROGRAMS = {
  good: program([]),
  binary: program([0x41, 1, 0x41, 0, 0x41, 1, 0x41, 8, 0x10, 0, 0x1a]),
  crash: program([0x00]),
  // 50,000 locals, the most an engine takes, before metering adds its own
  large: program([], [1, 0xd0, 0x86, 0x03, 0x7e]),
}

const REDUCER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const { key } = tx.payload, i = ctx.config.programs.indexOf(key);
    if (i < 0) return { ok: true, state: { ...state, [key]: 'no program' } };
    const out = derive({ fn: ctx.config.derive.descriptors[i], inputs: {}, context: { drive: null } });
    return { ok: true, state: { ...state, [key]: out.rejected ?? (out.stdoutRef ? 'bytes' : out.exitCode) } };
  },
  query(state) { return state ?? null; }
};`

it('folds the writes an earlier version stopped at, once a device runs this one: later writes are accepted and final, retained, reopened and on a new device', async () => {
  let ms = Date.now()
  const now = () => ms
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoAnchor: false })
  const owner = createLogIdentity()
  const { logId, domains } = await createLog(host, { creator: owner, creatorAccountId: 'owner',
    finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
    domains: [{ domain: 'd', isDefaultDomain: true, topics: ['runs', 'other'] }] })
  const stores = () => ({ bytes: new MemoryBytesStore(), cas: new MemoryBytesStore() })
  const device = async (identity: ReturnType<typeof createLogIdentity>, kept = stores()) => {
    const sandbox = new QuickJsSandbox()
    onTestFinished(() => { sandbox.dispose() })
    const session = await LogSession.open({ logId, domains, identity, host, now, store: kept.bytes,
      modules: { cas: new ContentAddressedStore({ store: kept.cas }), sandbox, derive: { policy: { mode: 'execute' } } } })
    await session.bootFromHost()
    await session.syncWithHost()
    return session
  }
  const member = async () => {
    const identity = createLogIdentity()
    await admitPrincipal(host, logId, { admitter: owner, principalHex: identity.publicKeyHex, role: 'writer' })
    return identity
  }
  const kept = stores()
  const cas = new ContentAddressedStore({ store: kept.cas })
  const refs = await Promise.all(Object.values(PROGRAMS).map(async bytes => casRef((await putBlobDag(cas, bytes, 'public')).hash)))
  refs.push((await putTreeDag(cas, { 'readme.txt': 'no program' }, 'public')).ref)
  const keys = [...Object.keys(PROGRAMS), 'tree']
  const descriptors = await Promise.all(refs.map(ref => putWasiProcV3Descriptor(cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, maxFuel: 1_000_000, maxMemoryBytes: 1 << 20 })))
  const reducer = await putPackageDag(cas, { name: 'test/runs', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
    files: { 'index.mjs': REDUCER }, builtins: ['chronolog:derive'] }, 'public')
  const writer = await device(owner, kept)
  for (const topic of ['runs', 'other']) {
    expect((await writer.bindTopic({ domain: 'd', topic, module: reducer.ref, imports: {}, config: { topic, programs: keys, derive: { descriptors } } })).ok).toBe(true)
  }
  await writer.syncWithHost()
  const second = await member()
  const other = await device(second)
  const write = async (session: LogSession, topic: string, key: string) => {
    ms += 10
    await session.authorCommand({ domain: 'd', topic, command: 'run', input: { key }, attest: false })
    await session.syncWithHost()
  }
  const settle = async (...sessions: LogSession[]) => {
    ms += 2 * SLACK_MS
    await host.anchor(logId)
    for (const session of sessions) await session.syncWithHost()
  }

  old.program = refs[0]!
  onTestFinished(() => { old.program = null })
  await write(writer, 'runs', 'good')
  await settle(writer, other)
  const before = writer.finality('d').finalCount
  for (const key of ['binary', 'crash', 'large', 'tree']) await write(writer, 'runs', key)
  await write(other, 'other', 'later')
  await settle(writer, other)
  // The log as 0.3.5 leaves it: nothing after the first of them is folded or final
  for (const session of [writer, other]) {
    expect(await session.query('d', 'runs', null)).toEqual({ good: 0 })
    expect(session.interruptedFolds.get('d')?.reason).toBe('host-fault')
    expect(session.finality('d').finalCount).toBe(before)
  }

  old.program = null
  const folded = { good: 0, binary: 'bytes', crash: 'wasi:trapped', large: 'wasi:module_rejected', tree: 'wasi:module_rejected' }
  const reopened = await device(owner, kept)
  await other.syncWithHost()
  await write(reopened, 'runs', 'after')
  await settle(reopened, other)
  const fresh = await device(await member())
  await settle(reopened, other, fresh)
  for (const session of [reopened, other, fresh]) {
    expect(session.interruptedFolds.size).toBe(0)
    expect(await session.query('d', 'runs', null)).toEqual({ ...folded, after: 'no program' })
    expect(await session.query('d', 'other', null)).toEqual({ later: 'no program' })
    // Five writes to `runs` and one to `other` turned final since
    expect(session.finality('d').finalCount).toBe(before + 6)
  }
})
