import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import {
  clearPureWasiProcV3Memo,
  putWasiProcV3Descriptor,
  seedStandardModules,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, putTreeDag } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex?: string } }) => notaryPolicy(service.info().anchorKeyHex!, { slackMs: SLACK_MS, intervalMs: 0 })

function uleb(n: number): number[] {
  const out: number[] = []
  let v = n >>> 0
  do {
    let b = v & 0x7f
    v >>>= 7
    if (v !== 0) b |= 0x80
    out.push(b)
  } while (v !== 0)
  return out
}
function str(s: string): number[] {
  const b = utf8(s)
  return [...uleb(b.byteLength), ...b]
}
function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body]
}
function i32Const(n: number): number[] {
  const out: number[] = [0x41]
  let v = n | 0
  let more = true
  while (more) {
    let b = v & 0x7f
    v >>= 7
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) more = false
    else b |= 0x80
    out.push(b)
  }
  return out
}

/** Wasm tool that reads `/mnt/in.txt`, writes `hello-v3` to `/mnt/out.txt`, and prints the read bytes to stdout. */
function buildVfsCopyWasm(): Uint8Array {
  let cursor = 64
  const alloc = (s: string) => { const b = utf8(s); const ptr = cursor; cursor += b.byteLength + 1; return { ptr, len: b.byteLength } }
  const inP = alloc('/mnt/in.txt')
  const outP = alloc('/mnt/out.txt')
  const outContent = alloc('hello-v3')
  const data = new Uint8Array(cursor)
  data.set(utf8('/mnt/in.txt'), inP.ptr)
  data.set(utf8('/mnt/out.txt'), outP.ptr)
  data.set(utf8('hello-v3'), outContent.ptr)

  const IOV = 0, NIO = 8, FDOUT = 12, BUF = 512
  const body = [
    0,
    // open /mnt/in.txt
    ...i32Const(3), ...i32Const(0), ...i32Const(inP.ptr), ...i32Const(inP.len),
    ...i32Const(0), 0x42, 0, 0x42, 0, ...i32Const(0), ...i32Const(FDOUT), 0x10, 0x02, 0x1a,
    // read into BUF
    ...i32Const(IOV), ...i32Const(BUF), 0x36, 2, 0,
    ...i32Const(IOV + 4), ...i32Const(256), 0x36, 2, 0,
    ...i32Const(FDOUT), 0x28, 2, 0, ...i32Const(IOV), ...i32Const(1), ...i32Const(NIO), 0x10, 0x01, 0x1a,
    ...i32Const(FDOUT), 0x28, 2, 0, 0x10, 0x03, 0x1a,
    // write read bytes to stdout
    ...i32Const(IOV), ...i32Const(BUF), 0x36, 2, 0,
    ...i32Const(IOV + 4), ...i32Const(NIO), 0x28, 2, 0, 0x36, 2, 0,
    ...i32Const(1), ...i32Const(IOV), ...i32Const(1), ...i32Const(NIO), 0x10, 0x00, 0x1a,
    // open /mnt/out.txt (O_CREAT|O_TRUNC) and write 'hello-v3'
    ...i32Const(3), ...i32Const(0), ...i32Const(outP.ptr), ...i32Const(outP.len),
    ...i32Const(9), 0x42, 0, 0x42, 0, ...i32Const(0), ...i32Const(FDOUT), 0x10, 0x02, 0x1a,
    ...i32Const(IOV), ...i32Const(outContent.ptr), 0x36, 2, 0,
    ...i32Const(IOV + 4), ...i32Const(outContent.len), 0x36, 2, 0,
    ...i32Const(FDOUT), 0x28, 2, 0, ...i32Const(IOV), ...i32Const(1), ...i32Const(NIO), 0x10, 0x00, 0x1a,
    ...i32Const(FDOUT), 0x28, 2, 0, 0x10, 0x03, 0x1a,
    0x0b,
  ]
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [
      4,
      0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
      0x60, 0, 0,
      0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f,
      0x60, 1, 0x7f, 1, 0x7f,
    ]),
    ...section(2, [
      4,
      ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 0,
      ...str('wasi_snapshot_preview1'), ...str('fd_read'), 0x00, 0,
      ...str('wasi_snapshot_preview1'), ...str('path_open'), 0x00, 2,
      ...str('wasi_snapshot_preview1'), ...str('fd_close'), 0x00, 3,
    ]),
    ...section(3, [1, 1]),
    ...section(5, [1, 0x01, 1, 2]),
    ...section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 4]),
    ...section(10, [1, ...uleb(body.length), ...body]),
    ...section(11, [1, 0x00, ...i32Const(0), 0x0b, ...uleb(data.byteLength), ...data]),
  ])
}

const TOOL_REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const fn = ctx.config?.derive?.descriptors?.[0];
    const out = derive({
      fn,
      inputs: { args: ['tool'], timeMs: tx.authorTimestampMs, intentId: tx.opId },
      context: { drive: ctx.topic('vfs') },
    });
    if (out.rejected) return { ok: false, code: out.rejected };
    const runs = ((state && state.runs) || 0) + 1;
    return {
      ok: true,
      state: { runs, last: out.stdout, exitCode: out.exitCode, driveOutput: { opId: tx.opId, commands: out.commands } },
    };
  },
  query(state) { return state; },
};
`

describe('wasi-proc-v3 end-to-end on LogApplicationSession', () => {
  it('runs demand-paged WASI tool in a derivation with atomic vfs.applyFrom, local branch preview, and zero-exec trusting replica sync', async context => {
    clearPureWasiProcV3Memo()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: alice, creatorAccountId: 'alice',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs', 'tool'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer', accountId: 'bob' })

    const open = async (id: typeof alice, policy: { mode: 'execute' } | { mode: 'trust'; trustedSigners: Set<string>; threshold: number }, attest: boolean) => {
      const app = await LogApplicationSession.open({
        genesis, identity: id, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
        derive: { policy, attest },
      })
      context.onTestFinished(() => app.close())
      await app.sync()
      return app
    }

    const writer = await open(alice, { mode: 'execute' }, true)
    const truster = await open(bob, { mode: 'trust', trustedSigners: new Set([alice.publicKeyHex]), threshold: 1 }, false)

    const std = await seedStandardModules(writer.cas)
    const wasmRef = casRef(await writer.cas.put(buildVfsCopyWasm(), [], 'public'))
    const descRef = await putWasiProcV3Descriptor(writer.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: wasmRef,
      maxMemoryBytes: 4 * 1024 * 1024,
      maxFuel: 10_000_000,
    })
    const toolModRef = casRef(await writer.cas.put(utf8(TOOL_REDUCER), [], 'public'))
    expect((await writer.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    expect((await writer.session.bindTopic({ domain: 'os', topic: 'tool', module: toolModRef, config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)
    await writer.sync()

    // Seed /in.txt on VFS
    const seedOp = await writer.write('vfs', 'writeFile', { command: 'writeFile', arguments: { path: '/in.txt', text: 'live-prolly-input' } })
    expect((await seedOp.finalized()).outcome).toBe('accepted')

    // A cold unsigned-in reader can run the exact same program, but neither fetched nor produced
    // nodes go to its persistent store or the parent application CAS.
    const readerStore = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({ genesis, host, identity: createLogIdentity(), store: readerStore,
      prefetch: false, syncIntervalMs: 0, derive: { policy: { mode: 'claims-only', trustedSigners: '*', threshold: 1 } },
    })
    context.onTestFinished(() => reader.close())
    await reader.sync()
    const programHash = wasmRef.slice('cas:sha256-'.length)
    expect(await reader.cas.get(programHash, 'public')).toBeNull()
    expect(reader.isWriter()).toBe(false)
    // Its own fold of the log, kept a moment after the sync folds it (`#captureFold`), is written now,
    // not at some point during the scratchpad's run below
    await reader.session.flush()
    const before = await readerStore.entries()
    await expect(reader.branch({ domain: 'os', shared: true, scratchpad: true })).rejects.toThrow('BRANCH_SCRATCHPAD_LOCAL_ONLY')
    const scratch = await reader.branch({ domain: 'os', follow: false, scratchpad: true })
    const submission = { updates: [
      { topic: 'tool', command: 'run', input: {} },
      { topic: 'vfs', input: { command: 'applyFrom', arguments: { topic: 'tool' } } },
    ] }
    const getContent = host.getContent.bind(host)
    // The host withholds the program, asked for or carried in a closure answer.
    const missing = vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, options) =>
      hashes.includes(programHash) ? { nodes: [], absent: [programHash] }
        : await getContent(logId, hashes, options).then(got => ({ ...got, nodes: got.nodes.filter(node => node.hash !== programHash) })))
    try {
      await expect(scratch.submit(submission)).rejects.toMatchObject({ reason: 'missing-content' })
      expect(missing.mock.calls.some(([, hashes]) => hashes.includes(programHash))).toBe(true)
      expect(scratch.pending).toEqual([])
      expect(await readerStore.entries()).toEqual(before)
    } finally { missing.mockRestore() }
    const scratchResult = await scratch.submit(submission)
    expect(scratchResult.accepted).toBe(true)
    expect(await scratch.query('vfs', { query: 'readRange', arguments: { path: '/out.txt', encoding: 'utf8' } })).toMatchObject({ text: 'hello-v3' })
    const scratchRoot = (scratch.topicState('vfs') as { treeRoot: string }).treeRoot.slice('cas:sha256-'.length)
    expect(await reader.cas.get(scratchRoot)).toBeNull()
    expect(await reader.cas.get(programHash, 'public')).toBeNull()
    expect(await readerStore.entries()).toEqual(before)
    expect(await reader.query('vfs', { query: 'stat', arguments: { path: '/out.txt' } })).toBeNull()
    await expect(scratch.publish()).rejects.toThrow('BRANCH_SCRATCHPAD_LOCAL_ONLY')
    await expect(scratch.exportCas!(['not-a-hash'])).rejects.toThrow('BRANCH_EXPORT_INVALID_ROOT')
    await expect(scratch.exportCas!([`cas:sha256-${scratchRoot}`], { maxNodes: 1, maxBytes: 1 })).rejects.toThrow('BRANCH_EXPORT_LIMIT_EXCEEDED')
    const exported = await scratch.exportCas!([`cas:sha256-${scratchRoot}`])
    expect(exported.length).toBeGreaterThan(0)
    expect(exported.some(n => n.hash === scratchRoot)).toBe(true)
    expect(await reader.cas.get(scratchRoot, 'public')).toBeNull()
    expect(await readerStore.entries()).toEqual(before)
    const promotedCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await promotedCas.putManyVerified(exported)
    expect(await promotedCas.get(scratchRoot, 'public')).not.toBeNull()
    await scratch.close()
    await expect(scratch.query('vfs', null)).rejects.toThrow('BRANCH_CLOSED')
    await expect(scratch.exportCas!([`cas:sha256-${scratchRoot}`])).rejects.toThrow('BRANCH_CLOSED')
    // Whatever the reader would keep later it keeps now: still nothing of the scratchpad's
    await reader.session.flush()
    expect(await readerStore.entries()).toEqual(before)

    // Preview on a local branch first: runs real wasi-proc-v3 + vfs.applyFrom without touching parent log!
    const branch = await writer.branch({ domain: 'os' })
    context.onTestFinished(() => branch.close())
    const preview = await branch.submit({
      updates: [
        { topic: 'tool', command: 'run', input: {} },
        { topic: 'vfs', command: 'applyFrom', input: { command: 'applyFrom', arguments: { topic: 'tool' } } },
      ],
    })
    expect(preview.accepted).toBe(true)
    expect(await branch.query('vfs', { query: 'readRange', arguments: { path: '/out.txt', encoding: 'utf8' } })).toMatchObject({ text: 'hello-v3' })
    expect(await writer.query('vfs', { query: 'stat', arguments: { path: '/out.txt' } })).toBeNull()

    // Publish from local branch to the shared log with attestation!
    const published = await branch.publish({ attest: true })
    expect(published).toHaveLength(1)
    await writer.sync()
    expect((await published[0]!.finalized()).outcome).toBe('accepted')
    expect(await writer.query('tool', null)).toMatchObject({ runs: 1, last: 'live-prolly-input', exitCode: 0 })
    expect(await writer.query('vfs', { query: 'readRange', arguments: { path: '/out.txt', encoding: 'utf8' } })).toMatchObject({ text: 'hello-v3' })

    // Trusting replica syncs with ZERO local Wasm execution (program blob never even fetched!)
    await truster.sync()
    expect(await truster.query('tool', null)).toMatchObject({ runs: 1, last: 'live-prolly-input', exitCode: 0 })
    expect(await truster.query('vfs', { query: 'readRange', arguments: { path: '/out.txt', encoding: 'utf8' } })).toMatchObject({ text: 'hello-v3' })
    expect(await truster.cas.get(wasmRef.replace(/^cas:sha256-/u, ''), 'public')).toBeNull()
  }, 30_000)

  it('runs a command once: neither the device that ran it nor one that trusts it runs it again, also after reopening', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity(), bob = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: alice, creatorAccountId: 'alice', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs', 'tool'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer', accountId: 'bob' })
    const stores = new Map([[alice, new MemoryBytesStore()], [bob, new MemoryBytesStore()]])
    const ran = (): number => {
      const counted = perfCounters()
      return (counted['wasi-proc-v3.run.canonical'] ?? 0) + (counted['wasi-proc-v3.run.engine'] ?? 0)
    }
    /** `use` on a session of `id` over its own store, as a page that opens and closes; answers how many programs ran meanwhile. */
    const visit = async (id: typeof alice, use: (app: LogApplicationSession) => Promise<void>): Promise<number> => {
      // Nothing this process remembers may answer in a store's place
      clearPureWasiProcV3Memo()
      const before = ran()
      const app = await LogApplicationSession.open({
        genesis, identity: id, host, store: stores.get(id)!, syncIntervalMs: 0,
        derive: id === alice ? { policy: { mode: 'execute' }, attest: true } : { policy: { mode: 'trust', trustedSigners: new Set([alice.publicKeyHex]), threshold: 1 }, attest: false },
      })
      try {
        await app.sync()
        await use(app)
        await app.session.flush()
      } finally { await app.close() }
      return ran() - before
    }
    const shown = async (app: LogApplicationSession): Promise<void> => {
      expect(await app.query('tool', null)).toMatchObject({ runs: 1, last: 'live-prolly-input', exitCode: 0 })
    }
    expect(await visit(alice, async app => {
      const std = await seedStandardModules(app.cas)
      const program = casRef(await app.cas.put(buildVfsCopyWasm(), [], 'public'))
      const descriptor = await putWasiProcV3Descriptor(app.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000 })
      const module = casRef(await app.cas.put(utf8(TOOL_REDUCER), [], 'public'))
      expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
      expect((await app.session.bindTopic({ domain: 'os', topic: 'tool', module, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
      await app.sync()
      expect((await (await app.write('vfs', 'writeFile', { command: 'writeFile', arguments: { path: '/in.txt', text: 'live-prolly-input' } })).finalized()).outcome).toBe('accepted')
      expect((await (await app.write('tool', 'run', {})).finalized()).outcome).toBe('accepted')
      await shown(app)
    })).toBe(1)
    expect([await visit(alice, shown), await visit(bob, shown), await visit(bob, shown)]).toEqual([0, 0, 0])
  }, 30_000)

  it('fetches a cold executing replica\'s program and package in a few closure answers, not one request per tree level', async context => {
    clearPureWasiProcV3Memo()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: alice, creatorAccountId: 'alice',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['tool'] }],
    })
    const writer = await LogApplicationSession.open({ genesis, identity: alice, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: false } })
    context.onTestFinished(() => writer.close())
    await writer.sync()
    // The proof fixture's tool (`cat` of each path) over a package of 40 files.
    const tool = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/tool.wasm', import.meta.url)))
    const files: Record<string, string> = {}
    for (let i = 0; i < 40; i++) files[`lib/m${String(i).padStart(2, '0')}.py`] = `module ${i}\n`
    const data = await putTreeDag(writer.cas, files, 'public')
    const descRef = await putWasiProcV3Descriptor(writer.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef((await putBlobDag(writer.cas, tool, 'public')).hash), packages: { data: data.ref },
      maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 400_000_000,
    })
    const args = JSON.stringify(['tool', 'cat', ...Object.keys(files).map(path => `/pkg/data/${path}`)])
    const reducer = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ${args} }, context: {} });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: { last: out.stdout, exitCode: out.exitCode } };
  },
  query(state) { return state; },
};`
    const modRef = casRef(await writer.cas.put(utf8(reducer), [], 'public'))
    expect((await writer.session.bindTopic({ domain: 'os', topic: 'tool', module: modRef, config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)
    const op = await writer.write('tool', 'run', {})
    expect((await op.finalized()).outcome).toBe('accepted')
    const expected = { last: Object.values(files).join(''), exitCode: 0 }
    expect(await writer.query('tool', null)).toEqual(expected)

    // A cold replica that executes fetches the descriptor's closure (program and package) when its
    // run first faults: answers carry what the requested nodes link, so it takes a few requests,
    // not one per level of the tree.
    const requests = vi.spyOn(host, 'getContent')
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(),
      prefetch: false, syncIntervalMs: 0, derive: { policy: { mode: 'execute' }, attest: false } })
    context.onTestFinished(() => reader.close())
    await reader.sync()
    expect(await reader.query('tool', null)).toEqual(expected)
    // Level by level the same fetch takes 5 requests (descriptor, program and package, files...).
    expect(requests.mock.calls.map(([, , options]) => options?.closure)).toEqual([true, true])

    // A replica that would take claims fetches the descriptor alone; with no claim to take it runs
    // the step, and before its first attempt asks for the program in a closure answer.
    requests.mockClear()
    const truster = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(),
      prefetch: false, syncIntervalMs: 0, derive: { policy: { mode: 'trust', trustedSigners: '*', threshold: 1 }, attest: false } })
    context.onTestFinished(() => truster.close())
    await truster.sync()
    expect(await truster.query('tool', null)).toEqual(expected)
    // The reducer's module, the descriptor alone, the program with what it links, and the package's root alone
    expect(requests.mock.calls.map(([, , options]) => options?.closure)).toEqual([true, undefined, true, undefined])
  }, 30_000)
  it('answers derive({ reads: true }) with the same read set on an executing and a trusting replica, by content', async context => {
    clearPureWasiProcV3Memo()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: alice, creatorAccountId: 'alice',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs', 'tool', 'plain'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer', accountId: 'bob' })
    const open = async (id: typeof alice, policy: { mode: 'execute' } | { mode: 'trust'; trustedSigners: Set<string>; threshold: number }, attest: boolean) => {
      const app = await LogApplicationSession.open({ genesis, identity: id, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy, attest } })
      context.onTestFinished(() => app.close())
      await app.sync()
      return app
    }
    const writer = await open(alice, { mode: 'execute' }, true)
    const truster = await open(bob, { mode: 'trust', trustedSigners: new Set([alice.publicKeyHex]), threshold: 1 }, false)
    const std = await seedStandardModules(writer.cas)
    const programHash = await writer.cas.put(buildVfsCopyWasm(), [], 'public')
    const descRef = await putWasiProcV3Descriptor(writer.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef(programHash), maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000,
    })
    // Each run keeps its read set; 'plain' asks without reads: true (or with another value) and gets the output alone.
    const reducer = (reads: string) => `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const answer = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['tool'], intentId: tx.opId }, context: { drive: ctx.topic('vfs') }${reads} });
    const out = ${reads === '' || reads.includes("'yes'") ? 'answer' : 'answer.output'};
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: [...(state || []), { last: out.stdout, keys: Object.keys(answer).sort(), reads: answer.reads ?? null }] };
  },
  query(state) { return state; },
};`
    const bind = async (topic: string, reads: string) => expect((await writer.session.bindTopic({ domain: 'os', topic,
      module: casRef(await writer.cas.put(utf8(reducer(reads)), [], 'public')), config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)
    expect((await writer.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    await bind('tool', ', reads: true')
    await bind('plain', ", reads: 'yes'")
    const write = async (topic: string, command: string, input: unknown) => expect(await (await writer.write(topic, command, input)).finalized()).toMatchObject({ outcome: 'accepted' })
    const seed = (text: string) => write('vfs', 'writeFile', { command: 'writeFile', arguments: { path: '/in.txt', text } })

    await seed('first-bytes')
    await write('tool', 'run', {})
    await write('plain', 'run', {})
    // The same bytes written again (a new version, a later time) and then other bytes
    await seed('other')
    await seed('first-bytes')
    await write('tool', 'run', {})
    await seed('other-bytes')
    await write('tool', 'run', {})

    type Run = { readonly last: string; readonly keys: readonly string[]; readonly reads: { readonly entries: Record<string, { readonly kind: string; readonly contentRef: string | null; readonly size: number } | null>; readonly pure: boolean } | null }
    const runs: readonly Run[] = await writer.query('tool', null)
    expect(runs.map(r => r.last)).toEqual(['first-bytes', 'first-bytes', 'other-bytes'])
    expect(runs[0]!.keys).toEqual(['output', 'reads'])
    const first = runs[0]!.reads!
    expect(first.pure).toBe(false)
    expect(first.entries['/in.txt']).toEqual({ kind: 'file', contentRef: expect.stringMatching(/^cas:sha256-[0-9a-f]{64}$/u), size: 'first-bytes'.length })
    // A path the run looked up and did not find
    expect(Object.entries(first.entries).filter(([, e]) => e === null).map(([path]) => path)).toContain('/out.txt')
    // By content: the same bytes again give the same entry; other bytes another
    expect(runs[1]!.reads!.entries['/in.txt']).toEqual(first.entries['/in.txt'])
    expect(runs[2]!.reads!.entries['/in.txt']).toEqual({ kind: 'file', contentRef: expect.stringMatching(/^cas:sha256-/u), size: 'other-bytes'.length })
    expect(runs[2]!.reads!.entries['/in.txt']!.contentRef).not.toBe(first.entries['/in.txt']!.contentRef)
    // Without reads: true, the output alone, as before
    expect(await writer.query('plain', null)).toEqual([{ last: 'first-bytes', keys: expect.not.arrayContaining(['reads']), reads: null }])

    // A trusting replica takes alice's claims without running the program, and reports the same read sets
    await truster.sync()
    expect(await truster.query('tool', null)).toEqual(runs)
    expect(await truster.cas.get(programHash, 'public')).toBeNull()
  }, 60_000)

  it('executes wasi-proc-v3 inside private encrypted domains (committed, simulate, branch, peer convergence, encrypted checkpoint) without leaking private hashes or plaintext to the host', async (context) => {
    clearPureWasiProcV3Memo()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    const group = 'b2'.repeat(32)
    const epochKey = generateEpochKey()
    const genesis = await createLog(host, {
      creator: alice, creatorAccountId: 'alice',
      finality: quickFinality(host),
      domains: [{ domain: 'os', privacy: { content: { group } }, isDefaultDomain: true, topics: ['vfs', 'tool'] }],
      initialGroups: [groupEpoch(group, epochKey)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer', accountId: 'bob' })

    // Track every hash sent to host.putContent / host.getContent so we can prove zero private hashes leak
    const hostPutHashes = new Set<string>()
    const hostGetHashes = new Set<string>()
    const origPut = host.putContent.bind(host)
    const origGet = host.getContent.bind(host)
    vi.spyOn(host, 'putContent').mockImplementation(async (req, ...rest) => {
      const nodes = (req as { body?: { nodes?: readonly { hash?: string }[] } })?.body?.nodes ?? []
      for (const n of nodes) if (typeof n.hash === 'string') hostPutHashes.add(n.hash)
      return origPut(req, ...rest)
    })
    vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, ...rest) => {
      if (Array.isArray(hashes)) for (const h of hashes) hostGetHashes.add(h)
      return origGet(logId, hashes, ...rest)
    })

    const open = async (id: typeof alice) => {
      const app = await LogApplicationSession.open({
        genesis, identity: id, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
        derive: { policy: { mode: 'trust', trustedSigners: new Set([alice.publicKeyHex]), threshold: 1 }, attest: true },
      })
      context.onTestFinished(() => app.close())
      app.session.setGroupKey(group, 1, epochKey)
      await app.sync()
      return app
    }

    const writer = await open(alice)
    const peer = await open(bob)
    const std = await seedStandardModules(writer.cas)
    const programHash = await writer.cas.put(buildVfsCopyWasm(), [], 'public')
    const descRef = await putWasiProcV3Descriptor(writer.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef(programHash), maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000,
    })
    const reducer = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['tool'], intentId: tx.opId }, context: { drive: ctx.topic('vfs') } });
    if (out.rejected) return { ok: false, code: out.rejected };
    const runs = [...(state?.runs || []), { stdout: out.stdout, commands: out.commands }];
    return { ok: true, state: { runs, driveOutput: { opId: tx.opId, commands: out.commands } } };
  },
  query(state) { return state; },
};`
    const modRef = casRef(await writer.cas.put(utf8(reducer), [], 'public'))
    expect((await writer.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    expect((await writer.session.bindTopic({ domain: 'os', topic: 'tool', module: modRef, config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)

    const secretInput = 'top-secret-payload-99182'
    const seedOp = await writer.write('vfs', 'writeFile', { command: 'writeFile', arguments: { path: '/in.txt', text: secretInput } })
    expect((await seedOp.materialized()).outcome).toBe('accepted')

    // 1. Ephemeral simulate in private domain commits nothing
    const sim = await writer.simulate({ updates: [{ topic: 'tool', command: 'run', input: {} }] })
    expect(sim.outcomes[0]!.outcome).toBe('accepted')
    expect((sim.states.tool as { runs: { stdout: string }[] }).runs[0]!.stdout).toBe(secretInput)
    expect(await writer.query('tool', null)).toBeNull()

    // 2. Isolated branch in private domain runs Wasm OS cleanly and discards on close
    const branch = await writer.branch({ domain: 'os' })
    try {
      const bRun = await branch.submit({
        updates: [
          { topic: 'tool', command: 'run', input: {} },
          { topic: 'vfs', command: 'applyFrom', input: { command: 'applyFrom', arguments: { topic: 'tool' } } },
        ],
      })
      expect(bRun.accepted).toBe(true)
      const bState = await branch.query('tool', null) as { runs: { stdout: string }[] }
      expect(bState.runs).toHaveLength(1)
      expect(bState.runs[0]!.stdout).toBe(secretInput)
      expect(await branch.query('vfs', { query: 'readRange', arguments: { path: '/out.txt', encoding: 'utf8' } })).toMatchObject({ text: 'hello-v3' })
    } finally {
      await branch.close()
    }
    expect(await writer.query('tool', null)).toBeNull()
    expect(await writer.query('vfs', { query: 'stat', arguments: { path: '/out.txt' } })).toBeNull()

    // 3. Committed run in private domain executes & writes to private VFS atomically
    const runOp = await writer.submit({
      updates: [
        { topic: 'tool', command: 'run', input: {} },
        { topic: 'vfs', command: 'applyFrom', input: { command: 'applyFrom', arguments: { topic: 'tool' } } },
      ],
    })
    expect((await runOp.finalized()).outcome).toBe('accepted')
    const state = await writer.query<{ runs: { stdout: string }[] }>('tool', null)
    expect(state.runs).toHaveLength(1)
    expect(state.runs[0]!.stdout).toBe(secretInput)
    expect(await writer.query('vfs', { query: 'readRange', arguments: { path: '/out.txt', encoding: 'utf8' } })).toMatchObject({ text: 'hello-v3' })

    // Private VFS Prolly root MUST live strictly in 'private' CAS and NEVER in 'public' CAS or on the host
    const rv = await writer.readView()
    const vfsState = rv.topic<{ treeRoot?: string }>('vfs')
    rv.release()
    expect(vfsState?.treeRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    const vfsRootHash = vfsState!.treeRoot!.slice('cas:sha256-'.length)
    expect(await writer.cas.get(vfsRootHash, 'private')).not.toBeNull()
    expect(await writer.cas.get(vfsRootHash, 'public')).toBeNull()
    expect(hostPutHashes.has(vfsRootHash)).toBe(false)
    expect(hostGetHashes.has(vfsRootHash)).toBe(false)

    // 4. Second private peer converges via sealed private execution claims with ZERO local Wasm execution!
    await peer.sync()
    expect(await peer.query('tool', null)).toEqual(state)
    expect(await peer.query('vfs', { query: 'readRange', arguments: { path: '/out.txt', encoding: 'utf8' } })).toMatchObject({ text: 'hello-v3' })
    expect(peer.session.costs().trustedSteps).toBeGreaterThanOrEqual(1)
    expect(peer.session.costs().executedSteps).toBe(0)
    expect(await peer.cas.get(programHash, 'public')).toBeNull()
    expect(hostGetHashes.has(vfsRootHash)).toBe(false)

    // 5. Encrypted checkpoint round-trip: cold peer boots from sealed checkpoint with private CAS intact
    const ckpt = await writer.publishCheckpoint('os')
    expect(ckpt).toHaveLength(1)
    const cold = await open(bob)
    await cold.caughtUp()
    expect(await cold.query('tool', null)).toEqual(state)
    expect(await cold.query('vfs', { query: 'readRange', arguments: { path: '/out.txt', encoding: 'utf8' } })).toMatchObject({ text: 'hello-v3' })
    expect(await cold.cas.get(vfsRootHash, 'private')).not.toBeNull()
    expect(await cold.cas.get(vfsRootHash, 'public')).toBeNull()
    expect(hostPutHashes.has(vfsRootHash)).toBe(false)
    expect(hostGetHashes.has(vfsRootHash)).toBe(false)
  }, 60_000)

  it('pins private convergent sealing to the fact epoch across epoch rotation and scopes pure WASI memoization per private group', async (context) => {
    clearPureWasiProcV3Memo()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    const groupA = 'c3'.repeat(32)
    const groupB = 'd4'.repeat(32)
    const keyA1 = generateEpochKey()
    const keyA2 = generateEpochKey()
    const keyB1 = generateEpochKey()
    const genesis = await createLog(host, {
      creator: alice, creatorAccountId: 'alice',
      finality: quickFinality(host),
      domains: [
        { domain: 'osA', privacy: { content: { group: groupA } }, isDefaultDomain: true, topics: ['tool'] },
        { domain: 'osB', privacy: { content: { group: groupB } }, topics: ['toolB'] },
      ],
      initialGroups: [groupEpoch(groupA, keyA1), groupEpoch(groupB, keyB1)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer', accountId: 'bob' })

    const open = async (id: typeof alice, includeKey2 = false) => {
      const app = await LogApplicationSession.open({
        genesis, identity: id, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
        derive: { policy: { mode: 'execute' }, attest: false },
      })
      context.onTestFinished(() => app.close())
      app.session.setGroupKey(groupA, 1, keyA1)
      if (includeKey2) app.session.setGroupKey(groupA, 2, keyA2)
      app.session.setGroupKey(groupB, 1, keyB1)
      await app.sync()
      return app
    }

    const writer = await open(alice, false)
    // 1. Explicit epoch option on private convergent content.put pins ciphertext & manifest to that epoch
    const payload = utf8('epoch-pinned-source-file')
    const refEpoch1First = await writer.content.put(payload, { mediaType: 'text/plain', group: groupA, deduplicate: true, epoch: 1 })
    const refEpoch1Second = await writer.content.put(payload, { mediaType: 'text/plain', group: groupA, deduplicate: true, epoch: 1 })
    expect(refEpoch1Second).toEqual(refEpoch1First)
    if (refEpoch1First.profile !== 'authored-content-v1') throw new Error('expected authored-content-v1')
    expect(refEpoch1First.epoch).toBe(1)

    // Rotate groupA to epoch 2
    await writer.session.submitAuthority([{ relation: 'group_epoch', ...groupEpoch(groupA, keyA2, 2) }], {
      epochKeys: [{ group: groupA, epoch: 2, key: keyA2 }],
    })
    const refEpoch2 = await writer.content.put(payload, { mediaType: 'text/plain', group: groupA, deduplicate: true })
    if (refEpoch2.profile !== 'authored-content-v1') throw new Error('expected authored-content-v1')
    expect(refEpoch2.epoch).toBe(2)
    expect(refEpoch2.id).not.toBe(refEpoch1First.id)
    // Pinning epoch: 1 AFTER rotation to epoch 2 still reproduces the exact epoch-1 manifest bit-identically!
    const refEpoch1AfterRotation = await writer.content.put(payload, { mediaType: 'text/plain', group: groupA, deduplicate: true, epoch: 1 })
    expect(refEpoch1AfterRotation).toEqual(refEpoch1First)

    // 2. Group-scoped pure WASI memoization: pure run in groupA caches under groupA and never collides with groupB
    const pureWasmHash = await writer.cas.put(buildVfsCopyWasm(), [], 'public')
    const descRef = await putWasiProcV3Descriptor(writer.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef(pureWasmHash), maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000,
    })
    const pureReducer = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['pure'], tag: tx.input?.tag ?? 'x' }, context: {} });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: { count: (state?.count ?? 0) + 1, exitCode: out.exitCode } };
  },
  query(state) { return state; },
};`
    const modRef = casRef(await writer.cas.put(utf8(pureReducer), [], 'public'))
    expect((await writer.session.bindTopic({ domain: 'osA', topic: 'tool', module: modRef, config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)
    expect((await writer.session.bindTopic({ domain: 'osB', topic: 'toolB', module: modRef, config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)

    const opA = await writer.write('tool', 'run', { tag: 'same' })
    expect((await opA.materialized()).outcome).toBe('accepted')
    const opB = await writer.write('toolB', 'run', { tag: 'same' })
    expect((await opB.materialized()).outcome).toBe('accepted')

    const cold = await open(bob, true)
    await cold.sync()
    expect(await cold.query('tool', null)).toEqual({ count: 1, exitCode: 0 })
    expect(await cold.query('toolB', null)).toEqual({ count: 1, exitCode: 0 })
  }, 60_000)
})
