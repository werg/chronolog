// A side module build is a derivation too. The device that compiles a `.so` for a process keeps the
// build in its store and claims it on the page. A trusting device that runs the same process later
// takes that build instead of compiling: it fetches the program and checks it against the build key.
// A device whose policy verifies builds compiles them anyway and compares. A claimed build that is
// not the build its key names is never run: the device compiles and reports the claim. Claims from
// signers it does not trust, or that its trusted signers dispute, are not taken. A main or job
// program (here an `io` build) goes through the same rules with `buildContinuation`. A build that a
// package of the process's descriptor pins (`tool.builds`), as an image pins those of its extension
// modules, is taken by an executing device too; one that verifies builds it and reports a wrong pin.
import type { ReducerSandbox } from '../../materializer/src/reducer-host.js'
import { handIn, written } from './entries.fixture.js'
import { readFileSync } from 'node:fs'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { claimNote } from '@chronolog/derivations'
import {
  clearPureWasiProcV3Memo, clearSideBuilds, compileWasmContinuation, compileWasmContinuationSide, putWasiProcV3Descriptor,
  putWasmContinuationProgram, sideBuildKey, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, WASM_CONTINUATION_BUILD_FORMAT,
  type WasmContinuationProgram,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag, putTreeDag } from '@chronolog/records'
import { describe, expect, it, type TestContext } from 'vitest'
import { LogSession, admitPrincipal, createLog, createLogIdentity, type VerifySetting } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const fixture = (name: string): Uint8Array =>
  new Uint8Array(readFileSync(new URL(`../../materializer/src/fixtures/dynamic-linking/${name}`, import.meta.url)))

const REDUCER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const quantum = { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib', RUN: tx.payload.run }, stdin: tx.payload.stdin };
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { quantum }, context: {} });
    return { ok: true, state: [...(state ?? []), out.rejected ?? out.stdout] };
  },
  query(state) { return state ?? []; }
};`

type Derive = { policy: { mode: 'execute' } | { mode: 'trust'; trustedSigners: '*' | ReadonlySet<string>; threshold: number }; verify?: VerifySetting }
const TRUST = { mode: 'trust', trustedSigners: '*', threshold: 1 } as const

async function page(context: TestContext, pins?: (main: WasmContinuationProgram) => Record<string, WasmContinuationProgram>) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner' }), { logId } = genesis
  const sandboxes: ReducerSandbox[] = []
  context.onTestFinished(() => { for (const s of sandboxes) s.dispose() })
  /** A device with its own content store and local store, and the builds it kept there */
  const device = async (identity: ReturnType<typeof createLogIdentity>, derive: Derive,
    stores: { readonly bytes: MemoryBytesStore; readonly cas: ContentAddressedStore } = { bytes: new MemoryBytesStore(), cas: new ContentAddressedStore({ store: new MemoryBytesStore() }) }) => {
    const sandbox = createInProcessSandbox()
    sandboxes.push(sandbox)
    const { bytes, cas } = stores
    const session = await LogSession.open({ logId, genesis, identity, host, store: bytes, modules: { cas, sandbox, derive } })
    await session.bootFromHost()
    await session.syncWithHost()
    const kept = async () => {
      await session.flush()
      return (await bytes.entries()).map(e => e.key).filter(k => /(?:^|\/)b\/[0-9a-f]{64}$/u.test(k)).map(k => k.slice(k.lastIndexOf('/') + 1)).sort()
    }
    return { session, cas, kept, stores }
  }
  const writer = async () => {
    const identity = createLogIdentity()
    await admitPrincipal(host, logId, { admitter: owner, principalHex: identity.id, role: 'writer' })
    return identity
  }
  const a = await device(owner, { policy: { mode: 'execute' } })
  const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
  const main = await compileWasmContinuation(fixture('main.wasm'), { ...limits, allowWasi: true })
  const lib = (await putTreeDag(a.cas, Object.fromEntries(['liba.so', 'libb.so'].map(n => [n, fixture(n)])), 'public')).ref
  // The programs `pins` names by key, pinned by a package of the descriptor's: content of the host's, not links of it
  const pinned: Record<string, string> = {}
  for (const [key, program] of Object.entries(pins?.(main) ?? {})) {
    pinned[key] = await putWasmContinuationProgram(a.cas, program, 'public')
    await a.session.publishContent([pinned[key].slice('cas:sha256-'.length)])
  }
  const pinning = pins === undefined ? {} : { image: (await putPackageDag(a.cas, {
    runtime: 'wasi-proc-v3', files: { 'manifest.json': '{}' }, tool: { libRoot: lib, builds: pinned },
  }, 'public')).ref }
  const descriptor = await putWasiProcV3Descriptor(a.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib, ...pinning },
    program: await putWasmContinuationProgram(a.cas, main, 'public'), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
  }, 'public')
  const reducer = await putPackageDag(a.cas, { name: 'test/side-builds', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
    files: { 'index.mjs': REDUCER }, builtins: ['chronolog:derive'] }, 'public')
  expect((await a.session.bindTopic({ topic: 'proc', module: reducer.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await a.session.syncWithHost()
  let runs = 0
  /** Run the process on `s` with `stdin` (a step of its own: no claim answers it), as a fresh process would (no build in memory, no result memo) */
  const run = async (s: LogSession, stdin: string, { warm = false } = {}) => {
    if (!warm) clearSideBuilds()
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    await s.authorCommand({ topic: 'proc', command: 'run', input: { stdin, run: String(++runs) } })
    await s.publishAttestations()
    await s.syncWithHost()
    return (await s.query('proc', null) as string[]).at(-1)
  }
  const buildOf = (name: string) => compileWasmContinuationSide(main, fixture(name))
  const keyOf = (name: string) => sideBuildKey(main, buildOf(name).sourceHash)
  /** `identity` claims `program` as the build `key` (stored on the log by A) */
  const claim = async (identity: ReturnType<typeof createLogIdentity>, key: string, program: WasmContinuationProgram) => {
    const ref = await putWasmContinuationProgram(a.cas, program, 'public')
    await a.session.publishContent([ref.slice('cas:sha256-'.length)])
    const fact = written(identity, { logId, domain: '/', at: Date.now(), notes: [claimNote({ kind: 'execution', derivationHash: key, outputRoot: ref, runtime: WASM_CONTINUATION_BUILD_FORMAT })] })
    expect(await handIn(host, logId, { domain: '/', ...fact })).toMatchObject({ ok: true })
    return ref
  }
  return { host, logId, owner, main, a, device, writer, run, buildOf, keyOf, claim, pinned }
}
/** Side modules the last run compiled, and builds it took instead */
const counted = () => [perfCounters()['wasm-continuation.side-build'] ?? 0, perfCounters()['wasm-continuation.side-build-taken'] ?? 0]

describe('program builds as claimed derivations', () => {
  it('keeps and claims a build, and a trusting device takes it instead of compiling', async context => {
    const { a, device, writer, run, buildOf, keyOf } = await page(context)
    const done = await run(a.session, 'abXtsq')
    expect(done).toMatch(/^start\na: liba count=1007/u)
    // A compiled liba and libb, kept them and claimed them
    const keys = [keyOf('liba.so'), keyOf('libb.so')].sort()
    expect(await a.kept()).toEqual(keys)
    await a.session.syncWithHost()
    const b = await device(await writer(), { policy: TRUST })
    // B runs the same process for a write of its own: it takes A's builds, compiling none
    expect(await run(b.session, 'abXtsq')).toBe(done)
    expect(await b.kept()).toEqual([])
    expect(b.session.derivationEvidence).toEqual([])
    // Each build B took is the program A claimed, fetched into B's store
    for (const name of ['liba.so', 'libb.so']) {
      const ref = await putWasmContinuationProgram(new ContentAddressedStore({ store: new MemoryBytesStore() }), buildOf(name), 'public')
      expect(await b.cas.get(ref.slice('cas:sha256-'.length), 'public')).not.toBeNull()
    }

    // A device whose policy verifies builds compiles them, finds the claims hold and reports nothing
    const c = await device(await writer(), { policy: TRUST, verify: 'always' })
    expect(await run(c.session, 'abXtsq')).toBe(done)
    expect(await c.kept()).toEqual(keys)
    expect(c.session.derivationEvidence).toEqual([])
  }, 120_000)

  it('never takes a claimed build that is not the build its key names: the device compiles and reports it', async context => {
    const { device, writer, run, keyOf, buildOf, claim } = await page(context)
    const mallory = await writer()
    // Mallory claims liba's program as the build of libb
    const wrong = await claim(mallory, keyOf('libb.so'), buildOf('liba.so'))
    const b = await device(await writer(), { policy: TRUST })
    // B compiles libb (the claim fails its check) and liba (no claim): the same output as anywhere
    const done = await run(b.session, 'abXtsq')
    expect(done).toMatch(/^start\na: liba count=1007/u)
    expect(await b.kept()).toEqual([keyOf('liba.so'), keyOf('libb.so')].sort())
    const right = await putWasmContinuationProgram(b.cas, buildOf('libb.so'), 'public')
    expect(b.session.derivationEvidence).toEqual([{
      kind: 'overturn', domain: '/', topic: 'proc', drvHash: keyOf('libb.so'), claimedOutputRoot: wrong, executedOutputRoot: right,
      claimers: [mallory.id],
    }])
  }, 120_000)
  it('takes no build from a signer it does not trust, short of its threshold, or one its trusted signers disagree on', async context => {
    const { owner, device, writer, run, buildOf, keyOf, claim, a } = await page(context)
    const done = await run(a.session, 'abXtsq')
    await a.session.syncWithHost()
    const keys = [keyOf('liba.so'), keyOf('libb.so')].sort()
    const mallory = await writer()
    // B trusts only Mallory: the owner's builds, right as they are, are not taken
    const b = await device(await writer(), { policy: { mode: 'trust', trustedSigners: new Set([mallory.id]), threshold: 1 } })
    expect(await run(b.session, 'abXtsq')).toBe(done)
    expect(await b.kept()).toEqual(keys)
    // Two of two required: what the owner alone claimed is compiled; once Mallory claims liba alike, it is taken
    const both = new Set([owner.id, mallory.id])
    const f = await device(await writer(), { policy: { mode: 'trust', trustedSigners: both, threshold: 2 } })
    expect(await run(f.session, 'abXtsq')).toBe(done)
    expect(await f.kept()).toEqual(keys)
    await claim(mallory, keyOf('liba.so'), buildOf('liba.so'))
    const g = await device(await writer(), { policy: { mode: 'trust', trustedSigners: both, threshold: 2 } })
    expect(await run(g.session, 'abXtsq')).toBe(done)
    expect(await g.kept()).toEqual([keyOf('libb.so')])
    // Mallory claims another program for libb, one that passes every check a program shows
    const liba = buildOf('liba.so'), libb = buildOf('libb.so')
    await claim(mallory, keyOf('libb.so'), { ...libb, bytes: liba.bytes, moduleHash: liba.moduleHash })
    // C trusts both: it takes liba, which only the owner claimed, and compiles libb, which they dispute
    const c = await device(await writer(), { policy: { mode: 'trust', trustedSigners: new Set([owner.id, mallory.id]), threshold: 1 } })
    expect(await run(c.session, 'abXtsq')).toBe(done)
    expect(await c.kept()).toEqual([keyOf('libb.so')])
  }, 120_000)

  it('takes the builds the image pins, on an executing device too, and compiles without them, against a wrong pin or for a run that pins none', async context => {
    const side = (main: WasmContinuationProgram, name: string) => compileWasmContinuationSide(main, fixture(name))
    const pinsOf = (main: WasmContinuationProgram, liba: WasmContinuationProgram) => ({
      [sideBuildKey(main, side(main, 'liba.so').sourceHash)]: liba, [sideBuildKey(main, side(main, 'libb.so').sourceHash)]: side(main, 'libb.so'),
    })
    const { a, device, writer, run } = await page(context, main => pinsOf(main, side(main, 'liba.so')))
    const done = await run(a.session, 'abXtsq')
    expect(done).toMatch(/^start\na: liba count=1007/u)
    expect(counted()).toEqual([0, 2])
    // B has a store of its own: it fetches the two builds and compiles nothing; what it took serves its next process
    const b = await device(await writer(), { policy: { mode: 'execute' } })
    expect(await run(b.session, 'abXtsq')).toBe(done)
    expect(counted()).toEqual([0, 2])
    expect(await run(b.session, 'abXtsq', { warm: true })).toBe(done)
    expect(counted()).toEqual([0, 0])
    expect(await b.kept()).toEqual([])

    // Another page in the same process pins nothing: its run is not served what the pin vouched for
    const plain = await page(context)
    expect(await plain.run(plain.a.session, 'abXtsq', { warm: true })).toBe(done)
    expect(counted()).toEqual([2, 0])
    expect(await plain.a.kept()).toEqual([plain.keyOf('liba.so'), plain.keyOf('libb.so')].sort())

    // A pin that lies (libb's code as the build of liba): a device that verifies builds its own and reports the pin
    const liar = await page(context, main => {
      const { bytes, moduleHash } = side(main, 'libb.so')
      return pinsOf(main, { ...side(main, 'liba.so'), bytes, moduleHash })
    })
    const c = await liar.device(await liar.writer(), { policy: { mode: 'execute' }, verify: 'always' })
    expect(await liar.run(c.session, 'abXtsq')).toBe(done)
    expect(counted()).toEqual([2, 0])
    const key = liar.keyOf('liba.so')
    expect(c.session.derivationEvidence).toEqual([{
      kind: 'overturn', domain: '/', topic: 'proc', drvHash: key, claimedOutputRoot: liar.pinned[key],
      executedOutputRoot: await putWasmContinuationProgram(c.cas, liar.buildOf('liba.so'), 'public'), claimers: [], pinned: true,
    }])
  }, 120_000)

  it('builds a main program through the session: own build, then trusted claims, verified or reopened', async context => {
    const { owner, a, device, writer } = await page(context)
    const at = 'proc'
    const source = fixture('main.wasm')
    const io = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024, allowWasi: true, polls: 'io' } as const
    const first = await a.session.buildContinuation(at, source, io)
    expect(first).toMatchObject({ compiled: true })
    expect(first.program.profile.polls).toBe('io')
    expect(await a.kept()).toEqual([first.key])
    // Again on A: its own build, nothing compiled
    expect(await a.session.buildContinuation(at, source, io)).toMatchObject({ compiled: false, key: first.key, programRef: first.programRef })
    await a.session.publishAttestations()
    await a.session.syncWithHost()
    // B trusts A's claim and fetches the program; C verifies builds and compiles the same one
    const b = await device(await writer(), { policy: TRUST })
    expect(await b.session.buildContinuation(at, source, io)).toMatchObject({ compiled: false, key: first.key, programRef: first.programRef })
    expect(await b.kept()).toEqual([])
    const c = await device(await writer(), { policy: TRUST, verify: 'always' })
    expect(await c.session.buildContinuation(at, source, io)).toMatchObject({ compiled: true, programRef: first.programRef })
    expect(c.session.derivationEvidence).toEqual([])
    // C reopened from its stores takes its own build
    await c.session.flush()
    const reopened = await device(c.session.identity, { policy: { mode: 'trust', trustedSigners: new Set([owner.id]), threshold: 2 } }, c.stores)
    expect(await reopened.session.buildContinuation(at, source, io)).toMatchObject({ compiled: false, programRef: first.programRef })
  }, 120_000)

  it('claims no build that takes longer to send than to make', async context => {
    const { a, device, writer } = await page(context), at = 'proc'
    const io = { maxMemoryBytes: 64 * 1024 * 1024, stackMemoryBytes: 64 * 1024, allowWasi: true, polls: 'io' } as const
    const u32 = (n: number): number[] => n < 0x80 ? [n] : [(n & 0x7f) | 0x80, ...u32(n >>> 7)]
    /** A program with so many bytes of data, no two parts of them alike. */
    const program = (size: number): Uint8Array => {
      const section = (id: number, body: readonly number[]): number[] => [id, ...u32(body.length), ...body]
      const segment = [1, 0, 0x41, 0, 0x0b, ...u32(size)]
      const head = [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...section(1, [1, 0x60, 0, 0]), ...section(3, [1, 0]), ...section(5, [1, 0, ...u32(600)]),
        ...section(7, [2, 6, ...Buffer.from('memory'), 2, 0, 6, ...Buffer.from('_start'), 0, 0]), ...section(10, [1, 2, 0, 0x0b]), 11, ...u32(segment.length + size), ...segment]
      const bytes = new Uint8Array(head.length + size), words = new DataView(bytes.buffer)
      bytes.set(head)
      for (let i = 0; i + 4 <= size; i += 4) words.setUint32(head.length + i, Math.imul(i + 1, 2_654_435_761))
      return bytes
    }
    const small = await a.session.buildContinuation(at, program(1 << 20), io), large = await a.session.buildContinuation(at, program(33 << 20), io)
    await a.session.publishAttestations()
    await a.session.syncWithHost()
    const b = await device(await writer(), { policy: TRUST }), builds = await b.session.programBuilds(at)
    expect([small, large].map(({ key }) => builds.claims(key).length)).toEqual([1, 0])
    // Its own device has it all the same
    expect(await a.session.buildContinuation(at, program(33 << 20), io)).toMatchObject({ compiled: false, programRef: large.programRef })
  }, 120_000)
})
