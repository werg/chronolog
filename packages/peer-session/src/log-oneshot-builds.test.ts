// A one-shot program's build (its source lowered and metered: `WASI_PROC_V3_BUILD_FORMAT`) is a
// program build too, under the same rules as a continuation's (log-side-builds.test.ts). The
// device that builds it keeps it in its own store and takes it again after a reload instead of
// building. An executing device never takes another peer's build, whatever is claimed; a trusting
// device that verifies builds builds it anyway and reports a claim that is not the build. The
// outcome is the same in every case. (A trusting device that does not verify takes what its trusted
// signers claimed alike, as for every derivation it trusts them with.) A build the program's
// package pins (`tool.builds`) is vouched for by the pin: an executing device takes it, fetching it
// only then; one that verifies builds it again and reports a pin that is not the build.
import { readFileSync } from 'node:fs'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { signFact } from '@chronolog/kernel'
import { buildClaimPart } from '@chronolog/derivations'
import {
  clearCompiledWasiProcV3Modules, clearPureWasiProcV3Memo, instrumentWasmModule, lowerWasmExceptions, putWasiProcV3Descriptor,
  QuickJsSandbox, WASI_PROC_V3_BUILD_FORMAT, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_EXCEPTIONS_V1, WASI_PROC_V3_PROFILE, wasiProcV3BuildKey,
} from '@chronolog/materializer'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, putBlobDag, putPackageDag } from '@chronolog/records'
import { describe, expect, it, type TestContext } from 'vitest'
import type { SessionBranchEngine } from './log-branch.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, type VerifySetting } from './log-session.js'

/** The C++ program that throws and catches; lowered as `static`. */
const program = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/cxx-exceptions/main.wasm', import.meta.url)))
const MEMORY = 4 * 1024 * 1024
const KEY = wasiProcV3BuildKey(computeBlobDagHash(program), { maxMemoryBytes: MEMORY, lowering: 'static' })
const meter = (bytes: Uint8Array, maxMemoryBytes: number) =>
  instrumentWasmModule(bytes, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: maxMemoryBytes }).bytes

const REDUCER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['p'], stdin: tx.payload.stdin, run: tx.payload.run }, context: {} });
    return { ok: true, state: [...(state ?? []), out.rejected ?? out.stdout] };
  },
  query(state) { return state ?? []; }
};`

type Derive = { policy: { mode: 'execute' } | { mode: 'trust'; trustedSigners: '*' | ReadonlySet<string>; threshold: number }; attest?: boolean; verify?: VerifySetting }

async function page(context: TestContext, pin?: Uint8Array) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const { logId, domains } = await createLog(host, { creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'd', isDefaultDomain: true, topics: ['proc'] }] })
  const sandboxes: QuickJsSandbox[] = []
  context.onTestFinished(() => { for (const s of sandboxes) s.dispose() })
  /** A device with its own content store and local store (reopened when `stores` are given). */
  const device = async (identity: ReturnType<typeof createLogIdentity>, derive: Derive,
    stores: { readonly bytes: MemoryBytesStore; readonly content: MemoryBytesStore } = { bytes: new MemoryBytesStore(), content: new MemoryBytesStore() }) => {
    const sandbox = new QuickJsSandbox()
    sandboxes.push(sandbox)
    const cas = new ContentAddressedStore({ store: stores.content })
    const session = await LogSession.open({ logId, domains, identity, host, store: stores.bytes, modules: { cas, sandbox, derive } })
    await session.bootFromHost()
    await session.syncWithHost()
    const kept = async () => {
      await session.flush()
      return (await stores.bytes.entries()).map(e => e.key).filter(k => /(?:^|\/)b\/[0-9a-f]{64}$/u.test(k)).map(k => k.slice(k.lastIndexOf('/') + 1)).sort()
    }
    return { session, cas, kept, stores }
  }
  const writer = async () => {
    const identity = createLogIdentity()
    await admitPrincipal(host, logId, { admitter: owner, principalHex: identity.publicKeyHex, role: 'writer' })
    return identity
  }
  const a = await device(owner, { policy: { mode: 'execute' }, attest: true })
  // With `pin`, the program is a package that pins `pin` as its build: content of the host's, not
  // a link of the package.
  const pinned = pin === undefined ? undefined : casRef((await putBlobDag(a.cas, pin, 'public')).hash)
  if (pinned !== undefined) await a.session.publishContent([pinned.slice('cas:sha256-'.length)])
  const programRef = pinned === undefined ? casRef((await putBlobDag(a.cas, program, 'public')).hash) : (await putPackageDag(a.cas, {
    runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': program }, wasm: { entry: 'bin/p.wasm', abi: 'wasi-proc-v3' }, tool: { bin: { p: 'bin/p.wasm' }, builds: { [KEY]: pinned } },
  }, 'public')).ref
  const descriptor = await putWasiProcV3Descriptor(a.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: programRef,
    maxMemoryBytes: MEMORY, maxFuel: 50_000_000, exceptions: WASI_PROC_V3_EXCEPTIONS_V1,
  }, 'public')
  const reducer = await putPackageDag(a.cas, { name: 'test/oneshot-builds', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
    files: { 'index.mjs': REDUCER }, builtins: ['chronolog:derive'] }, 'public')
  expect((await a.session.bindTopic({ domain: 'd', topic: 'proc', module: reducer.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await a.session.syncWithHost()
  let runs = 0
  /** Run the program on `s` (a step of its own) as a fresh worker would: no build in memory, no result memo; how many builds it took. */
  const run = async (s: LogSession, stdin: string, { warm = false } = {}) => {
    if (!warm) clearCompiledWasiProcV3Modules()
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    await s.authorCommand({ domain: 'd', topic: 'proc', command: 'run', input: { stdin, run: String(++runs) } })
    await s.syncWithHost()
    return { out: (await s.query('d', 'proc', null) as string[]).at(-1), taken: perfCounters()['wasi-proc-v3.build-taken'] ?? 0 }
  }
  /** `identity` claims `bytes` as the one-shot build of the program. */
  const claim = async (identity: ReturnType<typeof createLogIdentity>, bytes: Uint8Array) => {
    const ref = casRef((await putBlobDag(a.cas, bytes, 'public')).hash)
    await a.session.publishContent([ref.slice('cas:sha256-'.length)])
    const fact = signFact({
      v: 1, author: identity.publicKey, authorTime: Date.now(), target: { kind: 'log', logId }, label: 'public',
      parts: [buildClaimPart({ kind: 'execution', derivationHash: KEY, outputRoot: ref, runtime: WASI_PROC_V3_BUILD_FORMAT })],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
    }, identity.signingSeed)
    expect(await host.submitEntry(logId, { domain: 'd', publicFact: fact })).toMatchObject({ ok: true })
    return ref
  }
  return { owner, a, device, writer, run, claim, pinned }
}

describe('one-shot program builds', () => {
  it('keeps a one-shot build in the device\'s own store and takes it after a reload, to the same outcome', async context => {
    const { owner, a, device, run } = await page(context)
    const first = await run(a.session, 'ab')
    expect(first.out).toMatch(/cleanup:/u)
    expect(first.taken).toBe(0)
    expect(await a.kept()).toEqual([KEY])
    // The same device reopened: its own build is taken, not built again
    const again = await device(owner, { policy: { mode: 'execute' }, attest: true }, a.stores)
    expect(await run(again.session, 'ab')).toEqual({ out: first.out, taken: 1 })
    expect(again.session.derivationEvidence).toEqual([])
  }, 120_000)

  it('an executing device never takes another peer\'s build; a trusting one that verifies builds it and reports a wrong claim', async context => {
    const { a, device, writer, run, claim } = await page(context)
    const { out } = await run(a.session, 'ab')
    await a.session.syncWithHost()
    const mallory = await writer()
    // Mallory claims a build that is another program (metered for another memory cap)
    const wrong = await claim(mallory, meter(lowerWasmExceptions(program), 2 * MEMORY))
    // B executes: it takes neither the owner's build nor Mallory's, builds its own and keeps it
    const b = await device(await writer(), { policy: { mode: 'execute' } })
    expect(await run(b.session, 'ab')).toEqual({ out, taken: 0 })
    expect(await b.kept()).toEqual([KEY])
    // C trusts Mallory alone, but verifies builds: it builds, keeps its own, and reports Mallory's claim
    const c = await device(await writer(), { policy: { mode: 'trust', trustedSigners: new Set([mallory.publicKeyHex]), threshold: 1 }, verify: 'always' })
    expect(await run(c.session, 'ab')).toEqual({ out, taken: 0 })
    expect(await c.kept()).toEqual([KEY])
    const right = casRef((await putBlobDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), meter(lowerWasmExceptions(program), MEMORY), 'public')).hash)
    expect(c.session.derivationEvidence).toEqual([{
      kind: 'overturn', domain: 'd', topic: 'proc', drvHash: KEY, claimedOutputRoot: wrong, executedOutputRoot: right, claimers: [mallory.publicKeyHex],
    }])
  }, 120_000)

  it('a build taken on trust serves no later run in the process that does not trust its signer: that run builds its own', async context => {
    const { a, device, writer, run, claim } = await page(context)
    const { out } = await run(a.session, 'ab')
    await a.session.syncWithHost()
    const mallory = await writer()
    await claim(mallory, meter(lowerWasmExceptions(program), 2 * MEMORY))
    // C trusts Mallory and does not verify: it takes Mallory's build
    const c = await device(await writer(), { policy: { mode: 'trust', trustedSigners: new Set([mallory.publicKeyHex]), threshold: 1 } })
    expect((await run(c.session, 'ab')).taken).toBe(1)
    expect(await c.kept()).toEqual([])
    // B, in the same process with C's run still in memory, executes: it neither takes nor is served
    // Mallory's build, but builds and keeps its own
    const b = await device(await writer(), { policy: { mode: 'execute' } })
    expect(await run(b.session, 'ab', { warm: true })).toEqual({ out, taken: 0 })
    expect(await b.kept()).toEqual([KEY])
  }, 120_000)

  it('takes the build its package pins, fetched when taken; a device that verifies builds it and reports a pin that is not the build', async context => {
    const right = meter(lowerWasmExceptions(program), MEMORY)
    const { a, device, writer, run } = await page(context, right)
    // The binding device made nothing: it took the pinned build
    const first = await run(a.session, 'ab')
    expect(first.out).toMatch(/cleanup:/u)
    expect(first.taken).toBe(1)
    expect(await a.kept()).toEqual([])
    // B executes, with its own content store: it fetches the pinned build and takes it
    const b = await device(await writer(), { policy: { mode: 'execute' } })
    expect(await run(b.session, 'ab')).toEqual({ out: first.out, taken: 1 })
    expect(b.session.derivationEvidence).toEqual([])
    // A pin that lies (the build for another memory cap): a device that verifies builds its own,
    // with the right outcome, and reports the pin
    const wrong = meter(lowerWasmExceptions(program), 2 * MEMORY)
    const liar = await page(context, wrong)
    const c = await liar.device(await liar.writer(), { policy: { mode: 'execute' }, verify: 'always' })
    expect(await liar.run(c.session, 'ab')).toEqual({ out: first.out, taken: 0 })
    expect(await c.kept()).toEqual([KEY])
    const made = casRef((await putBlobDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), right, 'public')).hash)
    expect(c.session.derivationEvidence).toEqual([{
      kind: 'overturn', domain: 'd', topic: 'proc', drvHash: KEY, claimedOutputRoot: liar.pinned, executedOutputRoot: made, claimers: [], pinned: true,
    }])
  }, 120_000)

  it('a branch takes the build its package pins, fetched when taken; without a pin it takes its own again, and the session keeps neither', async context => {
    const apply = async (branch: SessionBranchEngine, stdin: string) => {
      clearCompiledWasiProcV3Modules()
      clearPureWasiProcV3Memo()
      resetPerfCounters()
      const { topicStates } = await branch.apply([{ topic: 'proc', command: 'run', input: { stdin, run: stdin } }])
      return { out: (topicStates.proc as string[]).at(-1), taken: perfCounters()['wasi-proc-v3.build-taken'] ?? 0 }
    }
    const pinned = await page(context, meter(lowerWasmExceptions(program), MEMORY))
    const b = await pinned.device(await pinned.writer(), { policy: { mode: 'execute' } })
    const first = await apply(await b.session.openBranch('d', { isolateCas: true }), 'ab')
    expect(first).toEqual({ out: expect.stringMatching(/cleanup:/u), taken: 1 })
    // A device that verifies builds makes its own in a branch too
    const c = await pinned.device(await pinned.writer(), { policy: { mode: 'execute' }, verify: 'always' })
    expect(await apply(await c.session.openBranch('d', { isolateCas: true }), 'ab')).toEqual({ out: first.out, taken: 0 })

    const plain = await page(context)
    const d = await plain.device(await plain.writer(), { policy: { mode: 'execute' }, attest: true })
    const branch = await d.session.openBranch('d', { isolateCas: true })
    expect(await apply(branch, 'ab')).toEqual({ out: first.out, taken: 0 })
    expect((await apply(branch, 'abc')).taken).toBe(1)
    expect(await d.kept()).toEqual([])
  }, 120_000)
})
