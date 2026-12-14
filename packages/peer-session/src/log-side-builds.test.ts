// A side module build is a derivation too. The device that compiles a `.so` for a process keeps the
// build in its store and claims it on the page. A trusting device that runs the same process later
// takes that build instead of compiling: it fetches the program and checks it against the build key.
// A device whose policy verifies builds compiles them anyway and compares. A claimed build that is
// not the build its key names is never run: the device compiles and reports the claim.
import { readFileSync } from 'node:fs'
import { signFact } from '@chronolog/kernel'
import { buildClaimPart } from '@chronolog/derivations'
import {
  clearPureWasiProcV3Memo, clearSideBuilds, compileWasmContinuation, compileWasmContinuationSide, putWasiProcV3Descriptor,
  putWasmContinuationProgram, QuickJsSandbox, sideBuildKey, SIDE_BUILD_FORMAT, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag, putTreeDag } from '@chronolog/records'
import { describe, expect, it, type TestContext } from 'vitest'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, type VerifySetting } from './log-session.js'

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

type Derive = { policy: { mode: 'execute' } | { mode: 'trust'; trustedSigners: '*'; threshold: 1 }; attest?: boolean; verify?: VerifySetting }
const TRUST = { mode: 'trust', trustedSigners: '*', threshold: 1 } as const

async function page(context: TestContext) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity({ accountId: 'owner' })
  const { logId, domains } = await createLog(host, { creator: owner, domains: [{ domain: 'd', label: 'public', isDefaultDomain: true, topics: ['proc'] }] })
  const sandboxes: QuickJsSandbox[] = []
  context.onTestFinished(() => { for (const s of sandboxes) s.dispose() })
  /** A device with its own content store and local store, and the builds it kept there */
  const device = async (identity: ReturnType<typeof createLogIdentity>, derive: Derive) => {
    const sandbox = new QuickJsSandbox()
    sandboxes.push(sandbox)
    const bytes = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = await LogSession.open({ logId, domains, identity, host, store: bytes, modules: { cas, sandbox, derive } })
    await session.bootFromHost()
    await session.syncWithHost()
    const kept = async () => {
      await session.flush()
      return (await bytes.entries()).map(e => e.key).filter(k => k.includes('/sb/')).map(k => k.slice(k.lastIndexOf('/') + 1)).sort()
    }
    return { session, cas, kept }
  }
  const writer = async (accountId: string) => {
    const identity = createLogIdentity({ accountId })
    await admitPrincipal(host, logId, { admitter: owner, principalHex: identity.publicKeyHex, role: 'writer' })
    return identity
  }
  const a = await device(owner, { policy: { mode: 'execute' }, attest: true })
  const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
  const main = await compileWasmContinuation(fixture('main.wasm'), { ...limits, allowWasi: true })
  const lib = (await putTreeDag(a.cas, Object.fromEntries(['liba.so', 'libb.so'].map(n => [n, fixture(n)])), 'public')).ref
  const descriptor = await putWasiProcV3Descriptor(a.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib },
    program: await putWasmContinuationProgram(a.cas, main, 'public'), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
  }, 'public')
  const reducer = await putPackageDag(a.cas, { name: 'test/side-builds', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
    files: { 'index.mjs': REDUCER }, builtins: ['chronolog:derive'] }, 'public')
  expect((await a.session.bindTopic({ domain: 'd', topic: 'proc', module: reducer.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await a.session.syncWithHost()
  let runs = 0
  /** Run the process on `s` with `stdin` (a step of its own: no claim answers it), as a fresh process would (no build in memory, no result memo) */
  const run = async (s: LogSession, stdin: string) => {
    clearSideBuilds()
    clearPureWasiProcV3Memo()
    await s.authorCommand({ domain: 'd', topic: 'proc', command: 'run', input: { stdin, run: String(++runs) } })
    await s.syncWithHost()
    return (await s.query('d', 'proc', null) as string[]).at(-1)
  }
  const buildOf = (name: string) => compileWasmContinuationSide(main, fixture(name))
  const keyOf = (name: string) => sideBuildKey(main, buildOf(name).sourceHash)
  return { host, logId, a, device, writer, run, buildOf, keyOf }
}

describe('side module builds as claimed derivations', () => {
  it('keeps and claims a build, and a trusting device takes it instead of compiling', async context => {
    const { a, device, writer, run, buildOf, keyOf } = await page(context)
    const done = await run(a.session, 'abXtsq')
    expect(done).toMatch(/^start\na: liba count=1007/u)
    // A compiled liba and libb, kept them and claimed them
    const keys = [keyOf('liba.so'), keyOf('libb.so')].sort()
    expect(await a.kept()).toEqual(keys)
    await a.session.syncWithHost()
    const b = await device(await writer('b'), { policy: TRUST })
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
    const c = await device(await writer('c'), { policy: TRUST, verify: 'always' })
    expect(await run(c.session, 'abXtsq')).toBe(done)
    expect(await c.kept()).toEqual(keys)
    expect(c.session.derivationEvidence).toEqual([])
  }, 120_000)

  it('never takes a claimed build that is not the build its key names: the device compiles and reports it', async context => {
    const { host, logId, a, device, writer, run, keyOf, buildOf } = await page(context)
    const mallory = await writer('mallory')
    // Mallory claims liba's program as the build of libb
    const wrong = await putWasmContinuationProgram(a.cas, buildOf('liba.so'), 'public')
    await a.session.publishContent([wrong.slice('cas:sha256-'.length)])
    const forged = signFact({
      v: 1, author: mallory.publicKey, authorTime: Date.now(), target: { kind: 'log', logId }, label: 'public',
      parts: [buildClaimPart({ kind: 'execution', derivationHash: keyOf('libb.so'), outputRoot: wrong, runtime: SIDE_BUILD_FORMAT })],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
    }, mallory.signingSeed)
    expect(await host.submitEntry(logId, { domain: 'd', publicFact: forged })).toMatchObject({ ok: true })
    const b = await device(await writer('b'), { policy: TRUST })
    // B compiles libb (the claim fails its check) and liba (no claim): the same output as anywhere
    const done = await run(b.session, 'abXtsq')
    expect(done).toMatch(/^start\na: liba count=1007/u)
    expect(await b.kept()).toEqual([keyOf('liba.so'), keyOf('libb.so')].sort())
    const right = await putWasmContinuationProgram(b.cas, buildOf('libb.so'), 'public')
    expect(b.session.derivationEvidence).toEqual([{
      kind: 'overturn', domain: 'd', topic: 'proc', drvHash: keyOf('libb.so'), claimedOutputRoot: wrong, executedOutputRoot: right,
      claimers: [mallory.publicKeyHex],
    }])
  }, 120_000)
})
