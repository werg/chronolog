import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { FoldInterruptedError } from '@chronolog/kernel'
import { DerivationTable, type DerivationClaim, type DerivePolicy } from './derivation-table.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { MACHINE_BUILTIN_ID } from './machine-bridge.js'
import { MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, putMachineDescriptor } from './machine-derivation.js'
import { pinnedFixture } from './pinned-continuation-fixture.js'
import { QuickJsSandbox, type ReducerInvocationInput, type ReducerInvocationResult } from './quickjs-sandbox.js'
import { putWasiProcessDescriptor, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE } from './wasi-process-derivation.js'
import { buildInvocationWasiProcWasm } from './wasi-process-test-fixture.js'

const EMULATOR = new Uint8Array(readFileSync(new URL('../assets/machine/riscv-reactor.wasm', import.meta.url)))

/** A descriptor host: the "run" adds an input to a context value, and records that it read it. */
const HOST = `
import { open } from 'chronolog:machine';
export default {
  derive({ inputs, context }) { return { output: { sum: inputs.a + context.b, opened: typeof open }, reads: { b: context.b } }; },
  query(context, q) { return q.query === 'valid' && q.reads.b === context.b; },
};
`

const REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx) {
    const p = tx.payload;
    if (p.swallow) {
      try { return { ok: true, state: { out: derive(p.req) } }; }
      catch (e) { return { ok: true, state: { caught: String(e && e.message) } }; }
    }
    return { ok: true, state: { out: derive(p.req) } };
  },
};
`

async function setup() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const emulator = await cas.put(EMULATOR, [], 'public')
  const host = `cas:sha256-${await cas.put(utf8(HOST), [], 'public')}`
  const reducer = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
  const fn = await putMachineDescriptor(cas, {
    format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: `cas:sha256-${emulator}`, builtin: MACHINE_BUILTIN_ID,
    host: { module: host, imports: {} }, maxRamBytes: 1 << 20, maxFuel: 1_000_000,
  })
  return { cas, fn, reducer }
}

type Env = Awaited<ReturnType<typeof setup>>

/** A sandbox that counts runs (`derive`) and validity checks (`query`) made through it. */
function counting(sandbox: QuickJsSandbox) {
  const counts = { runs: 0, checks: 0 }
  return {
    counts,
    invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
      if (input.method === 'derive') counts.runs++
      if (input.method === 'query') counts.checks++
      return sandbox.invoke(input)
    },
  }
}

function table(env: Env, sandbox: QuickJsSandbox, policy: DerivePolicy, claims: DerivationClaim[] = [], allowed = [env.fn]) {
  const s = counting(sandbox)
  const t = new DerivationTable({ cas: env.cas, sandbox: s, allowed: new Set(allowed), policy, claims: () => claims })
  return { t, counts: s.counts }
}

function call(env: Env, derive: DerivationTable, payload: JsonValue): ReducerInvocationInput {
  return {
    imports: { 'app/r': env.reducer },
    builtins: {},
    derive,
    moduleSpecifier: 'app/r',
    exportName: 'default',
    method: 'reduce',
    logId: 'a'.repeat(64),
    state: null,
    payload,
    tx: { logId: 'a'.repeat(64), opId: 'b'.repeat(64), author: 'c'.repeat(64), authorTimestampMs: 1, operationId: 'b'.repeat(64) },
    topics: {},
    executionState: null,
    publicOnly: true,
    cas: env.cas,
    casPartition: 'public',
    readOnly: false,
    maxMemoryBytes: 32 * 1024 * 1024,
    maxFuel: 1_000_000,
    reportUsage: true,
  }
}

const value = (r: ReducerInvocationResult) => {
  if (!r.ok) throw new Error(`${r.code} ${r.detail ?? ''}`)
  return (r.value as { state: Record<string, unknown> }).state
}

const put = async (env: Env, v: JsonValue) => `cas:sha256-${await env.cas.put(utf8(canonicalJson(v)), [], 'public')}`

/** A claim: the output and the read set of the run it reports, stored. */
async function claim(env: Env, output: JsonValue, reads: JsonValue, signerHex: string): Promise<DerivationClaim> {
  return { runtime: MACHINE_PROFILE, signerHex, outputRoot: await put(env, output), readsRoot: await put(env, reads), factId: 'f'.repeat(64) }
}

const ALICE = '1'.repeat(64)
const BOB = '2'.repeat(64)

describe('chronolog:derive', () => {
  it('hashes what a call asks for once, however often its keys are needed, and by content', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const inputs = { a: 2, pad: 'x'.repeat(20_000) }, req = { fn: env.fn, inputs, context: { b: 40 } }
    const { t, counts } = table(env, sandbox, { mode: 'execute' })
    const hashed = async (work: () => unknown) => {
      resetPerfCounters()
      await work()
      return perfCounters()['sha256Sync.bytes'] ?? 0
    }
    const ran = await hashed(async () => {
      expect(t.answer(req)).toBeUndefined()
      await t.resolve(req)
      expect(t.answer(req)).toEqual({ output: { sum: 42, opened: 'function' } })
    })
    expect(counts.runs).toBe(1)
    expect(ran).toBeGreaterThan(20_000)
    expect(ran).toBeLessThan(40_000)
    // The same request in another object (a call run again) is the same content
    expect(await hashed(() => t.answer(structuredClone(req)))).toBe(0)
    // An object changed since is another request
    const drvHash = t.known(req)?.keys.drvHash
    inputs.a = 3
    expect(t.answer(req)).toBeUndefined()
    await t.resolve(req)
    expect(t.answer(req)).toEqual({ output: { sum: 43, opened: 'function' } })
    expect(t.known(req)?.keys.drvHash).not.toBe(drvHash)
    sandbox.dispose()
  })

  it('runs a derivation once, answers it again from the table, and the pending interrupt is uncatchable', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const { t, counts } = table(env, sandbox, { mode: 'execute' })
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    expect(value(await sandbox.invoke(call(env, t, { req })))).toEqual({ out: { sum: 42, opened: 'function' } })
    expect(counts.runs).toBe(1)
    // A reducer that catches everything still never sees the interrupt
    expect(value(await sandbox.invoke(call(env, t, { req: { ...req, inputs: { a: 3 } }, swallow: true })))).toEqual({ out: { sum: 43, opened: 'function' } })
    expect(counts.runs).toBe(2)
    // Known answers cost no run
    expect(value(await sandbox.invoke(call(env, t, { req })))).toEqual({ out: { sum: 42, opened: 'function' } })
    expect(counts.runs).toBe(2)
    // Another context is another answer
    expect(value(await sandbox.invoke(call(env, t, { req: { ...req, context: { b: 1 } } })))).toEqual({ out: { sum: 3, opened: 'function' } })
    expect(counts.runs).toBe(3)
    sandbox.dispose()
  })

  it('takes a trusted claim valid for the context, recomputes a stale one, and ignores untrusted or too few signers', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const honest = await claim(env, { sum: 42, opened: 'function' }, { b: 40 }, ALICE)
    const trust = (threshold: number): DerivePolicy => ({ mode: 'trust', trustedSigners: new Set([ALICE, BOB]), threshold })

    const taken = table(env, sandbox, trust(1), [honest])
    expect(value(await sandbox.invoke(call(env, taken.t, { req })))).toEqual({ out: { sum: 42, opened: 'function' } })
    expect(taken.counts).toEqual({ runs: 0, checks: 1 })
    expect(taken.t.known(req)?.basis).toBe('claimed')

    // The drive moved on: what the claim read is no longer there, so it runs
    const stale = table(env, sandbox, trust(1), [honest])
    expect(value(await sandbox.invoke(call(env, stale.t, { req: { ...req, context: { b: 7 } } })))).toEqual({ out: { sum: 9, opened: 'function' } })
    expect(stale.counts).toEqual({ runs: 1, checks: 1 })

    const untrusted = table(env, sandbox, trust(1), [{ ...honest, signerHex: '3'.repeat(64) }])
    await sandbox.invoke(call(env, untrusted.t, { req }))
    expect(untrusted.counts).toEqual({ runs: 1, checks: 0 })

    const tooFew = table(env, sandbox, trust(2), [honest])
    await sandbox.invoke(call(env, tooFew.t, { req }))
    expect(tooFew.counts).toEqual({ runs: 1, checks: 0 })

    const quorum = table(env, sandbox, trust(2), [honest, { ...honest, signerHex: BOB }])
    await sandbox.invoke(call(env, quorum.t, { req }))
    expect(quorum.counts).toEqual({ runs: 0, checks: 1 })

    // A claim that names no read set cannot be checked: it counts for nothing
    const unchecked = table(env, sandbox, trust(1), [{ ...honest, readsRoot: null }])
    await sandbox.invoke(call(env, unchecked.t, { req }))
    expect(unchecked.counts).toEqual({ runs: 1, checks: 0 })
    sandbox.dispose()
  })

  it('drops a signer that claims two outputs for one run, and runs a disputed derivation instead of choosing', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const trust = (threshold: number): DerivePolicy => ({ mode: 'trust', trustedSigners: new Set([ALICE, BOB]), threshold })
    const right = await claim(env, { sum: 42, opened: 'function' }, { b: 40 }, ALICE)
    const wrong = await claim(env, { sum: 99, opened: 'function' }, { b: 40 }, ALICE)

    // Alice equivocates (two outputs for one read set): only Bob's claim counts
    const seen: string[] = []
    const s1 = counting(sandbox)
    const t1 = new DerivationTable({ cas: env.cas, sandbox: s1, allowed: new Set([env.fn]), policy: trust(1), claims: () => [right, wrong, { ...right, signerHex: BOB }], onEquivocation: signer => { seen.push(signer) } })
    expect(value(await sandbox.invoke(call(env, t1, { req })))).toEqual({ out: { sum: 42, opened: 'function' } })
    expect(seen).toEqual([ALICE])
    expect(s1.counts).toEqual({ runs: 0, checks: 1 })
    expect(t1.known(req)?.claimers).toEqual([BOB])

    // Two eligible signers, two outputs for one valid run: a dispute, so it runs
    const disputes: unknown[] = []
    const s2 = counting(sandbox)
    const t2 = new DerivationTable({ cas: env.cas, sandbox: s2, allowed: new Set([env.fn]), policy: trust(1), claims: () => [right, { ...wrong, signerHex: BOB }], onDispute: d => { disputes.push(d) } })
    expect(value(await sandbox.invoke(call(env, t2, { req })))).toEqual({ out: { sum: 42, opened: 'function' } })
    expect(disputes).toHaveLength(1)
    expect(s2.counts.runs).toBe(1)
    expect(t2.known(req)?.basis).toBe('executed')
    sandbox.dispose()
  })

  it('charges the guest the same whether a replica trusted a claim or ran it', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const honest = await claim(env, { sum: 42, opened: 'function' }, { b: 40 }, ALICE)
    const executed = await sandbox.invoke(call(env, table(env, sandbox, { mode: 'execute' }).t, { req }))
    const claimed = await sandbox.invoke(call(env, table(env, sandbox, { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, [honest]).t, { req }))
    expect(executed.ok && claimed.ok).toBe(true)
    expect(claimed.usage).toEqual(executed.usage)
    sandbox.dispose()
  })

  it('claims-only: waits for attestation or on a dispute, never runs, and takes a valid eligible claim', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const policy: DerivePolicy = { mode: 'claims-only', trustedSigners: new Set([ALICE, BOB]), threshold: 1 }
    const waiting = table(env, sandbox, policy)
    const err = await sandbox.invoke(call(env, waiting.t, { req })).then(() => null, (e: unknown) => e)
    expect(err).toBeInstanceOf(FoldInterruptedError)
    expect((err as FoldInterruptedError).detail).toMatch(/^DERIVATION_AWAITING_ATTESTATION:/u)
    expect(waiting.counts.runs).toBe(0)

    const right = await claim(env, { sum: 42, opened: 'function' }, { b: 40 }, ALICE)
    const wrong = await claim(env, { sum: 7, opened: 'function' }, { b: 40 }, BOB)
    const disputed = table(env, sandbox, policy, [right, wrong])
    const err2 = await sandbox.invoke(call(env, disputed.t, { req })).then(() => null, (e: unknown) => e)
    expect((err2 as FoldInterruptedError).detail).toMatch(/^DERIVATION_DISPUTED:/u)
    expect(disputed.counts.runs).toBe(0)

    const attested = table(env, sandbox, policy, [right])
    expect(value(await sandbox.invoke(call(env, attested.t, { req })))).toEqual({ out: { sum: 42, opened: 'function' } })
    expect(attested.t.executes).toBe(false)
    sandbox.dispose()
  })

  it('an untagged claim names no profile and counts for nothing: a claims-only replica still waits', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const policy: DerivePolicy = { mode: 'claims-only', trustedSigners: new Set([ALICE]), threshold: 1 }
    const right = await claim(env, { sum: 42, opened: 'function' }, { b: 40 }, ALICE)
    const untagged = table(env, sandbox, policy, [{ ...right, runtime: null }])
    const err = await sandbox.invoke(call(env, untagged.t, { req })).then(() => null, (e: unknown) => e)
    expect(err).toBeInstanceOf(FoldInterruptedError)
    expect((err as FoldInterruptedError).detail).toMatch(/^DERIVATION_AWAITING_ATTESTATION:/u)
    expect(untagged.counts.runs).toBe(0)
    // The same claim tagged with the machine profile is taken
    const tagged = table(env, sandbox, policy, [right])
    expect(value(await sandbox.invoke(call(env, tagged.t, { req })))).toEqual({ out: { sum: 42, opened: 'function' } })
    sandbox.dispose()
  })

  it('a failed run is an output only when its code is deterministic; else the fold waits', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const failing = {
      invoke: (input: ReducerInvocationInput): Promise<ReducerInvocationResult> => input.method === 'derive'
        ? Promise.resolve({ ok: false, code: 'vm:timeout' } as unknown as ReducerInvocationResult)
        : sandbox.invoke(input),
    }
    const fault = new DerivationTable({ cas: env.cas, sandbox: failing, allowed: new Set([env.fn]), policy: { mode: 'execute' } })
    const err = await sandbox.invoke(call(env, fault, { req })).then(() => null, (e: unknown) => e)
    expect(err).toBeInstanceOf(FoldInterruptedError)
    expect((err as FoldInterruptedError).reason).toBe('host-fault')
    const outcome = new DerivationTable({ cas: env.cas, sandbox: failing, allowed: new Set([env.fn]), policy: { mode: 'execute' }, isDeterministicCode: c => c === 'vm:timeout' })
    expect(value(await sandbox.invoke(call(env, outcome, { req })))).toEqual({ out: { rejected: 'vm:timeout' } })
    sandbox.dispose()
  })

  it('a refusing table (a private domain) refuses every request as an error the guest sees, and runs nothing', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const s = counting(sandbox)
    const t = new DerivationTable({ cas: env.cas, sandbox: s, allowed: new Set([env.fn]), policy: { mode: 'execute' }, refuse: 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED: not here' })
    expect(value(await sandbox.invoke(call(env, t, { req: { fn: env.fn, inputs: { a: 1 }, context: { b: 2 } }, swallow: true })))).toEqual({ caught: 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED: not here' })
    expect(s.counts.runs).toBe(0)
    sandbox.dispose()
  })

  it('a missing descriptor is missing content (fetched, then tried again), never an outcome', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const absent = `cas:sha256-${'e'.repeat(64)}`
    const { t } = table(env, sandbox, { mode: 'execute' }, [], [absent])
    const err = await sandbox.invoke(call(env, t, { req: { fn: absent, inputs: {}, context: null } })).then(() => null, (e: unknown) => e)
    expect(err).toBeInstanceOf(MissingDependencyError)
    sandbox.dispose()
  })

  it('verifyClaimed runs what was taken from claims: a match becomes executed, a contradiction is replaced and reported', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const lie = await claim(env, { sum: 1000, opened: 'function' }, { b: 40 }, ALICE)
    const overturns: unknown[] = []
    const s1 = counting(sandbox)
    const t = new DerivationTable({ cas: env.cas, sandbox: s1, allowed: new Set([env.fn]), policy: { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, claims: () => [lie], onOverturn: o => { overturns.push(o) } })
    expect(value(await sandbox.invoke(call(env, t, { req })))).toEqual({ out: { sum: 1000, opened: 'function' } })
    expect(t.hasClaimed).toBe(true)
    const r = await t.verifyClaimed()
    expect(r.verified).toBe(0)
    expect(r.overturned).toHaveLength(1)
    expect(overturns).toHaveLength(1)
    expect(t.hasClaimed).toBe(false)
    expect(t.known(req)?.basis).toBe('executed')
    expect(value(await sandbox.invoke(call(env, t, { req })))).toEqual({ out: { sum: 42, opened: 'function' } })

    const honest = await claim(env, { sum: 42, opened: 'function' }, { b: 40 }, ALICE)
    const t2 = new DerivationTable({ cas: env.cas, sandbox: counting(sandbox), allowed: new Set([env.fn]), policy: { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, claims: () => [honest] })
    await sandbox.invoke(call(env, t2, { req }))
    expect((await t2.verifyClaimed()).verified).toBe(1)
    expect(t2.known(req)?.basis).toBe('executed')
    sandbox.dispose()
  })

  it('refuses a descriptor the binding was not granted, as an error the guest sees', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const { t, counts } = table(env, sandbox, { mode: 'execute' }, [], [])
    expect(value(await sandbox.invoke(call(env, t, { req: { fn: env.fn, inputs: {}, context: null }, swallow: true })))).toEqual({ caught: 'DERIVE_FN_NOT_GRANTED' })
    expect(counts.runs).toBe(0)
    sandbox.dispose()
  })

  it('refuses content that is no descriptor in any version, as an error the guest sees', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    for (const content of ['no JSON', '', '{"format":', 'null', '7', '[{"profile":"machine-v1"}]']) {
      const fn = `cas:sha256-${await env.cas.put(utf8(content), [], 'public')}`
      const { t, counts } = table(env, sandbox, { mode: 'execute' }, [], [fn])
      const req = { fn, inputs: {}, context: null }
      // Asked for again, now that the table knows: the same outcome, for the same fuel
      const [first, again] = [await sandbox.invoke(call(env, t, { req, swallow: true })), await sandbox.invoke(call(env, t, { req, swallow: true }))]
      expect(value(first), content).toEqual({ caught: 'DERIVE_DESCRIPTOR_INVALID' })
      expect(again).toEqual(first)
      const { t: trusting } = table(env, sandbox, { mode: 'trust', trustedSigners: '*', threshold: 1 }, [], [fn])
      expect(value(await sandbox.invoke(call(env, trusting, { req, swallow: true })))).toEqual({ caught: 'DERIVE_DESCRIPTOR_INVALID' })
      expect(counts.runs).toBe(0)
      // Uncaught, it is the program's own refusal
      expect(await sandbox.invoke(call(env, t, { req }))).toMatchObject({ ok: false, code: 'reducer:crash', detail: expect.stringContaining('DERIVE_DESCRIPTOR_INVALID') as string })
    }
    sandbox.dispose()
  })

  it('stops at a descriptor a later version may know, whatever the guest catches', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const known = JSON.parse(new TextDecoder().decode((await env.cas.get(env.fn.slice('cas:sha256-'.length), 'public'))!.bytes)) as Record<string, JsonValue>
    for (const later of [{}, { ...known, profile: 'machine-v9' }, { ...known, aLaterField: true }, { ...known, maxFuel: 'unlimited' }]) {
      const fn = await put(env, later)
      const { t } = table(env, sandbox, { mode: 'execute' }, [], [fn])
      await expect(sandbox.invoke(call(env, t, { req: { fn, inputs: {}, context: null }, swallow: true })), canonicalJson(later)).rejects.toThrow()
    }
    sandbox.dispose()
  })

  it('is only granted by the invocation', async () => {
    const env = await setup()
    const sandbox = new QuickJsSandbox()
    const { derive: _drop, ...without } = call(env, table(env, sandbox, { mode: 'execute' }).t, { req: { fn: env.fn, inputs: {}, context: null } })
    const r = await sandbox.invoke(without)
    expect(r.ok).toBe(false)
    expect(r.ok ? '' : `${r.code} ${r.detail ?? ''}`).toContain('chronolog:derive')
    sandbox.dispose()
  })
})

/** A host that reads the log: the price of `inputs.k` in the `prices` topic, through its program. */
const LOG_HOST = `
export default {
  derive({ inputs }, ctx) {
    const q = { key: inputs.k };
    const price = ctx.query('prices', q);
    return { output: { price }, reads: { prices: [{ q, answer: price }] } };
  },
  query(context, q, ctx) {
    return q.query === 'valid' && q.reads.prices.every(r => ctx.query('prices', r.q) === r.answer);
  },
};
`
const PRICES = `export default { reduce(s) { return { ok: true, state: s } }, query(state, q) { return state === null ? null : (state[q.key] ?? null) } };`

async function logSetup(queriesLog: boolean) {
  const env = await setup()
  const host = `cas:sha256-${await env.cas.put(utf8(LOG_HOST), [], 'public')}`
  const prices = `cas:sha256-${await env.cas.put(utf8(PRICES), [], 'public')}`
  const fn = await putMachineDescriptor(env.cas, {
    format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: await readDescriptorEmulator(env),
    builtin: MACHINE_BUILTIN_ID, host: { module: host, imports: {} }, maxRamBytes: 1 << 20, maxFuel: 1_000_000,
    ...(queriesLog ? { queriesLog: true as const } : {}),
  })
  const at = (topics: Record<string, JsonValue>, derive: DerivationTable, req: JsonValue): ReducerInvocationInput => ({
    ...call({ ...env, fn }, derive, { req }),
    imports: { 'app/r': env.reducer, 'app/prices': prices },
    topics,
    topicBindings: { prices: { module: 'app/prices', export: 'default' } },
  })
  return { env: { ...env, fn }, at }
}

async function readDescriptorEmulator(env: Env): Promise<string> {
  const { readMachineDescriptor } = await import('./machine-derivation.js')
  return (await readMachineDescriptor(env.cas, env.fn)).emulator
}

describe('chronolog:derive reading the log', () => {
  it('keeps pinned continuation and WASI runs independent of the log view and attributes each use to its fact', async () => {
    const e = await pinnedFixture()
    const program = `cas:sha256-${await e.cas.put(buildInvocationWasiProcWasm(), [], 'public')}`
    const wasi = await putWasiProcessDescriptor(e.cas, { format: WASI_PROCESS_DESCRIPTOR_FORMAT,
      profile: WASI_PROCESS_PROFILE, program, maxMemoryBytes: 1 << 20, maxFuel: 1_000_000 })
    const env = { cas: e.cas, fn: e.fn, reducer: `cas:sha256-${await e.cas.put(utf8(REDUCER), [], 'public')}` }
    const facts: string[] = []
    const t = e.table({ allowed: new Set([e.fn, wasi]), onUse: (_answer, id) => { if (id !== undefined) facts.push(id) } })
    const sandbox = new QuickJsSandbox()
    try {
      for (const req of [{ ...e.request }, { fn: wasi, context: null, inputs: { inputs: {}, params: {
        args: ['tick'], env: {}, intentId: 'wasi', authorTimestampMs: 1, pageRoots: [] } } }]) {
        const run = async (price: number, factId: string) => {
          const input = call(env, t, { req })
          return value(await sandbox.invoke({ ...input, topics: { prices: { tea: price } }, tx: { ...input.tx!, factId } }))
        }
        const first = await run(3, ALICE)
        expect(first.out).toMatchObject(req.fn === wasi ? { exitCode: 0 } : { sequence: 1 })
        const answer = t.known(req)!
        expect(answer.view).toBeUndefined()
        expect(answer.reads).toEqual({ context: null })
        expect(await run(4, BOB)).toEqual(first)
        expect(t.known(req)).toBe(answer)
      }
      expect(e.executed).toEqual([e.request.inputs])
      expect(facts).toEqual([ALICE, BOB, ALICE, BOB])
    } finally { sandbox.dispose() }
  })

  it('checks a changed query program even when the topics object is unchanged', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = new QuickJsSandbox()
    const { t } = table(env, sandbox, { mode: 'execute' })
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    const input = at({ prices: { tea: 3, cake: 8 } }, t, req)
    const replacement = `cas:sha256-${await env.cas.put(utf8(PRICES.replace('state[q.key]', 'state.cake')), [], 'public')}`
    try {
      expect(value(await sandbox.invoke(input))).toEqual({ out: { price: 3 } })
      const imports = { ...input.imports, 'app/prices': replacement, 'app/old': input.imports['app/prices']! }
      expect(value(await sandbox.invoke({ ...input, imports }))).toEqual({ out: { price: 8 } })
      const topicBindings = { prices: { module: 'app/old', export: 'default' } }
      expect(value(await sandbox.invoke({ ...input, imports, topicBindings }))).toEqual({ out: { price: 3 } })
    } finally { sandbox.dispose() }
  })

  it('never attaches a delayed validity check to the replacement answer of a concurrent fold', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = new QuickJsSandbox()
    let pause!: () => void, resume!: () => void
    const paused = new Promise<void>(resolve => { pause = resolve })
    const resumed = new Promise<void>(resolve => { resume = resolve })
    const checking = { prices: { tea: 3 } }
    const t = new DerivationTable({ cas: env.cas, allowed: new Set([env.fn]), policy: { mode: 'execute' },
      sandbox: { async invoke(input) {
        if (input.method === 'query' && input.topics === checking) { pause(); await resumed }
        return sandbox.invoke(input)
      } } })
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    try {
      await t.resolve(req, at({ prices: { tea: 3 } }, t, req))
      const earlier = at(checking, t, req)
      const later = at({ prices: { tea: 4 } }, t, req)
      const pending = t.resolve(req, earlier)
      await paused
      await t.resolve(req, later)
      expect(t.answer(req, later)).toEqual({ output: { price: 4 } })
      resume()
      await pending
      expect(t.answer(req, earlier)).toEqual({ output: { price: 3 } })
    } finally { resume(); sandbox.dispose() }
  })

  it('never runs, or leaves pending, what a claim answers once the topics it read are finished', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = new QuickJsSandbox()
    const claims = [await claim(env, { price: 4 }, { prices: [{ q: { key: 'tea' }, answer: 4 }] }, ALICE)]
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    try {
      for (const defer of [undefined, { forMs: 60_000, now: () => 0, applies: () => true }]) {
        const s = counting(sandbox)
        const t = new DerivationTable({ cas: env.cas, sandbox: s, allowed: new Set([env.fn]), claims: () => claims,
          policy: { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, ...(defer === undefined ? {} : { defer }) })
        // A fold ahead of its turn: the fact before it is still about to set the price the claim read
        let read = false
        const early = at({ get prices() { read = true; return { tea: 3 } } }, t, req)
        const beforeWork = (doubted?: boolean) => { if (read && doubted === true) throw new Error('UNFINISHED') }
        await expect(t.resolve(req, early, ALICE, { beforeWork })).rejects.toThrow('UNFINISHED')
        expect([s.counts.runs, t.hasPending]).toEqual([0, false])
        // At its turn the claim holds
        const turn = at({ prices: { tea: 4 } }, t, req)
        await t.resolve(req, turn, ALICE, { beforeWork: () => undefined })
        expect(t.answer(req, turn)).toEqual({ output: { price: 4 } })
        expect([s.counts.runs, t.hasClaimed]).toEqual([0, true])
      }
    } finally { sandbox.dispose() }
  })

  it('checks a displaced provisional result against its original log view before finality', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = new QuickJsSandbox()
    const claims = [await claim(env, { price: 99 }, { prices: [{ q: { key: 'tea' }, answer: 3 }] }, ALICE)]
    const overturned: string[] = []
    const t = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([env.fn]),
      policy: { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 },
      claims: () => claims, onOverturn: o => overturned.push(o.claimedOutputRoot) })
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    try {
      expect(value(await sandbox.invoke(at({ prices: { tea: 3 } }, t, req)))).toEqual({ out: { price: 99 } })
      expect(value(await sandbox.invoke(at({ prices: { tea: 4 } }, t, req)))).toEqual({ out: { price: 4 } })
      expect(t.hasClaimed).toBe(true)
      await t.verifyClaimed()
      expect(t.hasClaimed).toBe(false)
      expect(overturned).toEqual([claims[0]!.outputRoot])
      expect(t.known(req)?.output).toEqual({ price: 4 })
      // Rebuilding the fold must not select the just-disproved claim again.
      expect(value(await sandbox.invoke(at({ prices: { tea: 3 } }, t, req)))).toEqual({ out: { price: 3 } })
    } finally { sandbox.dispose() }
  })

  it.each([3, 99])('invalidates a weaker read set across views even if its initial output (%i) was right', async price => {
    const { env, at } = await logSetup(true)
    const sandbox = new QuickJsSandbox()
    const claims = [await claim(env, { price }, { prices: [] }, ALICE)]
    const { t } = table(env, sandbox, { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, claims)
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    const second = at({ prices: { tea: 4 } }, t, req)
    try {
      expect(value(await sandbox.invoke(at({ prices: { tea: 3 } }, t, req)))).toEqual({ out: { price } })
      expect(value(await sandbox.invoke(second))).toEqual({ out: { price } })
      // The earlier claim remains in the log. It cannot determine the rebuilt result.
      expect((await t.verifyClaimed()).overturned).toHaveLength(1)
      expect(value(await sandbox.invoke(second))).toEqual({ out: { price: 4 } })
    } finally { sandbox.dispose() }
  })

  it("a host that queries the log reads the asking reducer's view, and its answer is used only where those queries answer the same", async () => {
    const { env, at } = await logSetup(true)
    const sandbox = new QuickJsSandbox()
    const { t, counts } = table(env, sandbox, { mode: 'execute' })
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    expect(value(await sandbox.invoke(at({ prices: { tea: 3, cake: 5 } }, t, req)))).toEqual({ out: { price: 3 } })
    expect(counts.runs).toBe(1)
    // Another view where tea still costs 3 (cake does not matter): checked, not run again
    expect(value(await sandbox.invoke(at({ prices: { tea: 3, cake: 9 } }, t, req)))).toEqual({ out: { price: 3 } })
    expect([counts.runs, counts.checks]).toEqual([1, 1])
    // The same view again: no check either
    const view = { prices: { tea: 3 } }
    await sandbox.invoke(at(view, t, req))
    const checks = counts.checks
    await sandbox.invoke(at(view, t, req))
    expect(counts.checks).toBe(checks)
    // Tea costs 4 now: the old answer is not this view's; it runs again
    expect(value(await sandbox.invoke(at({ prices: { tea: 4 } }, t, req)))).toEqual({ out: { price: 4 } })
    expect(counts.runs).toBe(2)
    sandbox.dispose()
  })

  it('takes a trusted claim only when its queries answer the same in this view', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = new QuickJsSandbox()
    const claims = [await claim(env, { price: 3 }, { prices: [{ q: { key: 'tea' }, answer: 3 }] }, ALICE)]
    const { t, counts } = table(env, sandbox, { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, claims)
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    expect(value(await sandbox.invoke(at({ prices: { tea: 3 } }, t, req)))).toEqual({ out: { price: 3 } })
    expect(counts.runs).toBe(0)
    expect(t.known(req)?.basis).toBe('claimed')
    // Where tea costs 4 the claim is no run of this view's: it runs
    expect(value(await sandbox.invoke(at({ prices: { tea: 4 } }, t, req)))).toEqual({ out: { price: 4 } })
    expect(counts.runs).toBe(1)
    sandbox.dispose()
  })

  it('discards views accepted from incomplete claimed reads when verification replaces them', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = new QuickJsSandbox()
    try {
      const claims = [await claim(env, { price: 9 }, { prices: [] }, ALICE)]
      const { t } = table(env, sandbox, { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, claims)
      const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
      const first = at({ prices: { tea: 3 } }, t, req)
      const later = at({ prices: { tea: 4 } }, t, req)
      expect(value(await sandbox.invoke(first))).toEqual({ out: { price: 9 } })
      expect(value(await sandbox.invoke(later))).toEqual({ out: { price: 9 } })
      claims.length = 0
      expect((await t.verifyClaimed()).overturned).toHaveLength(1)
      expect(value(await sandbox.invoke(first))).toEqual({ out: { price: 3 } })
      expect(value(await sandbox.invoke(later))).toEqual({ out: { price: 4 } })
    } finally { sandbox.dispose() }
  })

  it('a host that does not declare it sees no topics', async () => {
    const { env, at } = await logSetup(false)
    const sandbox = new QuickJsSandbox()
    const { t } = table(env, sandbox, { mode: 'execute' })
    expect(value(await sandbox.invoke(at({ prices: { tea: 3 } }, t, { fn: env.fn, inputs: { k: 'tea' }, context: null })))).toEqual({ out: { price: null } })
    sandbox.dispose()
  })
})
