import type { ReducerSandbox } from './reducer-host.js'
import { createInProcessSandbox } from './reducer-host-local.js'
import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { FoldInterruptedError } from '@chronolog/kernel'
import { DerivationTable, type DerivationClaim, type DerivePolicy } from './derivation-table.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { refOf, SAYS_OTHERWISE } from './quickjs-builds.fixture.js'
import { HOST_DESCRIPTOR_FORMAT, HOST_PROFILE, putHostDescriptor } from './host-descriptor.js'
import type { ReducerInvocationInput, ReducerInvocationResult } from './quickjs-sandbox.js'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { buildInvocationWasiProcWasm } from './wasi-process-test-fixture.js'


/** A descriptor host: the "run" adds an input to a context value, and records that it read it. */
const HOST = `
export default {
  derive({ inputs, context }) { return { output: { sum: inputs.a + context.b }, reads: { b: context.b } }; },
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
  const host = `cas:sha256-${await cas.put(utf8(HOST), [], 'public')}`
  const reducer = `cas:sha256-${await cas.put(utf8(REDUCER), [], 'public')}`
  const fn = await putHostDescriptor(cas, { format: HOST_DESCRIPTOR_FORMAT, profile: HOST_PROFILE, host: { module: host, imports: {} }, maxFuel: 1_000_000 })
  return { cas, fn, reducer }
}

type Env = Awaited<ReturnType<typeof setup>>

/** A sandbox that counts runs (`derive`) and validity checks (`query`) made through it. */
function counting(sandbox: ReducerSandbox) {
  const counts = { runs: 0, checks: 0 }
  return {
    counts,
    runJob: sandbox.runJob.bind(sandbox),
    invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
      if (input.method === 'derive') counts.runs++
      if (input.method === 'query') counts.checks++
      return sandbox.invoke(input)
    },
  }
}

function table(env: Env, sandbox: ReducerSandbox, policy: DerivePolicy, claims: DerivationClaim[] = [], allowed = [env.fn]) {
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
  return { runtime: HOST_PROFILE, signerHex, outputRoot: await put(env, output), readsRoot: await put(env, reads), factId: 'f'.repeat(64) }
}

const ALICE = '1'.repeat(64)
const BOB = '2'.repeat(64)

describe('chronolog:derive', () => {
  it('runs a device host under the interpreter its descriptor names, whichever the device was built with and the asking reducer runs under', async () => {
    const env = await setup(), sandbox = createInProcessSandbox(), says = `cas:sha256-${await env.cas.put(utf8(`export default { derive() { try { return { output: String(1n / 0n), reads: {} } } catch (e) { return { output: e.message, reads: {} } } }, query() { return true } }`), [], 'public')}`
    const descriptor = async (host: { readonly interpreter?: string }) => putHostDescriptor(env.cas, { format: HOST_DESCRIPTOR_FORMAT, profile: HOST_PROFILE, host: { module: says, imports: {}, ...host }, maxFuel: 1_000_000 })
    const own = await descriptor({}), other = await descriptor({ interpreter: refOf(SAYS_OTHERWISE) })
    // Another run by its name: what one gave is never taken for the other
    expect(other).not.toBe(own)
    const { t } = table(env, sandbox, { mode: 'execute' }, [], [own, other])
    const output = async (fn: string) => { const request = { fn, inputs: null, context: null }; await t.resolve(request); return (t.answer(request) as { output: unknown }).output }
    expect(await output(own)).toBe('BigInt division by zero')
    // Not here yet: it waits for the content, and gives no result of another interpreter
    await expect(output(other)).rejects.toMatchObject({ code: 'MISSING_DEPENDENCY', hash: refOf(SAYS_OTHERWISE).slice('cas:sha256-'.length) })
    await putBlobDag(env.cas, SAYS_OTHERWISE, 'public')
    expect(await output(other)).toBe('BigInt division by null')
    await expect(descriptor({ interpreter: 'quickjs' })).rejects.toThrow('HOST_DESCRIPTOR_INTERPRETER_INVALID')
  }, 60_000)

  it('hashes what a call asks for once, however often its keys are needed, and by content', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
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
      expect(t.answer(req)).toEqual({ output: { sum: 42 } })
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
    expect(t.answer(req)).toEqual({ output: { sum: 43 } })
    expect(t.known(req)?.keys.drvHash).not.toBe(drvHash)
    sandbox.dispose()
  })

  it('runs a derivation once, answers it again from the table, and the pending interrupt is uncatchable', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const { t, counts } = table(env, sandbox, { mode: 'execute' })
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    expect(value(await sandbox.invoke(call(env, t, { req })))).toEqual({ out: { sum: 42 } })
    expect(counts.runs).toBe(1)
    // A reducer that catches everything still never sees the interrupt
    expect(value(await sandbox.invoke(call(env, t, { req: { ...req, inputs: { a: 3 } }, swallow: true })))).toEqual({ out: { sum: 43 } })
    expect(counts.runs).toBe(2)
    // Known answers cost no run
    expect(value(await sandbox.invoke(call(env, t, { req })))).toEqual({ out: { sum: 42 } })
    expect(counts.runs).toBe(2)
    // Another context is another answer
    expect(value(await sandbox.invoke(call(env, t, { req: { ...req, context: { b: 1 } } })))).toEqual({ out: { sum: 3 } })
    expect(counts.runs).toBe(3)
    sandbox.dispose()
  })

  it('takes a trusted claim valid for the context, recomputes a stale one, and ignores untrusted or too few signers', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const honest = await claim(env, { sum: 42 }, { b: 40 }, ALICE)
    const trust = (threshold: number): DerivePolicy => ({ mode: 'trust', trustedSigners: new Set([ALICE, BOB]), threshold })

    const taken = table(env, sandbox, trust(1), [honest])
    expect(value(await sandbox.invoke(call(env, taken.t, { req })))).toEqual({ out: { sum: 42 } })
    expect(taken.counts).toEqual({ runs: 0, checks: 1 })
    expect(taken.t.known(req)?.basis).toBe('claimed')

    // The drive moved on: what the claim read is no longer there, so it runs
    const stale = table(env, sandbox, trust(1), [honest])
    expect(value(await sandbox.invoke(call(env, stale.t, { req: { ...req, context: { b: 7 } } })))).toEqual({ out: { sum: 9 } })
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

    // A claim tagged with no profile counts for nothing
    const untagged = table(env, sandbox, trust(1), [{ ...honest, runtime: '' }])
    await sandbox.invoke(call(env, untagged.t, { req }))
    expect(untagged.counts).toEqual({ runs: 1, checks: 0 })

    // A claim that names no read set cannot be checked: it counts for nothing
    const unchecked = table(env, sandbox, trust(1), [{ ...honest, readsRoot: null }])
    await sandbox.invoke(call(env, unchecked.t, { req }))
    expect(unchecked.counts).toEqual({ runs: 1, checks: 0 })
    sandbox.dispose()
  })

  it('drops a signer that claims two outputs for one run, and runs a disputed derivation instead of choosing', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const trust = (threshold: number): DerivePolicy => ({ mode: 'trust', trustedSigners: new Set([ALICE, BOB]), threshold })
    const right = await claim(env, { sum: 42 }, { b: 40 }, ALICE)
    const wrong = await claim(env, { sum: 99 }, { b: 40 }, ALICE)

    // Alice equivocates (two outputs for one read set): only Bob's claim counts
    const seen: string[] = []
    const s1 = counting(sandbox)
    const t1 = new DerivationTable({ cas: env.cas, sandbox: s1, allowed: new Set([env.fn]), policy: trust(1), claims: () => [right, wrong, { ...right, signerHex: BOB }], onEquivocation: signer => { seen.push(signer) } })
    expect(value(await sandbox.invoke(call(env, t1, { req })))).toEqual({ out: { sum: 42 } })
    expect(seen).toEqual([ALICE])
    expect(s1.counts).toEqual({ runs: 0, checks: 1 })
    expect(t1.known(req)?.claimers).toEqual([BOB])

    // Two eligible signers, two outputs for one valid run: a dispute, so it runs
    const disputes: unknown[] = []
    const s2 = counting(sandbox)
    const t2 = new DerivationTable({ cas: env.cas, sandbox: s2, allowed: new Set([env.fn]), policy: trust(1), claims: () => [right, { ...wrong, signerHex: BOB }], onDispute: d => { disputes.push(d) } })
    expect(value(await sandbox.invoke(call(env, t2, { req })))).toEqual({ out: { sum: 42 } })
    expect(disputes).toHaveLength(1)
    expect(s2.counts.runs).toBe(1)
    expect(t2.known(req)?.basis).toBe('executed')
    sandbox.dispose()
  })

  it('charges the guest the same whether a replica trusted a claim or ran it', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const honest = await claim(env, { sum: 42 }, { b: 40 }, ALICE)
    const executed = await sandbox.invoke(call(env, table(env, sandbox, { mode: 'execute' }).t, { req }))
    const claimed = await sandbox.invoke(call(env, table(env, sandbox, { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, [honest]).t, { req }))
    expect(executed.ok && claimed.ok).toBe(true)
    expect(claimed.usage).toEqual(executed.usage)
    sandbox.dispose()
  })

  it('claims-only: waits for attestation or on a dispute, never runs, and takes a valid eligible claim', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const policy: DerivePolicy = { mode: 'claims-only', trustedSigners: new Set([ALICE, BOB]), threshold: 1 }
    const waiting = table(env, sandbox, policy)
    const err = await sandbox.invoke(call(env, waiting.t, { req })).then(() => null, (e: unknown) => e)
    expect(err).toBeInstanceOf(FoldInterruptedError)
    expect((err as FoldInterruptedError).detail).toMatch(/^DERIVATION_AWAITING_ATTESTATION:/u)
    expect(waiting.counts.runs).toBe(0)

    const right = await claim(env, { sum: 42 }, { b: 40 }, ALICE)
    const wrong = await claim(env, { sum: 7 }, { b: 40 }, BOB)
    const disputed = table(env, sandbox, policy, [right, wrong])
    const err2 = await sandbox.invoke(call(env, disputed.t, { req })).then(() => null, (e: unknown) => e)
    expect((err2 as FoldInterruptedError).detail).toMatch(/^DERIVATION_DISPUTED:/u)
    expect(disputed.counts.runs).toBe(0)

    const attested = table(env, sandbox, policy, [right])
    expect(value(await sandbox.invoke(call(env, attested.t, { req })))).toEqual({ out: { sum: 42 } })
    expect(attested.t.executes).toBe(false)
    sandbox.dispose()
  })

  it('a failed run is an output only when its code is deterministic; else the fold waits', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const failing = {
      runJob: sandbox.runJob.bind(sandbox),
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
    const sandbox = createInProcessSandbox()
    const s = counting(sandbox)
    const t = new DerivationTable({ cas: env.cas, sandbox: s, allowed: new Set([env.fn]), policy: { mode: 'execute' }, refuse: 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED: not here' })
    expect(value(await sandbox.invoke(call(env, t, { req: { fn: env.fn, inputs: { a: 1 }, context: { b: 2 } }, swallow: true })))).toEqual({ caught: 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED: not here' })
    expect(s.counts.runs).toBe(0)
    sandbox.dispose()
  })

  it('a missing descriptor is missing content (fetched, then tried again), never an outcome', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const absent = `cas:sha256-${'e'.repeat(64)}`
    const { t } = table(env, sandbox, { mode: 'execute' }, [], [absent])
    const err = await sandbox.invoke(call(env, t, { req: { fn: absent, inputs: {}, context: null } })).then(() => null, (e: unknown) => e)
    expect(err).toBeInstanceOf(MissingDependencyError)
    sandbox.dispose()
  })

  it('verifyClaimed runs what was taken from claims: a match becomes executed, a contradiction is replaced and reported', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    const lie = await claim(env, { sum: 1000 }, { b: 40 }, ALICE)
    const overturns: unknown[] = []
    const s1 = counting(sandbox)
    const t = new DerivationTable({ cas: env.cas, sandbox: s1, allowed: new Set([env.fn]), policy: { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, claims: () => [lie], onOverturn: o => { overturns.push(o) } })
    expect(value(await sandbox.invoke(call(env, t, { req })))).toEqual({ out: { sum: 1000 } })
    expect(t.hasClaimed).toBe(true)
    const r = await t.verifyClaimed()
    expect(r.verified).toBe(0)
    expect(r.overturned).toHaveLength(1)
    expect(overturns).toHaveLength(1)
    expect(t.hasClaimed).toBe(false)
    expect(t.known(req)?.basis).toBe('executed')
    expect(value(await sandbox.invoke(call(env, t, { req })))).toEqual({ out: { sum: 42 } })

    const honest = await claim(env, { sum: 42 }, { b: 40 }, ALICE)
    const t2 = new DerivationTable({ cas: env.cas, sandbox: counting(sandbox), allowed: new Set([env.fn]), policy: { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, claims: () => [honest] })
    await sandbox.invoke(call(env, t2, { req }))
    expect((await t2.verifyClaimed()).verified).toBe(1)
    expect(t2.known(req)?.basis).toBe('executed')
    sandbox.dispose()
  })

  it('keeps so many answers in memory, and of all others what it takes to give, count and check them', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox(), s = counting(sandbox)
    const req = (a: number) => ({ fn: env.fn, inputs: { a }, context: { b: 40 } })
    const own = new DerivationTable({ cas: env.cas, sandbox: s, allowed: new Set([env.fn]), policy: { mode: 'execute' }, claims: () => [], keptAnswers: 2 })
    try {
      for (let a = 0; a < 5; a++) await own.resolve(req(a))
      expect([0, 1, 2, 3, 4].map(a => own.known(req(a))?.output)).toEqual([undefined, undefined, undefined, { sum: 43 }, { sum: 44 }])
      expect(own.attestation()).toMatchObject({ executed: 5 })
      // Asked for again it comes from the store, in the place of the one that was used least lately
      expect(own.answer(req(3))).toEqual({ output: { sum: 43 } })
      await own.resolve(req(0))
      expect(own.answer(req(0))).toEqual({ output: { sum: 40 } })
      expect([own.known(req(3))?.output, own.known(req(4))]).toEqual([{ sum: 43 }, undefined])
      expect(own.step(own.known(req(0))!.keys.execKey)).toMatchObject({ basis: 'executed' })
      expect([s.counts.runs, own.attestation().executed]).toEqual([5, 5])

      // What was taken from claims is still checked, also where only its roots are held
      const claims = new Map<string, DerivationClaim>()
      for (let a = 0; a < 5; a++) {
        await own.resolve(req(a))
        claims.set(own.known(req(a))!.keys.drvHash, await claim(env, { sum: a === 1 ? 1000 : 40 + a }, { b: 40 }, ALICE))
      }
      const ran = s.counts.runs
      const trusting = new DerivationTable({ cas: env.cas, sandbox: s, allowed: new Set([env.fn]), policy: { mode: 'trust', trustedSigners: new Set([ALICE]), threshold: 1 }, claims: drv => [claims.get(drv)!], keptAnswers: 2 })
      for (let a = 0; a < 5; a++) await trusting.resolve(req(a))
      expect([s.counts.runs, trusting.attestation().claimed, trusting.hasClaimed]).toEqual([ran, 5, true])
      const { verified, overturned } = await trusting.verifyClaimed()
      expect([verified, overturned.length, trusting.hasClaimed]).toEqual([4, 1, false])
      await trusting.resolve(req(1))
      expect(trusting.answer(req(1))).toEqual({ output: { sum: 41 } })
      expect(s.counts.runs).toBe(ran + 5)
    } finally { sandbox.dispose() }
  })

  it('refuses a descriptor the binding was not granted, as an error the guest sees', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    const { t, counts } = table(env, sandbox, { mode: 'execute' }, [], [])
    expect(value(await sandbox.invoke(call(env, t, { req: { fn: env.fn, inputs: {}, context: null }, swallow: true })))).toEqual({ caught: 'DERIVE_FN_NOT_GRANTED' })
    expect(counts.runs).toBe(0)
    sandbox.dispose()
  })

  it('refuses content that is no descriptor in any version, as an error the guest sees', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    for (const content of ['no JSON', 'null', '[{"profile":"machine-v1"}]']) {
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
    const sandbox = createInProcessSandbox()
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
    const sandbox = createInProcessSandbox()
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
  const fn = await putHostDescriptor(env.cas, {
    format: HOST_DESCRIPTOR_FORMAT, profile: HOST_PROFILE, host: { module: host, imports: {} }, maxFuel: 1_000_000,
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

describe('chronolog:derive reading the log', () => {
  it('keeps a WASI run independent of the log view and attributes each use to its fact', async () => {
    const env = await setup()
    const program = `cas:sha256-${await env.cas.put(buildInvocationWasiProcWasm(), [], 'public')}`
    const wasi = await putWasiProcV3Descriptor(env.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 1 << 20, maxFuel: 1_000_000 })
    const sandbox = createInProcessSandbox(), facts: string[] = []
    const t = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([wasi]), policy: { mode: 'execute' }, onUse: (_answer, id) => { if (id !== undefined) facts.push(id) } })
    const req = { fn: wasi, context: null, inputs: { args: ['tick'], intentId: 'wasi', timeMs: 1 } }
    try {
      const run = async (price: number, factId: string) => {
        const input = call(env, t, { req })
        return value(await sandbox.invoke({ ...input, topics: { prices: { tea: price } }, tx: { ...input.tx!, factId } }))
      }
      const first = await run(3, ALICE)
      expect(first.out).toMatchObject({ exitCode: 0 })
      const answer = t.known(req)!
      expect(answer.view).toBeUndefined()
      expect(answer.reads).toEqual({ entries: {}, dirs: {}, log: [], pure: true })
      expect(await run(4, BOB)).toEqual(first)
      expect(t.known(req)).toBe(answer)
      expect(facts).toEqual([ALICE, BOB])
    } finally { sandbox.dispose() }
  })

  it('answers with a read set of a thousand files, and still refuses an output over its limit', async () => {
    const env = await setup()
    const sandbox = createInProcessSandbox()
    // Under 64 KiB as it is stored, and more than that with each file's hash and size
    const entries = Object.fromEntries(Array.from({ length: 1000 }, (_, i) => [`/src/file-${i}`, { kind: 'file' as const, contentRef: `cas:sha256-${ALICE}`, size: i }]))
    const reads = { entries, pure: false }
    const req = { fn: env.fn, inputs: null, context: null, reads: true }
    const answering = (output: JsonValue) => sandbox.invoke(call(env, { resolve: () => Promise.resolve(), answer: () => ({ output, reads }) } as unknown as DerivationTable, { req }))
    try {
      const { output, reads: got } = value(await answering({ stdout: 'x'.repeat(60_000) })).out as { output: { stdout: string }; reads: typeof reads }
      expect(output.stdout.length).toBe(60_000)
      expect(got).toEqual(reads)
      const plain = await sandbox.invoke(call(env, { resolve: () => Promise.resolve(), answer: () => ({ output: 'x'.repeat(70_000) }) } as unknown as DerivationTable, { req: { ...req, reads: false } }))
      expect(plain).toMatchObject({ ok: false, detail: expect.stringContaining('JSON payload is too large') as string })
    } finally { sandbox.dispose() }
  })

  it('checks a changed query program even when the topics object is unchanged', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = createInProcessSandbox()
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
    const sandbox = createInProcessSandbox()
    let pause!: () => void, resume!: () => void
    const paused = new Promise<void>(resolve => { pause = resolve })
    const resumed = new Promise<void>(resolve => { resume = resolve })
    const checking = { prices: { tea: 3 } }
    const t = new DerivationTable({ cas: env.cas, allowed: new Set([env.fn]), policy: { mode: 'execute' },
      sandbox: { runJob: (job, env) => sandbox.runJob(job, env), async invoke(input) {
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

  it('whoever asks while the program runs joins that run, and runs it again only where the log answers differently', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = createInProcessSandbox()
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    try {
      for (const [tea, runs] of [[3, 1], [4, 2]] as const) {
        const s = counting(sandbox)
        let begun!: () => void, go!: () => void
        const running = new Promise<void>(resolve => { begun = resolve }), gate = new Promise<void>(resolve => { go = resolve })
        const t = new DerivationTable({ cas: env.cas, allowed: new Set([env.fn]), policy: { mode: 'execute' },
          sandbox: { runJob: (job, env) => s.runJob(job, env), async invoke(input) { if (input.method === 'derive') { begun(); await gate } return s.invoke(input) } } })
        const first = at({ prices: { tea: 3 } }, t, req), second = at({ prices: { tea } }, t, req)
        const one = t.resolve(req, first)
        await running
        const other = t.resolve(req, second)
        go()
        await Promise.all([one, other])
        expect([t.answer(req, second), s.counts.runs]).toEqual([{ output: { price: tea } }, runs])
      }
    } finally { sandbox.dispose() }
  })

  it('one that may be stopped joins a run too, and stopping it leaves the run to the others', async () => {
    const env = await setup(), sandbox = createInProcessSandbox(), s = counting(sandbox)
    const req = { fn: env.fn, inputs: { a: 2 }, context: { b: 40 } }
    let begun!: () => void, go!: () => void
    const running = new Promise<void>(resolve => { begun = resolve }), gate = new Promise<void>(resolve => { go = resolve })
    const stops = new Map([[ALICE, new AbortController()], [BOB, new AbortController()]])
    const t = new DerivationTable({ cas: env.cas, allowed: new Set([env.fn]), policy: { mode: 'execute' }, abortFor: id => id === undefined ? undefined : stops.get(id)?.signal,
      sandbox: { runJob: (job, env) => s.runJob(job, env), async invoke(input) { if (input.method === 'derive') { begun(); await gate } return s.invoke(input) } } })
    try {
      const one = t.resolve(req)
      await running
      const stopped = expect(t.resolve(req, undefined, ALICE)).rejects.toThrow('stopped here'), goesOn = t.resolve(req, undefined, BOB)
      stops.get(ALICE)!.abort(new Error('stopped here'))
      await stopped
      go()
      await Promise.all([one, goesOn])
      expect([t.known(req) !== undefined, s.counts.runs]).toEqual([true, 1])
    } finally { go(); sandbox.dispose() }
  })

  it('never runs, or leaves pending, what a claim answers once the topics it read are finished', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = createInProcessSandbox()
    const claims = [await claim(env, { price: 4 }, { prices: [{ q: { key: 'tea' }, answer: 4 }] }, ALICE)]
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    try {
      for (const defer of [undefined, { forMs: () => 60_000, now: () => 0 }]) {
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
    const sandbox = createInProcessSandbox()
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

  it("a host that queries the log reads the asking reducer's view, and its answer is used only where those queries answer the same", async () => {
    const { env, at } = await logSetup(true)
    const sandbox = createInProcessSandbox()
    const { t, counts } = table(env, sandbox, { mode: 'execute' })
    const req = { fn: env.fn, inputs: { k: 'tea' }, context: null }
    expect(value(await sandbox.invoke(at({ prices: { tea: 3, cake: 5 } }, t, req)))).toEqual({ out: { price: 3 } })
    expect(counts.runs).toBe(1)
    // Another view where tea still costs 3 (cake does not matter): checked, not run again
    expect(value(await sandbox.invoke(at({ prices: { tea: 3, cake: 9 } }, t, req)))).toEqual({ out: { price: 3 } })
    expect([counts.runs, counts.checks]).toEqual([1, 1])
    // The same call's view again (it runs again once an answer is there): no check either
    const same = at({ prices: { tea: 3 } }, t, req)
    await sandbox.invoke(same)
    const checks = counts.checks
    await sandbox.invoke({ ...same })
    expect(counts.checks).toBe(checks)
    // Tea costs 4 now: the old answer is not this view's; it runs again
    expect(value(await sandbox.invoke(at({ prices: { tea: 4 } }, t, req)))).toEqual({ out: { price: 4 } })
    expect(counts.runs).toBe(2)
    sandbox.dispose()
  })

  it('discards views accepted from incomplete claimed reads when verification replaces them', async () => {
    const { env, at } = await logSetup(true)
    const sandbox = createInProcessSandbox()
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
    const sandbox = createInProcessSandbox()
    const { t } = table(env, sandbox, { mode: 'execute' })
    expect(value(await sandbox.invoke(at({ prices: { tea: 3 } }, t, { fn: env.fn, inputs: { k: 'tea' }, context: null })))).toEqual({ out: { price: null } })
    sandbox.dispose()
  })
})
