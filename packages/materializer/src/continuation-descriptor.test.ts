import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, parseCasRef } from '@chronolog/records'
import { CONTINUATION_PROFILE, putContinuationDescriptor, readContinuationDescriptor,
  validateContinuationDescriptor, type ContinuationRunner } from './continuation-descriptor.js'
import { CONTINUATION_STEP_FORMAT, continuationRequest, putContinuationSeed } from './continuation-chain.js'
import { pinnedFixture } from './pinned-continuation-fixture.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { putWasiProcessDescriptor, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE } from './wasi-process-derivation.js'
import { buildInvocationWasiProcWasm } from './wasi-process-test-fixture.js'

describe('pinned public continuation descriptors', () => {
  it('requires canonical metadata, exact links and a present public program', async () => {
    const { cas, descriptor, fn } = await pinnedFixture()
    expect(await readContinuationDescriptor(cas, fn)).toEqual(descriptor)
    for (const invalid of [{ extra: true }, { profile: 'wasi-proc-v2' }, { maxMemoryBytes: 1 }, { maxFuel: NaN },
      { program: 'https://example.invalid' }, { maxFuel: Number.MAX_SAFE_INTEGER + 1 }]) {
      expect(() => validateContinuationDescriptor({ ...descriptor, ...invalid })).toThrow('CONTINUATION_DESCRIPTOR')
    }
    const bytes = utf8(canonicalJson({ ...descriptor })), program = parseCasRef(descriptor.program)
    for (const ref of [await cas.put(bytes, [], 'public'), await cas.put(bytes, [program, 'c'.repeat(64)], 'public'),
      await cas.put(utf8(JSON.stringify(descriptor, null, 2)), [program], 'public')]) {
      await expect(readContinuationDescriptor(cas, casRef(ref))).rejects.toThrow('CONTINUATION_DESCRIPTOR_ENCODING_INVALID')
    }
    const secret = casRef(await cas.put(utf8('private-program'), [], 'private'))
    await expect(putContinuationDescriptor(cas, { ...descriptor, program: secret })).rejects.toBeInstanceOf(MissingDependencyError)
    await expect(putContinuationDescriptor(cas, descriptor, 'private')).rejects.toThrow('CONTINUATION_PUBLIC_SCOPE_REQUIRED')
    await expect(readContinuationDescriptor(cas, fn, 'private')).rejects.toThrow('CONTINUATION_PUBLIC_SCOPE_REQUIRED')
  })

  it('requires the binding grant and exact local consent, with no wildcard, private or cross-profile dispatch', async () => {
    const e = await pinnedFixture()
    const denied = e.table({ allowed: new Set() })
    expect(denied.answer(e.request)).toEqual({ error: 'DERIVE_FN_NOT_GRANTED' })
    expect(await denied.verifyRequest(e.request)).toBeUndefined()
    expect(() => e.table({ continuationRunners: { '*': e.runner } })).toThrow('CONTINUATION_RUNNER_INVALID')
    const wrong = await putContinuationDescriptor(e.cas, { ...e.descriptor, maxFuel: 99 })
    await expect(e.table({ continuationRunners: { [wrong]: e.runner } }).resolve(e.request)).rejects.toThrow('CONTINUATION_RUNNER_UNAVAILABLE')
    const node = (await e.cas.get(parseCasRef(e.fn), 'public'))!
    await e.cas.put(node.bytes, node.links, 'private')
    const privTable = e.table({ partition: 'private' })
    await privTable.resolve(e.request)
    expect(privTable.answer(e.request)).toEqual({ error: expect.stringContaining('DERIVE_PRIVATE_DOMAIN_UNSUPPORTED') })
    const program = casRef(await e.cas.put(buildInvocationWasiProcWasm(), [], 'public'))
    const wasi = await putWasiProcessDescriptor(e.cas, { format: WASI_PROCESS_DESCRIPTOR_FORMAT,
      profile: WASI_PROCESS_PROFILE, program, maxMemoryBytes: 1 << 20, maxFuel: 1_000_000 })
    const ordinary = e.table({ allowed: new Set([wasi]), continuationRunners: { [wasi]: e.runner } })
    const result = await ordinary.verifyRequest({ fn: wasi, context: null, inputs: { inputs: {}, params: {
      args: ['tick'], env: {}, intentId: 'wasi', authorTimestampMs: 1, pageRoots: [] } } })
    expect(result?.profile).toBe(WASI_PROCESS_PROFILE)
    expect(result?.output).toMatchObject({ exitCode: 0 })
    expect(e.executed).toEqual([])
  })

  it('captures the runner, policy, grant and exact request before asynchronous work', async () => {
    const e = await pinnedFixture()
    const runners = { [e.fn]: e.runner }, allowed = new Set([e.fn])
    const policy = { mode: 'trust' as 'trust' | 'claims-only', threshold: 1, trustedSigners: new Set<string>() }
    const table = e.table({ allowed, continuationRunners: runners, policy })
    runners[e.fn] = async () => { throw new Error('REPLACEMENT') }
    allowed.clear()
    policy.mode = 'claims-only'
    const changed = structuredClone(e.request)
    const resolving = table.verifyRequest(changed)
    Object.assign(changed.inputs as object, { sequence: 30 })
    Object.assign(changed, { fn: e.seedRef })
    const answer = await resolving
    expect(answer).toMatchObject({ basis: 'executed', profile: CONTINUATION_PROFILE, request: e.request,
      output: { sequence: 1, stateRef: await e.put(1) } })
    expect(e.executed).toEqual([e.request.inputs])
    expect(Object.isFrozen(e.executed[0])).toBe(true)
    const captured = answer!.request.inputs as { inputs: { name: string }[] }
    expect(Reflect.set(captured.inputs[0]!, 'name', 'changed')).toBe(false)
    expect((await table.record(e.request)).profile).toBe(CONTINUATION_PROFILE)
    expect(new TextDecoder().decode((await e.cas.get(parseCasRef(answer!.readsRoot), 'public'))!.bytes)).toBe('{"context":null}')
    expect(await table.verifyRequest(e.request)).toBe(answer)
    expect(e.executed).toHaveLength(1)
  })

  it('blocks malformed or redirected requests before dispatch and requires separate seed admission', async () => {
    const e = await pinnedFixture(), runner = vi.fn(e.runner)
    const table = e.table({ continuationRunners: { [e.fn]: runner } })
    const inputs = e.request.inputs as Record<string, JsonValue>
    for (const change of [{ context: false }, ...[{ extra: 1 }, { sequence: 2 }, { workFrom: '10' },
      { logicalTimeNanoseconds: '0' }, { stateRef: e.seedRef }, { inputs: [] }, { revision: e.fn },
      { incarnation: 'c'.repeat(64) }].map(diff => ({ inputs: { ...inputs, ...diff } }))]) {
      await expect(table.resolve({ ...e.request, ...change })).rejects.toThrow('CONTINUATION_')
    }
    await expect(e.table({ logId: 'd'.repeat(64) }).resolve(e.request)).rejects.toThrow('CONTINUATION_REQUEST_BINDING')
    expect(runner).not.toHaveBeenCalled()
    for (const sequence of [0, 9_000]) {
      const seed = { ...e.seed, sequence, authorityRef: await e.put('unapproved') }
      const unauthorized = continuationRequest(e.definition, { ...seed, ref: await putContinuationSeed(e.cas, seed) })
      await expect(table.resolve(unauthorized)).rejects.toThrow('FIXTURE_UNAUTHORIZED')
      expect(table.known(unauthorized)).toBeUndefined()
    }
    expect(e.executed).toEqual([])
  })

  it('keeps a missing or invalid result and host faults out of the answer cache', async () => {
    const e = await pinnedFixture()
    const fault = new RangeError('host allocation failed')
    const fail: ContinuationRunner = async () => { throw fault }
    const table = e.table({ continuationRunners: { [e.fn]: fail } })
    await expect(table.resolve(e.request)).rejects.toBe(fault)
    expect(table.known(e.request)).toBeUndefined()
    const good = await e.runner(e.cas, e.descriptor, e.request.inputs) as Record<string, JsonValue>
    const secret = casRef(await e.cas.put(utf8('private-state'), [], 'private'))
    for (const change of [{ extra: true }, { predecessor: e.fn }, { sequence: 0 }, { status: 'bogus' },
      { stateRef: secret }, { intentionsRef: secret }]) {
      const broken = e.table({ continuationRunners: { [e.fn]: async () => ({ ...good, ...change }) } })
      await expect(broken.resolve(e.request)).rejects.toThrow(/CONTINUATION_|MISSING_DEPENDENCY/u)
      expect(broken.known(e.request)).toBeUndefined()
    }
  })

  it('publishes a local predecessor only after its step write succeeds and can retry the same request', async () => {
    const e = await pinnedFixture(), onAnswer = vi.fn(), table = e.table({ onAnswer })
    const put = e.cas.put.bind(e.cas)
    const writing = vi.spyOn(e.cas, 'put').mockImplementation(async (bytes, ...args) => {
      if (new TextDecoder().decode(bytes).includes(CONTINUATION_STEP_FORMAT)) throw new Error('STEP_STORE_FAILED')
      return put(bytes, ...args)
    })
    try {
      await expect(table.resolve(e.request)).rejects.toThrow('STEP_STORE_FAILED')
      expect(onAnswer).not.toHaveBeenCalled()
      expect(table.known(e.request)).toBeUndefined()
    } finally { writing.mockRestore() }
    await table.resolve(e.request)
    const first = table.known(e.request)!
    expect(onAnswer).toHaveBeenCalledOnce()
    const step = await e.cas.get(parseCasRef(first.continuationStepRef!), 'public')
    expect(JSON.parse(new TextDecoder().decode(step!.bytes))).toMatchObject({
      format: CONTINUATION_STEP_FORMAT, sequence: 1, predecessor: e.seedRef, derivationHash: first.keys.drvHash,
      outputRef: first.outputRoot, readsRef: first.readsRoot,
    })
    const next = continuationRequest(e.definition, { ref: first.continuationStepRef!, sequence: 1,
      status: 'runnable', stateRef: await e.put(1) })
    await expect(e.table().resolve(next)).rejects.toThrow('CONTINUATION_PREDECESSOR_UNVERIFIED')
    expect((await table.verifyRequest(next))?.output).toMatchObject({ sequence: 2, stateRef: await e.put(2) })
  })

  it('admits only steps this table executed and verifies received candidates in predecessor order from a cold store', async () => {
    const e = await pinnedFixture(), producer = await e.open()
    await producer.advance({ target: 3, maxTransitions: 3 })
    const cold = new ContentAddressedStore({ store: e.store, maxCacheEntries: 1, maxCacheBytes: 1 })
    const table = e.table({ cas: cold })
    const next = continuationRequest(e.definition, producer.frontier)
    await expect(table.resolve(next)).rejects.toThrow('CONTINUATION_PREDECESSOR_UNVERIFIED')
    expect(e.executed).toHaveLength(3)
    const reader = await e.open(table)
    expect(await reader.verifyCandidate(producer.frontier.ref, 3)).toEqual(producer.frontier)
    expect(e.executed).toHaveLength(6)
    expect((await table.verifyRequest(next))?.output).toMatchObject({ sequence: 4, stateRef: await e.put(4) })
  })

  it('requires explicit bounded replay consent and adapter admission of the original seed', async () => {
    const e = await pinnedFixture()
    for (const limit of [-1, 0.5, NaN, Infinity, 256]) {
      expect(() => e.table({ maxContinuationReplaySteps: limit })).toThrow('CONTINUATION_REPLAY_BUDGET_INVALID')
    }
    const producer = await e.open()
    await producer.advance({ target: 1, maxTransitions: 1 })
    const next = continuationRequest(e.definition, producer.frontier)
    const flags = { maxContinuationReplaySteps: 255 }
    await expect(e.table({ ...flags, continuationRunners: {} }).resolve(next)).rejects.toThrow('CONTINUATION_RUNNER_UNAVAILABLE')
    await expect(e.table({ ...flags, policy: { mode: 'claims-only', threshold: 1, trustedSigners: new Set() } })
      .resolve(next)).rejects.toThrow('CONTINUATION_EXECUTION_REQUIRED')
    const seed = await putContinuationSeed(e.cas, { ...e.seed, authorityRef: await e.put('unapproved') })
    const node = await e.cas.get(parseCasRef(producer.frontier.ref), 'public')
    const step = JSON.parse(new TextDecoder().decode(node!.bytes)) as Record<string, JsonValue>
    const ref = await e.put({ ...step, predecessor: seed })
    const forged = continuationRequest(e.definition, { ...producer.frontier, ref })
    await expect(e.table(flags).resolve(forged)).rejects.toThrow('FIXTURE_UNAUTHORIZED')
    expect(e.executed).toEqual([e.request.inputs])
  })

  it('shares overlapping exact retries and publishes only the requested answer after a failed recovery', async () => {
    const e = await pinnedFixture(), producer = await e.open()
    await producer.advance({ target: 2, maxTransitions: 2 })
    const next = continuationRequest(e.definition, producer.frontier)
    const fault = new Error('REPLAY_UNAVAILABLE')
    const onAnswer = vi.fn(), onUse = vi.fn()
    const runner = vi.fn(e.runner).mockImplementationOnce(e.runner).mockRejectedValueOnce(fault)
    const reader = e.table({ continuationRunners: { [e.fn]: runner }, maxContinuationReplaySteps: 2, onAnswer, onUse })
    const concurrent = () => Array.from({ length: 8 }, () => reader.verifyRequest(structuredClone(next)))
    expect(await Promise.allSettled(concurrent())).toEqual(Array(8).fill({ status: 'rejected', reason: fault }))
    expect(runner).toHaveBeenCalledTimes(2)
    expect(onAnswer).not.toHaveBeenCalled()
    expect(reader.known(next)).toBeUndefined()
    // The independently checked first edge survives. Recover the second edge once and then run the requested step.
    const answers = await Promise.all(concurrent())
    expect(answers.every(a => a === reader.known(next))).toBe(true)
    expect(runner.mock.calls.map(call => (call[2] as { sequence: number }).sequence)).toEqual([1, 2, 2, 3])
    expect(onAnswer).toHaveBeenCalledOnce()
    expect(onAnswer).toHaveBeenCalledWith(reader.known(next))
    expect(onUse).not.toHaveBeenCalled()
    reader.answer(next, 'current-fact')
    expect(onUse).toHaveBeenCalledOnce()
    expect(onUse).toHaveBeenCalledWith(reader.known(next), 'current-fact')
  })
})
