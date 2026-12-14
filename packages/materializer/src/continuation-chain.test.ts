import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, contentResourceHashes, parseCasRef } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import { MACHINE_PROFILE } from './machine-derivation.js'
import { continuationFixture } from './continuation-test-fixture.js'
import { ContinuationChain, continuationDefinitionRef, continuationRequest,
  advanceContinuationRound, validateContinuationDefinition } from './continuation-chain.js'

describe('finite continuation prefixes through the existing derivation table', () => {
  it('bounds an endless computation and gives identical roots under different verifier batches', async () => {
    const env = await continuationFixture()
    try {
      const a = await env.open(), b = await env.open()
      const first = await a.advance({ target: 1000, maxTransitions: 3 })
      expect(first).toMatchObject({ sequence: 3, target: 1000, transitions: 3, pending: true, status: 'runnable' })
      for (let i = 1; i <= 3; i++) await b.advance({ target: i, maxTransitions: 1 })
      expect(a.frontier).toEqual(b.frontier)
      const node = await env.cas.get(first.stateRef.slice(11), 'public')
      expect(JSON.parse(new TextDecoder().decode(node!.bytes))).toMatchObject({ count: 3, time: '1600' })
      expect(continuationRequest(env.definition, a.frontier).inputs).toMatchObject({ workFrom: '300', workTo: '400', logicalTimeNanoseconds: '1900' })
    } finally { env.dispose() }
  })

  it('starts from an accepted checkpoint without replaying its earlier history', async () => {
    const env = await continuationFixture({ sequence: 800_000 })
    try {
      const { table, counts } = env.createTable()
      const chain = await env.open(table)
      const view = await chain.advance({ target: 800_002, maxTransitions: 2 })
      expect(view.sequence).toBe(800_002); expect(counts.runs).toBe(2)
      await expect(ContinuationChain.open({ cas: env.cas, table, definition: env.definition, seedRef: env.seedRef,
        acceptSeed: async () => false })).rejects.toThrow('SEED_UNAUTHORIZED')
    } finally { env.dispose() }
  })

  it('retains the verified prefix when a later ordinary evaluator invocation fails', async () => {
    const env = await continuationFixture({ failAt: 2 })
    try {
      const chain = await env.open()
      await expect(chain.advance({ target: 3, maxTransitions: 3 })).rejects.toThrow('DERIVATION_RUN_FAILED')
      expect(chain.frontier.sequence).toBe(1)
      const predecessor = chain.frontier
      await expect(chain.advance({ target: 3, maxTransitions: 3 })).rejects.toThrow('DERIVATION_RUN_FAILED')
      expect(chain.frontier).toEqual(predecessor)
      const cold = await env.open()
      expect(await cold.verifyCandidate(predecessor.ref, 1)).toEqual(predecessor)
    } finally { env.dispose() }
  })

  it.each(['waiting', 'terminated'] as const)('finishes a finite view at %s without polling the guest again', async finish => {
    const env = await continuationFixture({ stopAt: 2, finish })
    try {
      const { table, counts } = env.createTable(), chain = await env.open(table)
      expect(await chain.advance({ target: 999, maxTransitions: 20 })).toMatchObject({ sequence: 2, pending: false, status: finish })
      expect(await chain.advance({ target: 999, maxTransitions: 20 })).toMatchObject({ sequence: 2, transitions: 0 })
      expect(counts.runs).toBe(2)
    } finally { env.dispose() }
  })

  it('independently executes claimed answers before making them predecessors', async () => {
    const env = await continuationFixture()
    try {
      const honest = await env.open(), actual = await honest.advance({ target: 1, maxTransitions: 1 })
      const initial = { ref: env.seedRef, sequence: 0, stateRef: env.stateRef, status: 'runnable' as const }
      const request = continuationRequest(env.definition, initial)
      const falseState = await env.put({ count: 999_999 })
      const falseOutput = await env.put({ format: 'chronolog-continuation-output/v1', definition: env.definitionRef,
        predecessor: env.seedRef, sequence: 1, stateRef: falseState, status: 'terminated', intentionsRef: null })
      const readsRoot = await env.put({ context: null })
      const signerHex = 'c'.repeat(64)
      const { table, counts } = env.createTable({ mode: 'trust', trustedSigners: new Set([signerHex]), threshold: 1 },
        () => [{ runtime: MACHINE_PROFILE, signerHex, outputRoot: falseOutput, readsRoot, factId: 'd'.repeat(64) }])
      await table.resolve(request)
      expect(table.known(request)?.basis).toBe('claimed')
      const chain = await env.open(table)
      const result = await chain.advance({ target: 1, maxTransitions: 1 })
      expect(result.ref).toBe(actual.ref); expect(result.status).toBe('runnable'); expect(counts.runs).toBe(1)
      expect(table.known(request)?.basis).toBe('executed')
    } finally { env.dispose() }
  })

  it('does not execute an eligible machine claim during claims-only advancement or tail verification', async () => {
    const env = await continuationFixture()
    try {
      const producer = env.createTable(), source = await env.open(producer.table)
      const request = continuationRequest(env.definition, source.frontier)
      const target = await source.advance({ target: 1, maxTransitions: 1 })
      const { outputRoot, readsRoot } = producer.table.known(request)!
      const signerHex = 'c'.repeat(64)
      const { table, counts } = env.createTable({ mode: 'claims-only', trustedSigners: new Set([signerHex]), threshold: 1 },
        () => [{ runtime: MACHINE_PROFILE, signerHex, outputRoot, readsRoot, factId: 'd'.repeat(64) }])
      await table.resolve(request)
      expect(table.known(request)?.basis).toBe('claimed')
      const chain = await env.open(table), before = chain.frontier
      await expect(chain.advance({ target: 1, maxTransitions: 1 })).rejects.toThrow('CONTINUATION_VERIFICATION_REQUIRED')
      await expect(chain.verifyCandidate(target.ref, 1)).rejects.toThrow('CONTINUATION_VERIFICATION_REQUIRED')
      expect(chain.frontier).toEqual(before)
      expect(counts.runs).toBe(0)
      expect(table.known(request)?.basis).toBe('claimed')
      expect(await table.verifyClaimed()).toEqual({ verified: 1, overturned: [] })
      expect(counts.runs).toBe(1)
      expect(table.known(request)?.basis).toBe('executed')
    } finally { env.dispose() }
  })

  it('verifies a complete received tail and rejects a forged interior without moving its accepted frontier', async () => {
    const env = await continuationFixture()
    try {
      const producer = await env.open(), target = await producer.advance({ target: 3, maxTransitions: 3 })
      const { table, counts } = env.createTable(), cold = await env.open(table)
      expect(await cold.verifyCandidate(target.ref, 3)).toEqual(producer.frontier)
      expect(counts.runs).toBe(3)
      const readStep = async (ref: string) => {
        const node = await env.cas.get(parseCasRef(ref), 'public')
        return JSON.parse(new TextDecoder().decode(node!.bytes)) as Record<string, JsonValue> & { predecessor: string }
      }
      const head = await readStep(target.ref), interior = await readStep(head.predecessor)
      const forgedInterior = await env.put({ ...interior, stateRef: env.stateRef })
      const badRef = await env.put({ ...head, predecessor: forgedInterior })
      const check = env.createTable(), verifier = await env.open(check.table), before = verifier.frontier
      await expect(verifier.verifyCandidate(badRef, 3)).rejects.toThrow('CANDIDATE_MISMATCH')
      expect(check.counts.runs).toBe(2)
      expect(verifier.frontier).toEqual(before)
      await expect(verifier.verifyCandidate(target.ref, 2)).rejects.toThrow('TAIL_LIMIT')
      expect(verifier.frontier).toEqual(before)
      await expect(verifier.verifyCandidate(`cas:sha256-${'0'.repeat(64)}`, 3)).rejects.toThrow()
      expect(verifier.frontier).toEqual(before)
      expect(await verifier.verifyCandidate(target.ref, 3)).toEqual(producer.frontier)
    } finally { env.dispose() }
  })

  it('cold-opens from persisted CAS and verifies a tail without the producer module cache', async () => {
    const env = await continuationFixture()
    try {
      const producer = await env.open(), target = await producer.advance({ target: 4, maxTransitions: 4 })
      const coldCas = new ContentAddressedStore({ store: env.store })
      const { table, counts } = env.createTable({ mode: 'execute' }, () => [], coldCas)
      const cold = await ContinuationChain.open({ cas: coldCas, table, definition: env.definition, seedRef: env.seedRef,
        acceptSeed: async saved => saved.authorityRef === env.authorityRef })
      expect(await cold.verifyCandidate(target.ref, 4)).toEqual(producer.frontier)
      expect(counts.runs).toBe(4)
    } finally { env.dispose() }
  })

  it('binds revision, incarnation, program, resources and logical clock while freezing caller objects', async () => {
    const env = await continuationFixture()
    try {
      const chain = await env.open(), before = chain.definitionRef
      const variants = [
        { revision: await env.put({ revision: 2 }) }, { incarnation: 'e'.repeat(64) },
        { fn: env.stateRef }, { quantumWork: 101 },
        { clock: { epochNanoseconds: '1001', nanosecondsPerWorkUnit: '3' } },
        { inputs: [{ name: 'observation', ref: env.stateRef }] }, { logId: 'f'.repeat(64) },
      ]
      for (const delta of variants) {
        const definition = { ...env.definition, ...delta }
        expect(continuationDefinitionRef(definition)).not.toBe(before)
        await expect(env.open(undefined, definition)).rejects.toThrow('SEED_BINDING')
      }
      ;(env.definition.clock as { epochNanoseconds: string }).epochNanoseconds = '55'
      expect(chain.definition.clock.epochNanoseconds).toBe('1000')
      expect(chain.definitionRef).toBe(before)
      await chain.advance({ target: 1, maxTransitions: 1 })
    } finally { env.dispose() }
  })

  it('does not disclose private inputs in public continuation metadata', async () => {
    const env = await continuationFixture()
    try {
      const privateRef = `cas:sha256-${await env.cas.put(utf8('private'), [], 'private')}`
      const changed = { ...env.definition, inputs: [{ name: 'secret', ref: privateRef }] }
      const { putContinuationDefinition } = await import('./continuation-chain.js')
      await expect(putContinuationDefinition(env.cas, changed)).rejects.toThrow()
      expect(await env.cas.get(continuationDefinitionRef(changed).slice(11), 'public')).toBeNull()
    } finally { env.dispose() }
  })

  it('requires the same immutable public table scope before consulting seed authority', async () => {
    const env = await continuationFixture()
    try {
      let consulted = 0
      const sandbox = { invoke: async () => { throw new Error('must not execute') } }
      const configuration = { cas: env.cas, sandbox, allowed: new Set([env.definition.fn]),
        policy: { mode: 'execute' as const }, partition: 'public' as 'public' | 'private' }
      const publicTable = new DerivationTable(configuration)
      configuration.partition = 'private'
      expect(publicTable.partition).toBe('public')
      const privateTable = new DerivationTable(configuration)
      const foreign = new ContentAddressedStore({ store: env.store })
      for (const [table, cas] of [[privateTable, env.cas], [publicTable, foreign]] as const) {
        await expect(ContinuationChain.open({ cas, table, definition: env.definition, seedRef: env.seedRef,
          acceptSeed: async () => { consulted++; return true } })).rejects.toThrow('PUBLIC_SCOPE_REQUIRED')
      }
      const otherLog = new DerivationTable({ ...configuration, partition: 'public', logId: 'f'.repeat(64) })
      await expect(ContinuationChain.open({ cas: env.cas, table: otherLog, definition: env.definition, seedRef: env.seedRef,
        acceptSeed: async () => { consulted++; return true } })).rejects.toThrow('LOG_BINDING')
      expect(consulted).toBe(0)
    } finally { env.dispose() }
  })

  it('captures authority inputs across awaits and makes the admitted cut immutable', async () => {
    const env = await continuationFixture()
    try {
      const originalTable = env.createTable().table
      const options = { cas: env.cas, table: originalTable, definition: env.definition, seedRef: env.seedRef,
        acceptSeed: async () => {
          await Promise.resolve()
          options.seedRef = `cas:sha256-${'0'.repeat(64)}`
          options.cas = new ContentAddressedStore({ store: env.store })
          options.table = env.createTable().table
          return true
        } }
      const chain = await ContinuationChain.open(options)
      expect(chain.frontier.ref).toBe(env.seedRef)
      expect(Reflect.set(chain, 'definition', { ...env.definition, incarnation: 'f'.repeat(64) })).toBe(false)
      expect(Reflect.set(chain, 'definitionRef', env.stateRef)).toBe(false)
      await chain.advance({ target: 1, maxTransitions: 1 })
    } finally { env.dispose() }
  })

  it('captures a round schedule, its resource budget and its cancellation signal', async () => {
    const env = await continuationFixture()
    try {
      const a = await env.open(), b = await env.open(), c = await env.open()
      const chains = [a, b], options = { cursor: 0, maxTransitions: 1 }
      const running = advanceContinuationRound(chains, options)
      chains.reverse(); chains.push(c); options.maxTransitions = 256
      expect(await running).toMatchObject({ advanced: 1, cursor: 1 })
      expect([a, b, c].map(chain => chain.frontier.sequence)).toEqual([1, 0, 0])
      await expect(advanceContinuationRound([a, a], { cursor: 0, maxTransitions: 2 })).rejects.toThrow('DUPLICATE_CHAIN')
      const original = new AbortController(), replacement = new AbortController()
      const request = { target: 2, maxTransitions: 1, signal: original.signal }
      const advancing = a.advance(request)
      request.signal = replacement.signal
      original.abort(new Error('original signal'))
      await expect(advancing).rejects.toThrow('original signal')
      expect(a.frontier.sequence).toBe(1)
    } finally { env.dispose() }
  })

  it('bounds metadata before canonicalizing deep data and rejects noncanonical wire bytes', async () => {
    const env = await continuationFixture()
    try {
      const malformed = { ...env.seed, authorityRef: { nested: Array(2000).fill([]) } } as unknown as JsonValue
      const malformedRef = await env.put(malformed)
      await expect(env.open(undefined, undefined, malformedRef)).rejects.toThrow('REF')
      const text = JSON.stringify(env.seed, null, 2), noncanonical = `cas:sha256-${await env.cas.put(utf8(text), contentResourceHashes([env.seed]), 'public')}`
      await expect(env.open(undefined, undefined, noncanonical)).rejects.toThrow('ENCODING')
      expect(() => validateContinuationDefinition({ ...env.definition, inputs: [{ name: 'z', ref: env.stateRef }, { name: 'a', ref: env.stateRef }] })).toThrow('INPUTS')
      expect(() => validateContinuationDefinition({ ...env.definition, clock: { epochNanoseconds: '01', nanosecondsPerWorkUnit: '1' } })).toThrow('COUNTER')
    } finally { env.dispose() }
  })

  it('serializes competing callers, preserves the predecessor on cancellation, and bounds rounds fairly', async () => {
    const env = await continuationFixture()
    try {
      const chain = await env.open(), request = { target: 2, maxTransitions: 2 }
      const [a, b] = await Promise.allSettled([chain.advance(request), chain.advance(request)])
      expect(a.status).toBe('fulfilled'); expect(b.status).toBe('rejected')
      const before = chain.frontier, controller = new AbortController(); controller.abort(new Error('stop'))
      await expect(chain.advance({ target: 3, maxTransitions: 1, signal: controller.signal })).rejects.toThrow('stop')
      expect(chain.frontier).toEqual(before)
      const chains = await Promise.all(Array.from({ length: 5 }, () => env.open()))
      let cursor = 0
      for (let round = 0; round < 5; round++) {
        const result = await advanceContinuationRound(chains, { cursor, maxTransitions: 2 })
        expect(result.advanced).toBe(2); cursor = result.cursor
      }
      expect(chains.map(c => c.frontier.sequence)).toEqual([2, 2, 2, 2, 2])
      expect(new Set(chains.map(c => c.frontier.ref)).size).toBe(1)
    } finally { env.dispose() }
  })
})
