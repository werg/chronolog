import { beforeAll, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { verifyDecisionCertificate, verifyReplayedRevision, type SigningPrivateKey, type TopicRevision, type VerifiedRevision } from '@chronolog/protocol'
import { certificate, certify, configuration, ref, revision, statement, testSigningKeys, trust } from '../../../test/interpretation-fixtures.js'
import { RevisionFrontierStore } from './revision-adoption.js'

async function replay(value: TopicRevision): Promise<VerifiedRevision> {
  const result = await verifyReplayedRevision({ revision: value, trustAnchor: ref(100), inheritedAssumptions: [], derive: async () => value })
  if (result.kind !== 'verified') throw new Error(result.kind)
  return result.accepted
}
const ready = async () => ({ kind: 'ready' as const })
const frontiers = (store = new MemoryBytesStore()) => new RevisionFrontierStore(store, { logId: ref(1), topic: 'application' })

describe('verified revision adoption', () => {
  let keys: readonly SigningPrivateKey[]
  beforeAll(async () => { keys = await testSigningKeys() })

  it('refuses serialized trust and distinguishes missing state from invalid evidence', async () => {
    const store = frontiers()
    const accepted = await replay(revision())
    await expect(store.adopt({ expectedFrontier: null, accepted: structuredClone(accepted), stateReady: ready })).rejects.toThrow('NOT_VERIFIED')
    expect(await store.adopt({ expectedFrontier: null, accepted, stateReady: async () => ({ kind: 'missing', requirements: [ref(33)] }) })).toEqual({ kind: 'unavailable', requirements: [ref(33)] })
    expect(await store.read()).toBeNull()
    expect((await store.adopt({ expectedFrontier: null, accepted, stateReady: ready })).kind).toBe('advanced')
    expect((await store.adopt({ expectedFrontier: null, accepted, stateReady: ready })).kind).toBe('known')
  })

  it('fences parallel candidate installation even when both were verified', async () => {
    const bytes = new MemoryBytesStore()
    const a = frontiers(bytes)
    const b = frontiers(bytes)
    const first = await replay(revision())
    const second = await replay(revision({ input: ref(61), plan: ref(62), completeState: ref(63) }))
    let release!: () => void
    const barrier = new Promise<void>(resolve => { release = resolve })
    let arrived = 0
    const stateReady = async () => { if (++arrived === 2) release(); await barrier; return { kind: 'ready' as const } }
    const results = await Promise.all([
      a.adopt({ expectedFrontier: null, accepted: first, stateReady }),
      b.adopt({ expectedFrontier: null, accepted: second, stateReady }),
    ])
    expect(results.map(result => result.kind).sort()).toEqual(['advanced', 'stale'])
  })

  it('installs only a validated physical continuation in the same authority transaction', async () => {
    const store = frontiers()
    const accepted = await replay(revision())
    await expect(store.adopt({ expectedFrontier: null, accepted,
      stateReady: async () => ({ kind: 'ready', continuation: 'invalid' }),
    })).rejects.toThrow('INTERPRETATION_INVALID:continuation')
    expect(await store.read()).toBeNull()
    const installed = await store.adopt({ expectedFrontier: null, accepted,
      stateReady: async () => ({ kind: 'ready', continuation: ref(119) }),
    })
    expect(installed.kind).toBe('advanced')
    const frontier = (await store.read())!
    expect(frontier.continuation).toBe(ref(119))
    expect(frontier.id).toBe(accepted.id)
    const otherPhysicalLayout = frontiers()
    await otherPhysicalLayout.adopt({ expectedFrontier: null, accepted,
      stateReady: async () => ({ kind: 'ready', continuation: ref(118) }),
    })
    expect((await otherPhysicalLayout.read())!.acceptance).toBe(frontier.acceptance)
  })

  it('retains a certified execution conflict and stops normal advancement', async () => {
    const store = frontiers()
    const first = await replay(revision())
    const inconsistent = await replay(revision({ completeState: ref(80) }))
    await store.adopt({ expectedFrontier: null, accepted: first, stateReady: ready })
    const conflict = await store.adopt({ expectedFrontier: (await store.read())!.acceptance, accepted: inconsistent, stateReady: ready })
    expect(conflict.kind).toBe('conflict')
    const next = await replay(revision({ input: ref(51), plan: ref(52), completeState: ref(53) }))
    expect((await store.adopt({ expectedFrontier: (await store.read())!.acceptance, accepted: next, stateReady: ready })).kind).toBe('conflict')
    expect((await store.read())!.id).toBe(first.id)
  })

  it('detects protocol equivocation across different cuts at the same slot', async () => {
    const store = frontiers()
    const config = configuration(keys)
    const first = await certify(keys.slice(0, 3), config, revision())
    const incompatible = await certify(keys.slice(0, 3), config, revision({ input: ref(65), plan: ref(66), completeState: ref(67) }), { round: 7 })
    await store.adopt({ expectedFrontier: null, accepted: first, stateReady: ready })
    expect((await store.adopt({ expectedFrontier: (await store.read())!.acceptance, accepted: incompatible, stateReady: ready })).kind).toBe('conflict')
  })

  it('keeps an old authentic checkpoint valid while reporting stale installation', async () => {
    const store = frontiers()
    const config = configuration(keys)
    const first = await certify(keys.slice(0, 3), config, revision())
    const next = await certify(keys.slice(0, 3), config, revision({ input: ref(71), plan: ref(72), completeState: ref(73) }), { predecessor: first.id, position: 1 })
    await store.adopt({ expectedFrontier: null, accepted: first, stateReady: ready })
    await store.adopt({ expectedFrontier: (await store.read())!.acceptance, accepted: next, stateReady: ready })
    expect(await store.adopt({ expectedFrontier: (await store.read())!.acceptance, accepted: first, stateReady: ready })).toEqual({ kind: 'stale', frontier: (await store.read())!.acceptance })
    expect((await store.read())!.id).toBe(next.id)
  })

  it('atomically enriches evidence and inherited assumptions for the same accepted relation', async () => {
    const store = frontiers()
    const config = configuration(keys)
    const first = await certify(keys.slice(0, 3), config, revision())
    await store.adopt({ expectedFrontier: null, accepted: first, stateReady: async () => ({ kind: 'ready', continuation: ref(120) }) })
    const before = (await store.read())!
    const additional = verifyDecisionCertificate(await certificate(keys.slice(1, 4), statement(config, revision())), revision(), {
      ...trust(config), inheritedAssumptions: ['genesis-authority', 'retained-baseline'],
    })
    expect(additional.kind).toBe('verified')
    if (additional.kind !== 'verified') return
    const result = await store.adopt({ expectedFrontier: before.acceptance, accepted: additional.accepted, stateReady: ready })
    expect(result.kind).toBe('known')
    const after = (await store.read())!
    expect(after.id).toBe(before.id)
    expect(after.acceptance).toBe(before.acceptance)
    expect(after.evidence).toHaveLength(2)
    expect(after.continuation).toBe(ref(120))
    expect(after.assumptions).toContain('retained-baseline')
    const interpretationOnly = await certify(keys.slice(0, 3), config, revision(), { claims: ['interpretation'] }, ['interpretation'])
    expect((await frontiers().adopt({ expectedFrontier: null, accepted: interpretationOnly, stateReady: ready })).kind).toBe('unsupported')
  })

  it('distinguishes repeated revision acceptance from computation identity and fences by acceptance', async () => {
    const store = frontiers()
    const config = configuration(keys.slice(0, 3), { profile: 'raft-cft' })
    const first = await certify(keys.slice(0, 2), config, revision())
    await store.adopt({ expectedFrontier: null, accepted: first, stateReady: ready })
    const before = (await store.read())!
    const repeated = await certify(keys.slice(0, 2), config, first.revision, { predecessor: first.id, position: 2 })
    expect((await store.adopt({ expectedFrontier: before.acceptance, accepted: repeated, stateReady: ready })).kind).toBe('advanced')
    const after = (await store.read())!
    expect(after.id).toBe(before.id)
    expect(after.acceptance).not.toBe(before.acceptance)
    const later = await certify(keys.slice(0, 2), config, revision({ input: ref(91), plan: ref(92), completeState: ref(93) }), {
      predecessor: repeated.id, position: 3,
    })
    expect((await store.adopt({ expectedFrontier: before.acceptance, accepted: later, stateReady: ready })).kind).toBe('stale')
  })

  it('cannot substitute executed-plan evidence for full interpretation or downgrade ordered authority', async () => {
    const store = frontiers()
    const config = configuration(keys)
    const partial = await certify(keys.slice(0, 3), config, revision(), { claims: ['execution'] }, ['execution'])
    expect((await store.adopt({ expectedFrontier: null, accepted: partial, stateReady: ready })).kind).toBe('unsupported')
    const first = await certify(keys.slice(0, 3), config, revision())
    await store.adopt({ expectedFrontier: null, accepted: first, stateReady: ready })
    const open = await replay(revision({ input: ref(81), plan: ref(82), completeState: ref(83) }))
    expect((await store.adopt({ expectedFrontier: (await store.read())!.acceptance, accepted: open, stateReady: ready })).kind).toBe('unsupported')
  })
  it('imports only a qualified higher checkpoint and retains exact acceptance history across repeated computations', async () => {
    const bytes = new MemoryBytesStore(), store = frontiers(bytes), config = configuration(keys)
    const first = await certify(keys.slice(0, 3), config, revision())
    await store.adopt({ expectedFrontier: null, accepted: first, stateReady: ready })
    const before = (await store.read())!
    const value = revision({ input: ref(141), plan: ref(142), completeState: ref(143) })
    const proof = await certificate(keys.slice(0, 3), statement(config, value, { position: 8, predecessor: ref(140) }))
    const verified = verifyDecisionCertificate(proof, value, trust(config))
    if (verified.kind !== 'verified') throw new Error(verified.kind)
    expect((await store.adopt({ expectedFrontier: before.acceptance, accepted: verified.accepted, stateReady: ready })).kind).toBe('missing-predecessor')
    expect((await store.adoptCheckpoint({ expectedFrontier: before.acceptance, accepted: verified.accepted, certificate: proof,
      stateReady: async () => ({ kind: 'missing', requirements: [ref(144)] }),
    })).kind).toBe('unavailable')
    expect((await store.read())!.acceptance).toBe(before.acceptance)
    expect((await store.adoptCheckpoint({ expectedFrontier: before.acceptance, accepted: verified.accepted, certificate: proof, stateReady: ready })).kind).toBe('advanced')
    const checkpoint = (await store.read())!
    expect(checkpoint.adoption).toEqual({ kind: 'checkpoint', previous: before.acceptance })
    const repeated = await certify(keys.slice(0, 3), config, value, { position: 9, predecessor: checkpoint.id })
    expect((await store.adopt({ expectedFrontier: checkpoint.acceptance, accepted: repeated, stateReady: ready })).kind).toBe('advanced')
    const restarted = frontiers(bytes), last = (await restarted.read())!
    expect(last.id).toBe(checkpoint.id)
    expect(last.acceptance).not.toBe(checkpoint.acceptance)
    expect(await restarted.readAcceptance(before.acceptance)).toEqual(before)
    expect(await restarted.readPosition(proof.statement)).toEqual(checkpoint)
    expect(await restarted.readAcceptance(checkpoint.acceptance)).toEqual(checkpoint)
    expect(await restarted.readRevision(checkpoint.id)).toEqual(last)
    expect((await restarted.adoptCheckpoint({ expectedFrontier: last.acceptance, accepted: verified.accepted, certificate: proof, stateReady: ready })).kind).toBe('stale')
  })

  it('rejects checkpoint certificate substitution, epoch changes, and conflicting accepted positions', async () => {
    const store = frontiers(), config = configuration(keys), first = await certify(keys.slice(0, 3), config, revision())
    await store.adopt({ expectedFrontier: null, accepted: first, stateReady: ready })
    const before = (await store.read())!, value = revision({ input: ref(151), plan: ref(152), completeState: ref(153) })
    const newEpoch = configuration(keys, { epoch: ref(155) }), epochProof = await certificate(keys.slice(0, 3), statement(newEpoch, value, { position: 10, predecessor: first.id }))
    const epochVerified = verifyDecisionCertificate(epochProof, value, trust(newEpoch))
    if (epochVerified.kind !== 'verified') throw new Error(epochVerified.kind)
    expect((await store.adoptCheckpoint({ expectedFrontier: before.acceptance, accepted: epochVerified.accepted, certificate: epochProof, stateReady: ready })).kind).toBe('unsupported')
    await expect(store.adoptCheckpoint({ expectedFrontier: before.acceptance, accepted: first, certificate: epochProof, stateReady: ready })).rejects.toThrow('CHECKPOINT_EVIDENCE_BINDING')
    const conflictProof = await certificate(keys.slice(0, 3), statement(config, value)), conflict = verifyDecisionCertificate(conflictProof, value, trust(config))
    if (conflict.kind !== 'verified') throw new Error(conflict.kind)
    expect((await store.adoptCheckpoint({ expectedFrontier: before.acceptance, accepted: conflict.accepted, certificate: conflictProof, stateReady: ready })).kind).toBe('conflict')
    expect((await store.read())!.id).toBe(first.id)
  })

})
