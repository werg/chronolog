import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import type { ConsensusContract } from '@chronolog/authority/settlement'
import { createNativeProtocolEngine } from '../../materializer/src/native-protocol.js'
import { nativeProtocolFixture } from '../../../test/native-protocol-fixture.js'
const cleanups: (() => Promise<void>)[] = []
afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })
describe('on-log governed rollover through the attached session driver', () => {
  it('stages a disjoint successor, closes the old signer, resumes a lost terminal ACK and changes actual engines only after evidence', async () => {
    const path = resolve('protocols/target/release/chronolog-consensus-step')
    const raft = await createNativeProtocolEngine({ path, profile: 'raft-cft' }), bft = await createNativeProtocolEngine({ path, profile: 'tendermint-bft' })
    const f = await nativeProtocolFixture({ members: 2, committee: [0], profile: 'raft-cft', engines: [raft, bft], cleanup: cleanup => cleanups.push(cleanup) })
    await f.drivers[0]!.campaign(); await f.command(4, 1); await f.syncFacts()
    const current = f.sessions[0]!.admission.consensus()!.contract
    const next: ConsensusContract = { ...current, epoch: current.epoch + 1, config: { members: [f.members[1]!], threshold: 1, driver: { profile: 'tendermint-bft', engine: bft.id, faults: 0 } } }
    const prepared = await f.sessions[0]!.admission.prepareSettlement({ throughMs: 1, next })
    if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
    await f.syncCas(0, 1)
    const staged = await f.drivers[1]!.readyFor(prepared.statement)
    expect(staged.kind).toBe('ready'); if (staged.kind !== 'ready') throw new Error(JSON.stringify(staged))
    expect(f.sessions[1]!.admission.consensus()!.contract.epoch).toBe(0)
    expect(f.drivers[1]!.status().participant).toBe(false)
    const commit = f.identities[0]!.store.conditionalBatch.bind(f.identities[0]!.store)
    let interrupted = false
    f.identities[0]!.store.conditionalBatch = async (...args) => {
      const result = await commit(...args)
      if (result && !interrupted && args[1].some(change => change.key.endsWith('/closed'))) { interrupted = true; throw new Error('test:terminal-lost-ack') }
      return result
    }
    await expect(f.drivers[0]!.propose({ throughMs: 1, next, readiness: { signatures: [staged.signature] } })).rejects.toThrow('test:terminal-lost-ack')
    expect(interrupted).toBe(true)
    await f.reopen(0); await f.pump()
    expect(f.sessions[0]!.admission.consensus()!.contract.epoch).toBe(1)
    expect(f.sessions[1]!.admission.consensus()!.contract.epoch).toBe(1)
    expect(f.drivers[0]!.status().participant).toBe(false)
    expect(f.drivers[1]!.status().profile).toBe('tendermint-bft')
    expect(f.drivers[1]!.status().leader).toBe(true)
    expect(await f.values(0)).toEqual([4]); expect(await f.values(1)).toEqual([4])
    await f.command(5, 2); await f.syncFacts()
    expect((await f.drivers[1]!.propose({ throughMs: 2 })).kind).toBe('proposed'); await f.pump()
    expect(await f.values(0)).toEqual([4, 5]); expect(await f.values(1)).toEqual([4, 5])
    await f.reopen(1); expect(await f.values(1)).toEqual([4, 5])
    expect((await f.drivers[0]!.propose({ throughMs: 2 })).kind).toBe('pending')
  })
  it('completes a multi-member 3-node Raft epoch rollover without deadlocking followers before commit delivery', async () => {
    const path = resolve('protocols/target/release/chronolog-consensus-step')
    const raft = await createNativeProtocolEngine({ path, profile: 'raft-cft' })
    const f = await nativeProtocolFixture({ members: 3, profile: 'raft-cft', engines: [raft, raft, raft], cleanup: cleanup => cleanups.push(cleanup) })
    await f.drivers[0]!.campaign(); await f.pump()
    const leader = f.drivers.findIndex(driver => driver.status().leader)
    expect(leader).toBeGreaterThanOrEqual(0)
    await f.command(10, 1); await f.syncFacts()
    const current = f.sessions[leader]!.admission.consensus()!.contract
    const next: ConsensusContract = { ...current, epoch: current.epoch + 1 }
    const prepared = await f.sessions[leader]!.admission.prepareSettlement({ throughMs: 1, next })
    if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
    for (let i = 0; i < 3; i++) if (i !== leader) await f.syncCas(leader, i)
    const readiness = []
    for (const driver of f.drivers) {
      const r = await driver.readyFor(prepared.statement)
      expect(r.kind).toBe('ready'); if (r.kind !== 'ready') throw new Error(JSON.stringify(r))
      readiness.push(r.signature)
    }
    expect((await f.drivers[leader]!.propose({ throughMs: 1, next, readiness: { signatures: readiness } })).kind).toBe('proposed')
    await f.pump()
    for (const session of f.sessions) {
      expect(session.admission.consensus()!.contract.epoch).toBe(1)
    }
    await f.command(20, 2); await f.syncFacts()
    await f.drivers[0]!.campaign(); await f.pump()
    const nextLeader = f.drivers.findIndex(driver => driver.status().leader)
    expect(nextLeader).toBeGreaterThanOrEqual(0)
    expect((await f.drivers[nextLeader]!.propose({ throughMs: 2 })).kind).toBe('proposed')
    await f.pump()
    for (let i = 0; i < 3; i++) expect(await f.values(i)).toEqual([10, 20])
  })
})
