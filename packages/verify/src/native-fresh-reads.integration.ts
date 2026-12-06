import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { createNativeProtocolEngine } from '../../materializer/src/native-protocol.js'
import { nativeProtocolFixture } from '../../../test/native-protocol-fixture.js'
const cleanups: (() => Promise<void>)[] = []
afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })
async function cluster(profile: 'raft-cft' | 'tendermint-bft') {
  const count = profile === 'raft-cft' ? 3 : 4
  const engine = await createNativeProtocolEngine({ path: resolve('protocols/target/release/chronolog-consensus-step'), profile })
  const f = await nativeProtocolFixture({ members: count, profile, engines: Array.from({ length: count }, () => engine), cleanup: cleanup => cleanups.push(cleanup) })
  if (profile === 'raft-cft') { await f.drivers[0]!.campaign(); await f.pump() }
  await f.command(1); await f.syncFacts()
  const leader = f.drivers.findIndex(driver => driver.status().leader)
  await f.drivers[leader]!.propose({ throughMs: 1 }); await f.pump()
  return { ...f, leader }
}
describe('live fresh reads use actual protocol barriers and the same cached session capture', () => {
  it('uses Raft ReadIndex; an isolated former leader cannot answer from a retained settled certificate', async () => {
    const f = await cluster('raft-cft'), reader = f.drivers[2]!
    const request = await reader.beginRead(); if ('kind' in request) throw new Error(JSON.stringify(request))
    await f.pump()
    const ready = await reader.readView(request)
    expect(ready.kind).toBe('ready'); if (ready.kind !== 'ready') throw new Error(JSON.stringify(ready))
    try { expect(await ready.capture.view.query('values', { query: 'values', arguments: null })).toEqual([1]); expect(ready.basis.method).toBe('raft-read-index') }
    finally { ready.capture.release() }
    await expect(reader.readView(request)).rejects.toThrow('CONSENSUS_READ_INVOCATION_REQUIRED')
    for (let tick = 0; tick < 10; tick++) { await f.drivers[2]!.tick(19); await f.drivers[1]!.tick(10) }
    await f.pump([1, 2])
    expect(f.drivers[1]!.status().leader).toBe(true)
    const isolated = await f.drivers[0]!.beginRead(); if ('kind' in isolated) throw new Error(JSON.stringify(isolated))
    expect((await f.drivers[0]!.readView(isolated)).kind).toBe('pending')
    const current = await reader.beginRead(); if ('kind' in current) throw new Error(JSON.stringify(current))
    await f.pump([1, 2]); const result = await reader.readView(current)
    expect(result.kind).toBe('ready'); if (result.kind === 'ready') result.capture.release()
  })
  it('holds a Raft fresh read pending until the session installs the committed settlement certificate', async () => {
    const f = await cluster('raft-cft'), leader = f.drivers[f.leader]!
    await f.command(2, 2); await f.syncFacts()
    expect((await leader.propose({ throughMs: 2 })).kind).toBe('proposed')
    for (let i = 0; i < 3; i++) if (i !== f.leader) await f.syncCas(f.leader, i)
    // Pump ONLY Raft messages (withholding settlement share messages) so Raft commits and advances
    // `applied` on the leader while the session's accepted frontier stays at height 1.
    for (let round = 0; round < 16; round++) {
      let moved = false
      for (const [from, driver] of f.drivers.entries()) {
        for (const wire of await driver.outbound()) {
          if (wire.message.kind === 'settlement') continue
          const target = f.members.indexOf(wire.message.recipient!)
          if (target < 0 || target === from) continue
          await f.drivers[target]!.receive(wire)
          await driver.acknowledge(wire)
          moved = true
        }
      }
      if (!moved) break
    }
    expect(f.sessions[f.leader]!.admission.consensus()!.frontier!.statement.height).toBe(1)
    const request = await leader.beginRead(); if ('kind' in request) throw new Error(JSON.stringify(request))
    // Pump only Raft ReadIndex heartbeats (still withholding settlement shares).
    for (let round = 0; round < 16; round++) {
      let moved = false
      for (const [from, driver] of f.drivers.entries()) {
        for (const wire of await driver.outbound()) {
          if (wire.message.kind === 'settlement') continue
          const target = f.members.indexOf(wire.message.recipient!)
          if (target < 0 || target === from) continue
          await f.drivers[target]!.receive(wire)
          await driver.acknowledge(wire)
          moved = true
        }
      }
      if (!moved) break
    }
    // Even though Raft ReadIndex and `applied` passed height 2, the session does NOT have height 2's certificate yet.
    const blocked = await leader.readView(request)
    expect(blocked).toEqual({ kind: 'pending', reason: 'fresh-certificate-pending' })
    // Now deliver the withheld settlement shares: the height-2 certificate installs and the fresh read completes.
    await f.pump()
    const ready = await leader.readView(request)
    expect(ready.kind).toBe('ready'); if (ready.kind !== 'ready') throw new Error(JSON.stringify(ready))
    try { expect(await ready.capture.view.query('values', { query: 'values', arguments: null })).toEqual([1, 2]) }
    finally { ready.capture.release() }
  })
  it('orders a fresh BFT challenge; saved certificates and cloned invocations cannot satisfy a new read', async () => {
    const f = await cluster('tendermint-bft'), reader = f.drivers[(f.leader + 1) % 4]!
    const before = f.sessions[0]!.admission.consensus()!.frontier!.id
    const request = await reader.beginRead(); if ('kind' in request) throw new Error(JSON.stringify(request))
    expect((await reader.readView(request)).kind).toBe('pending')
    await f.pump()
    await expect(reader.readView(structuredClone(request))).rejects.toThrow('CONSENSUS_READ_INVOCATION_REQUIRED')
    const ready = await reader.readView(request)
    expect(ready.kind).toBe('ready'); if (ready.kind !== 'ready') throw new Error(JSON.stringify(ready))
    try {
      expect(await ready.capture.view.query('values', { query: 'values', arguments: null })).toEqual([1])
      expect(ready.basis.method).toBe('bft-ordered-barrier'); expect(ready.basis.settlement).not.toBe(before)
    } finally { ready.capture.release() }
  })
})
