import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { createNativeProtocolEngine } from '../../materializer/src/native-protocol.js'
import { attachConsensusDriver, type ConsensusReadRequirement } from '../../peer-session/src/consensus-driver.js'
import { nativeProtocolFixture } from '../../../test/native-protocol-fixture.js'
const cleanups: (() => Promise<void>)[] = []
afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })
async function fixture() {
  const engine = await createNativeProtocolEngine({ path: resolve('protocols/target/release/chronolog-consensus-step'), profile: 'raft-cft' })
  const f = await nativeProtocolFixture({ members: 3, profile: 'raft-cft', engines: [engine, engine, engine], cleanup: cleanup => cleanups.push(cleanup) })
  return { ...f, engine }
}
describe('real Raft attached to the ordinary ApplicationSession', () => {
  it('settles signed application input, suspends missing data, uses the same session view and recovers physical state', async () => {
    const f = await fixture()
    await f.drivers[0]!.campaign(); await f.pump()
    expect(f.drivers[0]!.status().leader).toBe(true)
    const first = await f.command(1); await f.syncFacts(0, [0, 1])
    expect((await f.drivers[0]!.propose({ throughMs: 1 })).kind).toBe('proposed')
    await f.pump()
    expect(await f.values(0)).toEqual([1]); expect(await f.values(1)).toEqual([1])
    expect(f.drivers[2]!.status().pending?.kind).toBe('missing')
    expect(f.sessions[2]!.admission.consensus()?.frontier).toBeNull()
    await f.syncFacts(0, [2]); await f.pump(); expect(await f.values(2)).toEqual([1])
    expect(f.sessions[2]!.admission.status().includedOpIds.has(first.id)).toBe(true)
    const before = f.sessions[1]!.admission.consensus()!.frontier!.id
    await f.reopen(1); expect(f.sessions[1]!.admission.consensus()!.frontier!.id).toBe(before)
    expect(await f.values(1)).toEqual([1])
    await f.command(2); await f.syncFacts(); await f.drivers[0]!.propose({ throughMs: 2 }); await f.pump()
    for (let index = 0; index < 3; index++) expect(await f.values(index)).toEqual([1, 2])
  })
  it('fences a live superseded owner and rejects forged transport before the actual core consumes it', async () => {
    const f = await fixture(), first = f.drivers[0]!
    await first.campaign()
    const wire = (await first.outbound())[0]!
    expect((await f.drivers[1]!.receive({ ...wire, message: { ...wire.message, epoch: 99 } })).kind).toBe('invalid')
    const next = await attachConsensusDriver(f.sessions[0]!, { engine: f.engine, signingKey: f.identities[0]!.device.identity.privateKey,
      store: f.identities[0]!.store, owner: 'takeover', expectedFence: first.fence })
    f.drivers[0] = next
    await expect(first.outbound()).rejects.toThrow('CONSENSUS_FENCED')
    await next.campaign(); await f.pump(); expect(next.status().leader).toBe(true)
  })
  it('keeps committing well past 4096 messages while one follower is permanently unreachable', async () => {
    const f = await fixture(), live = [0, 1], dead = f.members[2]!
    await f.drivers[0]!.campaign(); await f.pump(live)
    expect(f.drivers[0]!.status().leader).toBe(true)
    await f.command(1); await f.syncFacts(0, [1])
    expect((await f.drivers[0]!.propose({ throughMs: 1 })).kind).toBe('proposed')
    await f.pump(live); expect(await f.values(1)).toEqual([1])
    // Each read broadcasts a heartbeat to both followers: 2 x 2500 messages, none acknowledged.
    for (let index = 0; index < 2500; index++) {
      const read = await f.drivers[0]!.beginRead()
      expect(read).toHaveProperty('challenge')
      f.drivers[0]!.cancelRead(read as ConsensusReadRequirement)
    }
    expect(f.drivers[0]!.status().pending).toBeNull()
    const raft = (await f.drivers[0]!.outbound()).filter(wire => wire.message.kind === 'raft')
    expect(raft.filter(wire => wire.message.recipient === dead)).toHaveLength(1)
    expect(raft).toHaveLength(2)
    await f.pump(live)
    await f.command(2); await f.syncFacts(0, [1])
    expect((await f.drivers[0]!.propose({ throughMs: 2 })).kind).toBe('proposed')
    await f.pump(live); expect(await f.values(1)).toEqual([1, 2])
    expect(f.drivers[0]!.status()).toMatchObject({ leader: true, pending: null })
  }, 600_000)
})
