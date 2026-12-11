import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { createNativeProtocolEngine } from '../../materializer/src/native-protocol.js'
import { createWasiProtocolEngine } from '../../materializer/src/protocol-wasi.js'
import { PROTOCOL_ENGINE_MANIFESTS } from '../../materializer/src/protocol-artifacts.generated.js'
import type { ProtocolStepInput } from '../../materializer/src/protocol-engine.js'
import { applyProtocolPersistence } from '../../materializer/src/protocol-delta.js'
import { builtProtocolManifest, nativeProtocolFixture } from '../../../test/native-protocol-fixture.js'
const cleanups: (() => Promise<void>)[] = []
afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })
const binary = resolve('protocols/target/release/chronolog-consensus-step')
async function engines(profile: 'raft-cft' | 'tendermint-bft') {
  const manifest = await builtProtocolManifest(profile, binary)
  return { native: await createNativeProtocolEngine({ path: binary, profile, manifest }),
    wasm: await createWasiProtocolEngine({ bytes: new Uint8Array(await readFile('packages/materializer/wasm/engine.wasm')), manifest }) }
}
describe('one synchronous Rust step ABI across native and WASI reactors', () => {
  for (const profile of ['raft-cft', 'tendermint-bft'] as const) it('runs real mixed ' + profile + ' sessions with the same authority and cold durable recovery', async () => {
    const e = await engines(profile), count = profile === 'raft-cft' ? 3 : 4
    expect(e.wasm.id).toBe(e.native.id)
    const f = await nativeProtocolFixture({ members: count, profile, engines: Array.from({ length: count }, (_, index) => index % 2 === 0 ? e.native : e.wasm), cleanup: cleanup => cleanups.push(cleanup) })
    if (profile === 'raft-cft') { await f.drivers[0]!.campaign(); await f.pump() }
    await f.command(7, 1); await f.syncFacts()
    const leader = f.drivers.findIndex(driver => driver.status().leader)
    await f.drivers[leader]!.propose({ throughMs: 1 }); await f.pump()
    for (let index = 0; index < count; index++) expect(await f.values(index)).toEqual([7])
    await f.reopen(1); expect(await f.values(1)).toEqual([7])
  })
  // Replay the production StepMachine schedules from step_stateright.rs through
  // both transports. Compare every response, including provisional effects and
  // journal deltas, before allowing either engine to observe a completion.
  for (const profile of ['raft-cft', 'tendermint-bft'] as const) {
    it.each(['committed', 'stale-effect', 'wrong-revision'] as const)(
      profile + ' agrees step by step across persistence, %s ACK and cold recovery',
      async mode => {
        const { native, wasm } = await engines(profile)
        expect(native.artifact.target).toMatch(/^native-/u)
        expect(wasm.artifact.target).toBe('wasm32-wasip1-step')
        const raft = profile === 'raft-cft'
        const members = raft ? [1] : [1, 2, 3, 4]
        let durable: Record<string, unknown> = raft
          ? { revision: 0, hard_state: [], snapshot: [], entries: [], applied: 0, outbound_sequence: 0, outbox: [] }
          : { revision: 0, baseRevision: 0, effectOffset: 0, anchor: null, events: [], effects: [] }
        const recover = () => ({ id: 1, method: 'recover', params: { node: 1, members, durable } })
        const open = async () => {
          const left = await native.open()
          cleanups.push(async () => left.close())
          const right = await wasm.open()
          cleanups.push(async () => right.close())
          const step = async (input: ProtocolStepInput) => {
            const [a, b] = await Promise.all([left.step(input), right.step(input)])
            expect(a, JSON.stringify(input)).toEqual(b)
            return a
          }
          return { step, close: () => { left.close(); right.close() } }
        }
        const { step, close } = await open()
        expect(await step(recover())).toMatchObject({ result: raft ? { initialized: true } : { kind: 'ready' } })
        let output = await step({ id: 2, method: raft ? 'campaign' : 'start', params: {} })
        if (raft) {
          expect(output).toMatchObject({ result: { leader: true } })
          output = await step({ id: 3, method: 'persist', params: {} })
        }
        if (!('persist' in output)) throw new Error(JSON.stringify(output))
        durable = applyProtocolPersistence(durable, output.persist).next
        expect(await step({ id: output.id, effect: output.effect, persisted: { revision: durable.revision, ok: true } })).toHaveProperty('result')

        const value = raft ? [71] : { id: '11'.repeat(32), proposal: '22'.repeat(32), revision: '33'.repeat(32),
          predecessor: null, purpose: { kind: 'application' } }
        output = await step({ id: output.id + 1, method: 'propose', params: raft ? { value } : { round: 0, value } })
        if (raft) {
          expect(output).toMatchObject({ result: { ready: true } })
          output = await step({ id: output.id + 1, method: 'persist', params: {} })
        } else {
          if (!('validate' in output)) throw new Error(JSON.stringify(output))
          expect(output.validate).toMatchObject({ height: 1, value })
          output = await step({ id: output.id, effect: output.effect, validated: { kind: 'valid' } })
        }
        if (!('persist' in output)) throw new Error(JSON.stringify(output))
        const { next, effect } = applyProtocolPersistence(durable, output.persist)
        durable = next
        const ack = await step({ id: output.id, effect: mode === 'stale-effect' ? output.effect + 1 : output.effect,
          persisted: { revision: mode === 'wrong-revision' ? effect.expectedRevision : effect.revision, ok: true } })
        if (mode === 'committed') {
          expect(ack).toMatchObject({ result: raft
            ? { committed: 2, execute: [{ index: 2, value }] }
            : { kind: 'applied', effects: [{ kind: 'proposal', body: { value } }] } })
        } else {
          expect(ack).toMatchObject({ error: mode === 'stale-effect'
            ? 'stale or mismatched effect completion' : 'strict persistence acknowledgment required' })
          expect(await step({ id: output.id + 1, method: 'state', params: {} })).toHaveProperty('error', 'step machine requires recovery')
        }
        // Disk committed before the ACK, so all three schedules recover the same state.
        close()
        const { step: fresh } = await open()
        expect(await fresh(recover())).toHaveProperty('result')
        expect(await fresh({ id: 2, method: 'state', params: {} })).toMatchObject({ result: raft
          ? { committed: 2, leader: false } : { kind: 'ready', state: { height: 1, proposer: 1, round: 0 } } })
      },
    )
  }
  it('rejects a WASI reactor that no longer matches the pinned artifact', async () => {
    const bad = new Uint8Array(await readFile('packages/materializer/wasm/engine.wasm')); bad[bad.length - 1] = bad[bad.length - 1]! ^ 1
    await expect(createWasiProtocolEngine({ bytes: bad, manifest: PROTOCOL_ENGINE_MANIFESTS.raft })).rejects.toThrow('ARTIFACT_MISMATCH')
  })
})
