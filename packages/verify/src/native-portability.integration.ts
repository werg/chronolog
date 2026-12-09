import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { createNativeProtocolEngine } from '../../materializer/src/native-protocol.js'
import { createWasiProtocolEngine } from '../../materializer/src/protocol-wasi.js'
import { PROTOCOL_ENGINE_MANIFESTS } from '../../materializer/src/protocol-artifacts.generated.js'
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
  it('suspends at an explicit persistence effect, rejects a stale ACK and recovers a committed lost ACK without an async WASM import', async () => {
    const { wasm } = await engines('raft-cft'), engine = await wasm.open()
    let durable: Record<string, unknown> = { revision: 0, hard_state: [], snapshot: [], entries: [], applied: 0, outbound_sequence: 0, outbox: [] }
    expect(await engine.step({ id: 1, method: 'recover', params: { node: 1, members: [1], durable } })).toMatchObject({ result: { initialized: true } })
    await engine.step({ id: 2, method: 'campaign', params: {} })
    const effect = await engine.step({ id: 3, method: 'persist', params: {} })
    expect('persist' in effect).toBe(true); if (!('persist' in effect)) throw new Error(JSON.stringify(effect))
    durable = applyProtocolPersistence(durable, effect.persist).next
    expect(await engine.step({ id: 3, effect: effect.effect + 1, persisted: { revision: durable.revision, ok: true } })).toHaveProperty('error')
    expect(await engine.step({ id: 4, method: 'state', params: {} })).toHaveProperty('error')
    engine.close()
    const recovered = await wasm.open()
    expect(await recovered.step({ id: 1, method: 'recover', params: { node: 1, members: [1], durable } })).toMatchObject({ result: { initialized: true } })
    recovered.close()
    const bad = new Uint8Array(await readFile('packages/materializer/wasm/engine.wasm')); bad[bad.length - 1] = bad[bad.length - 1]! ^ 1
    await expect(createWasiProtocolEngine({ bytes: bad, manifest: PROTOCOL_ENGINE_MANIFESTS.raft })).rejects.toThrow('ARTIFACT_MISMATCH')
  })
})
