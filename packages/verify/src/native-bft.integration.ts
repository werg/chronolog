import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { createNativeProtocolEngine } from '../../materializer/src/native-protocol.js'
import { nativeProtocolFixture } from '../../../test/native-protocol-fixture.js'
const cleanups: (() => Promise<void>)[] = []
afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })
async function fixture() {
  const engine = await createNativeProtocolEngine({ path: resolve('protocols/target/release/chronolog-consensus-step'), profile: 'tendermint-bft' })
  return nativeProtocolFixture({ members: 4, profile: 'tendermint-bft', engines: [engine, engine, engine, engine], cleanup: cleanup => cleanups.push(cleanup) })
}
describe('actual Malachite agreement through the same session settlement owner', () => {
  it('validates input before voting, forms ordinary evidence, compacts decided heights and reauthenticates cold recovery', async () => {
    const f = await fixture(), leader = f.drivers.findIndex(driver => driver.status().leader)
    expect(leader).toBeGreaterThanOrEqual(0)
    await f.command(1); await f.syncFacts()
    expect((await f.drivers[leader]!.propose({ throughMs: 1 })).kind).toBe('proposed')
    await f.pump()
    for (let index = 0; index < 4; index++) expect(await f.values(index)).toEqual([1])
    const before = f.sessions[1]!.admission.consensus()!.frontier!.id
    await f.reopen(1)
    expect(f.sessions[1]!.admission.consensus()!.frontier!.id).toBe(before); expect(await f.values(1)).toEqual([1])
    await f.command(2); await f.syncFacts()
    const next = f.drivers.findIndex(driver => driver.status().leader)
    await f.drivers[next]!.propose({ throughMs: 2 }); await f.pump()
    for (let index = 0; index < 4; index++) expect(await f.values(index)).toEqual([1, 2])
  })
  it('settles opaque private envelopes with three genuinely blind committee members and one private reader', async () => {
    const engine = await createNativeProtocolEngine({ path: resolve('protocols/target/release/chronolog-consensus-step'), profile: 'tendermint-bft' })
    const f = await nativeProtocolFixture({ members: 4, profile: 'tendermint-bft', privateLog: true, blind: [1,2,3], engines: [engine,engine,engine,engine], cleanup: cleanup => cleanups.push(cleanup) })
    const operation = await f.command(73, 1); await f.syncFacts()
    const leader = f.drivers.findIndex(driver => driver.status().leader)
    const proposed = await f.drivers[leader]!.propose({ throughMs: 1 })
    expect(proposed.kind).toBe('proposed'); if(proposed.kind!=='proposed')throw new Error(JSON.stringify(proposed))
    const delta = await f.sessions[leader]!.cas.get(proposed.statement.delta.slice(11),'public')
    const inputs = JSON.parse(new TextDecoder().decode(delta!.bytes)) as {inputs:{kind:string;id:string}[]}
    expect(inputs.inputs.some(input=>input.kind==='envelope')).toBe(true)
    expect(inputs.inputs.some(input=>input.id===operation.id)).toBe(false)
    await f.pump()
    expect(await f.values(0)).toEqual([73])
    for(let index=1;index<4;index++)expect(f.sessions[index]!.admission.consensus()?.frontier?.id).toBe(f.sessions[0]!.admission.consensus()?.frontier?.id)
    await f.reopen(2); expect(f.sessions[2]!.admission.consensus()?.frontier?.id).toBe(f.sessions[0]!.admission.consensus()?.frontier?.id)
  })

})
