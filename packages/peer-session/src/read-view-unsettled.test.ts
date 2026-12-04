import { afterEach, describe, expect, it,vi } from 'vitest'
import { createSigningIdentity } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import {TopicKernel} from '@chronolog/materializer'

const COUNTER = `export default { reduce(state) { return { ok: true, state: (typeof state === 'number' ? state : 0) + 1 }; } };`

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const s of sessions.splice(0)) await s.close() })

describe('readView({ settled: false })', () => {
  it('captures the last committed revision without waiting for an in-flight materialization', async () => {
    const id = await createSigningIdentity()
    const created = await createLogGenesis({
      creator: { publicKey: id.publicKey },
      privateLog: false,
      fuel: 'trusted',
      imports: { '@app/counter': COUNTER },
      topics: { count: { module: '@app/counter', initialState: 0 } },
    })
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: id })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    sessions.push(session)
    await session.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: 'count', input: 1 }] })
    const settledBefore = await session.readView()
    const before = settledBefore.revision
    settledBefore.release()

    // Hold actual materialization at its boundary. CPU speed, signature work and
    // unrelated host load must not decide whether an unsettled read waits for it.
    let resume!:()=>void,started!:()=>void
    const gate=new Promise<void>(resolve=>{resume=resolve}),entered=new Promise<void>(resolve=>{started=resolve})
    // Called with the intercepted instance via apply below.
    // eslint-disable-next-line @typescript-eslint/unbound-method
    const materialize=TopicKernel.prototype.materialize
    const paused=vi.spyOn(TopicKernel.prototype,'materialize').mockImplementation(async function(this:TopicKernel,...args){started();await gate;return materialize.apply(this,args)})
    try {
    for (let i = 0; i < 3; i++) await session.submit({ visibility: 'public', updates: [{ topic: 'count', input: 1 }] })
    await entered
    let settledDone=false
    const settling=session.readView().then(view=>{settledDone=true;return view})
    const quick = await session.readView({ settled: false })
    // Not every queued op is folded yet, and the view reads exactly its committed revision.
    const quickCount = 1 + quick.revision.orderLength - before.orderLength
    expect(quick.revision.orderLength).toBeLessThan(before.orderLength + 3)
    expect(quick.topic('count')).toBe(quickCount)

    expect(settledDone).toBe(false)
    resume()
    const settled = await settling
    expect(settled.revision.orderLength).toBe(before.orderLength + 3)
    expect(settled.topic('count')).toBe(4)
    // The unsettled view stays consistent with its own revision after the pass committed.
    expect(quick.topic('count')).toBe(quickCount)
    quick.release()
    settled.release()
    } finally {resume();paused.mockRestore()}
  }, 60_000)
})
