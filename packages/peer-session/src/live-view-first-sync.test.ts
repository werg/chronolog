import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { defineApplication, defineCommand, defineQuery } from './definition.js'
import { createLiveView } from './live-view.js'
import { createFramedPeerConnectionPair } from './network-wire.js'
import type { ApplicationReadView } from './session-types.js'

// tendriller#166: a fresh device's first sync must never leave a live view holding a value that
// lacks events of the revision it is labelled with.
const reducer = (topic: string) => `
export default {
  reduce(state, tx) {
    return { ok: true, state: { count: ((state && state.count) || 0) + 1 }, events: [{ topic: '${topic}', payload: tx.payload.arguments }] };
  },
  query(state, input, ctx) { return { obligations: (ctx.topic('obligation') || {}).count || 0, threads: (ctx.topic('thread') || {}).count || 0 }; },
};
`
const command = (topic: string) => defineCommand({
  description: `Add ${topic}`,
  input: { type: 'object', properties: { i: { type: 'integer' } }, required: ['i'], additionalProperties: false },
  topic, command: 'add',
})
async function readAll(view: ApplicationReadView, topic: string, pause: boolean): Promise<unknown[]> {
  const out: unknown[] = []
  let cursor: string | undefined
  for (;;) {
    const batch = view.readEvents({ topics: [topic], limit: 2, ...(cursor === undefined ? {} : { cursor }) })
    out.push(...batch.events.map(e => e.payload))
    if (pause) await new Promise(resolve => setTimeout(resolve, 1))
    if (!batch.hasMore) return out
    cursor = batch.cursor
  }
}
const dashboard = async (view: ApplicationReadView, pause = false) => ({
  obligations: (await readAll(view, 'obligation', pause)).length,
  threads: (await readAll(view, 'thread', pause)).length,
})
const definition = defineApplication({
  id: 'live-view-first-sync', version: '1',
  commands: { addObligation: command('obligation'), addThread: command('thread'), addFixture: command('fixture') },
  queries: { dashboard: defineQuery({ description: 'Counts', input: { type: 'null' }, topic: 'fixture', query: 'dashboard' }) },
})

const closes: (() => Promise<void> | void)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await Promise.resolve(close()).catch(() => undefined) })

describe('live views over a first sync (tendriller#166)', () => {
  it('converge on the complete value and never label a value missing that revision\'s events as current', async () => {
    const agentDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const browserDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: agentDevice.identity.publicKey, wrapKey: agentDevice.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      members: [{ publicKey: browserDevice.identity.publicKey, wrapKey: browserDevice.wrapKey.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/obligation': reducer('obligation'), 'app/thread': reducer('thread'), 'app/fixture': reducer('fixture') },
      topics: { obligation: { module: 'app/obligation' }, thread: { module: 'app/thread' }, fixture: { module: 'app/fixture' } },
    })
    const open = (device: typeof agentDevice) => createApplicationSession({ device, definition, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
    const agent = await open(agentDevice)
    closes.push(() => agent.close())
    const seeded = []
    for (let i = 0; i < 5; i++) seeded.push(await agent.command('addObligation', { i }))
    for (let i = 0; i < 7; i++) seeded.push(await agent.command('addThread', { i }))
    for (let i = 0; i < 8; i++) seeded.push(await agent.command('addFixture', { i }))
    await Promise.all(seeded.map(op => op.materialized()))
    expect((await agent.query('dashboard', null)).value).toEqual({ obligations: 5, threads: 7 })

    const browser = await open(browserDevice)
    closes.push(() => browser.close())
    const views = {
      async: createLiveView(browser, (view: ApplicationReadView) => dashboard(view, true)),
      filtered: createLiveView(browser, (view: ApplicationReadView) => dashboard(view, true), { watchTopics: ['obligation', 'thread'] }),
      sync: createLiveView(browser, (view: ApplicationReadView) => dashboard(view)),
    }
    for (const view of Object.values(views)) closes.push(() => view.close())
    for (const view of Object.values(views)) await view.ready({ timeoutMs: 10_000 })
    expect(views.async.snapshot?.value).toEqual({ obligations: 0, threads: 0 })

    const [a, b] = createFramedPeerConnectionPair()
    const links = await Promise.all([agent.connectPeer({ connection: a }), browser.connectPeer({ connection: b })])
    closes.push(async () => { await Promise.allSettled(links.map(link => link.close())) })
    await links[1].synchronize()

    const deadline = Date.now() + 10_000
    for (;;) {
      const direct = await browser.query('dashboard', null)
      const same = (rev: typeof direct.revision | undefined) => rev?.digest === direct.revision.digest && rev.eventsFrom === direct.revision.eventsFrom
      const settled = direct.revision.eventsFrom === 0 && (direct.value as { obligations: number }).obligations === 5 &&
        Object.values(views).every(view => same(view.snapshot?.revision))
      // A readable revision is (digest, eventsFrom): a view labelled with the one a direct query
      // reads holds exactly its value, never one missing events (snapshot frontier vs replayed).
      for (const [name, view] of Object.entries(views)) {
        if (same(view.snapshot?.revision)) expect(view.snapshot!.value, name).toEqual(direct.value)
      }
      if (settled) break
      if (Date.now() > deadline) throw new Error(`live views did not converge: ${JSON.stringify({ direct: direct.value, views: Object.fromEntries(Object.entries(views).map(([k, v]) => [k, v.snapshot?.value])) })}`)
      await new Promise(resolve => setTimeout(resolve, 25))
    }
  })
})
