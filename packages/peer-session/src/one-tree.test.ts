import { afterEach, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { bindLogEffects } from './log-effects.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

/** A log whose domains stand one below the other (docs/TOPIC_TREE.md): `a`, `a/b` in it, and the root. */

const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

const LIST = `export default {
  reduce(state, tx) { return { ok: true, state: [...(state || []), tx.payload] } },
  query(state) { return state },
}`

async function log() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity(), device = new MemoryBytesStore()
  const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(host.info().voterId, { quietMs: 100, intervalMs: 0 }), settings: { a: { readers: 'public' }, 'a/b': { readers: 'public' } } })
  const app = async (store = device) => {
    const session = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    open.push(session)
    return session
  }
  const first = await app()
  await first.sync()
  const module = `cas:sha256-${await first.cas.put(utf8(LIST), [], 'public')}`
  return { app, first, module, genesis }
}

describe('domains one below the other', () => {
  it('keep what was written in each apart, on the device, after it opens again and for a new device', async () => {
    const { app, first, module } = await log()
    for (const topic of ['list', 'a', 'a/b', 'a/b/c', 'a/bc']) await first.bindTopic({ topic, module, initialState: [] })
    const topics = ['list', 'a', 'a/b', 'a/b/c', 'a/bc']
    expect(topics.map(topic => first.session.domainOf(topic))).toEqual(['/', 'a', 'a/b', 'a/b', 'a'])
    for (const topic of topics) await first.write(topic, 'add', `in ${topic}`)
    await first.sync()
    const read = async (of: LogApplicationSession) => ({
      states: await Promise.all(topics.map(topic => of.query(topic, null))),
      held: ['/', 'a', 'a/b'].map(domain => of.session.heldEntries(domain)!.length),
    })
    const whole = { states: topics.map(topic => [`in ${topic}`]), held: [1, 2, 2] }
    expect(await read(first)).toEqual(whole)
    // What is about a domain takes any name in it
    expect(first.session.finality('a/b/c')).toEqual(first.session.finality('a/b'))
    await first.close()
    open.splice(0)
    expect(await read(await app())).toEqual(whole)
    const other = await app(new MemoryBytesStore())
    await other.sync()
    expect(await read(other)).toEqual(whole)
  })

  it('answer to any name in them, in a tab whose Worker holds the log too', async () => {
    const { first, module } = await log()
    for (const topic of ['list', 'a/b/c']) await first.bindTopic({ topic, module, initialState: [] })
    for (const n of [1, 2]) await first.write('a/b/c', 'add', n)
    await first.write('list', 'add', 1)
    const { port1, port2 } = new MessageChannel(), stop = serveLogApplication(first, port1), tab = await connectLogApplication(port2)
    const [here, there] = [await first.readView(), await tab.readView()]
    try {
      const written = (view: typeof here, name?: string) => { const { final, provisional } = view.evidenceForDomain(name)!.ordering; return final + provisional }
      for (const view of [here, there]) expect([undefined, '/', 'list', 'nothing/here', 'a', 'a/bc', 'a/b', 'a/b/c'].map(name => written(view, name))).toEqual([1, 1, 1, 1, 0, 0, 2, 2])
    } finally { here.release(); there.release(); tab.close(); stop(); port1.close(); port2.close() }
  })

  it('have nothing in common: no binding, no write and no program of effects over two of them', async () => {
    const { first, module } = await log()
    await expect(first.bindTopic({ topic: ['list', 'a/x'], module, initialState: [] })).rejects.toThrow('AUTHORITY_MALFORMED')
    await expect(first.bindTopic({ topic: ['a/x', 'a/b/x'], module, initialState: [] })).rejects.toThrow('AUTHORITY_MALFORMED')
    // Neither name was bound, and two in one domain are
    await expect(first.write('a/x', 'add', 1)).rejects.toThrow('UNKNOWN_TOPIC:a/x')
    await first.bindTopic({ topic: ['a/x', 'a/y'], module, initialState: [] })
    await first.bindTopic({ topic: 'a/b/x', module, initialState: [] })
    const both = (...topics: string[]) => first.submit({ updates: topics.map(topic => ({ topic, command: 'add', input: 1 })) })
    await expect(both('a/x', 'a/b/x')).rejects.toThrow('CROSS_DOMAIN_WRITE')
    expect((await (await both('a/x', 'a/y')).materialized()).outcome).toBe('accepted')
    expect([await first.query('a/x', null), await first.query('a/y', null), await first.query('a/b/x', null)]).toEqual([[1], [1], []])
    const effects = { format: 'chronolog-effect-program/v1', source: { topic: 'a/x', query: 'one' }, capability: 'administrator', destinations: ['out'] } as const
    await expect(bindLogEffects(first, effects, 'effects')).rejects.toThrow('EFFECT_PARTITION_MISMATCH')
    await bindLogEffects(first, effects, 'a/effects')
    expect(first.session.authority!.latest().registers.bindingOf('a/effects')?.domain).toBe('a')
  })
})
