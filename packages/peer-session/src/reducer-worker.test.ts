import { utf8 } from '@chronolog/canonical'
import { topicView, type WhoMay } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { createSqliteCasDriver } from 'chronolog-db'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { mayAll } from '../../materializer/src/who-may.fixture.js'
import { createSourceReducerHost } from './test-reducer-host.js'

it('sends a worker the topics a call reads, however many there are', async () => {
  const host = createSourceReducerHost()
  const sandbox = host.sandbox({})
  try {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = 'cas:sha256-' + await cas.put(utf8(`export default { query(state, input, ctx) {
      return [state.n, ...input.map(name => ctx.topic(name)?.n ?? null)]
    } }`), [], 'public')
    /** The topics whose state was taken for a call that reads `names`, and its answer. */
    const call = async (count: number, names: readonly string[], shift = 0) => {
      const values = new Map(Array.from({ length: count }, (_, i) => [`t${i}`, { n: i + shift }])), taken = new Set<string>(), noted = new Set<string>()
      const topics = topicView({
        size: values.size, has: name => values.has(name), names: () => values.keys(),
        raw: name => { taken.add(name); return values.get(name) }, note: name => { noted.add(name) },
      }, value => structuredClone(value))
      const reply = await sandbox.invoke({
        imports: { 'app/reads': ref }, builtins: {}, moduleSpecifier: 'app/reads', exportName: 'default',
        method: 'query', logId: 'aa'.repeat(32), state: { n: -1 }, payload: names, topics: topics as never,
        cas, casPartition: 'public', readOnly: true,
        maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
      })
      return { value: reply.ok ? reply.value : reply, taken: [...taken].sort(), noted: [...noted].sort() }
    }
    expect(await call(10_000, ['t7', 't9000', 'none'])).toEqual({ value: [-1, 7, 9000, null], taken: ['none', 't7', 't9000'], noted: ['none', 't7', 't9000'] })
    // What it read is sent along with the next call, as it is by then; what that one reads is asked for
    expect(await call(10_000, ['t7', 't8'], 1)).toEqual({ value: [-1, 8, 9], taken: ['none', 't7', 't8', 't9000'], noted: ['t7', 't8'] })
    expect(await call(3, ['t2', 't7'])).toMatchObject({ value: [-1, 2, null], noted: ['t2', 't7'] })
    expect(host.degraded).toBe(false)
  } finally { sandbox.dispose(); await host.close() }
}, 60_000)

it('runs a query in a worker though the log has other domains, and in process only one that asks for them', async () => {
  const host = createSourceReducerHost({ maxWorkers: 1 }), sandbox = host.sandbox({})
  try {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = 'cas:sha256-' + await cas.put(utf8(`export default { query(state, input, ctx) {
      if (input === 'plain') return [state.n, typeof ctx.domain]
      try { return ctx.domain(input).topic('items') } catch (error) { return String(error.message) }
    } }`), [], 'public')
    const ask = async (payload: string, reads?: (hash: string) => void) => {
      const reply = await sandbox.invoke({
        imports: { 'app/reads': ref }, builtins: {}, moduleSpecifier: 'app/reads', exportName: 'default',
        method: 'query', logId: 'aa'.repeat(32), state: { n: 1 }, payload, topics: {}, domainLabel: 'public',
        domains: {
          catalog: { label: 'public', casPartition: 'public', topics: { items: { tea: 5 } } },
          vault: { label: 'secret', casPartition: 'private', forbidden: true, topics: {} },
        },
        cas, casPartition: 'public', readOnly: true, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000, ...(reads === undefined ? {} : { onCasRead: reads }),
      })
      return reply.ok ? reply.value : reply
    }
    await expect.poll(() => host.workersReady, { timeout: 30_000 }).toBe(true)
    const calls = () => { const { workerCalls, inProcessCalls } = host.poolStats(); return [workerCalls, inProcessCalls] }
    expect([await ask('plain'), calls()]).toEqual([[1, 'function'], [1, 0]])
    // The program catches what it is told, and still gets the domain
    expect([await ask('catalog'), calls()]).toEqual([{ tea: 5 }, [2, 1]])
    expect([await ask('vault'), await ask('nowhere')]).toEqual(['DOMAIN_READ_FORBIDDEN:vault', 'UNKNOWN_DOMAIN:nowhere'])
    expect([await ask('plain'), calls()]).toEqual([[1, 'function'], [5, 3]])
  } finally { sandbox.dispose(); await host.close() }
}, 60_000)

it('answers what somebody may do as in process: the author\'s words come with a call, others\' are asked for, and everybody\'s where a call asks about many', async () => {
  const sqliteDriver = await createSqliteCasDriver(), builtins = { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:sqlite': sqliteDriver.builtinId }
  const host = createSourceReducerHost({ maxWorkers: 1 }), sandbox = host.sandbox({ sqliteDriver }), alone = new QuickJsSandbox({ sqliteDriver })
  try {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = 'cas:sha256-' + await cas.put(utf8(`import { openDb } from 'chronolog:sqlite'
    export default { reduce(state, tx, ctx) {
      if (state === 'sql') return { ok: true, state: openDb(null).query("SELECT chronolog_can('write', ?)", tx.payload).rows[0][0] }
      return { ok: true, state: [tx.author, ...tx.payload].map(who => { try { return ctx.can('write', { who }) } catch (error) { return error.message } }) }
    } }`), [], 'public')
    const people = Array.from({ length: 5_000 }, (_, i) => `p${i}`), may = (who: string) => Number(who.slice(1)) % 2 === 0, rights = mayAll(Object.fromEntries(people.filter(may).map(who => [who, ['write']])))
    const call = async (on: Pick<QuickJsSandbox, 'invoke'>, author: string, names: readonly string[], state: string | null = null) => {
      const asked = { words: 0, can: 0, holders: 0 }
      const whoMay: WhoMay = {
        ...rights,
        words: (...of) => { asked.words++; return rights.words(...of) }, can: (...of) => { asked.can++; return rights.can(...of) }, holders: (...of) => { asked.holders++; return rights.holders(...of) },
      }
      const reply = await on.invoke({
        imports: { 'app/asks': ref }, builtins, moduleSpecifier: 'app/asks', exportName: 'default',
        method: 'reduce', logId: 'aa'.repeat(32), topic: 'crm', state, payload: names, topics: {}, whoMay,
        tx: { author, opId: 'bb'.repeat(32), operationId: 'op', authorTimestampMs: 1 },
        cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
      })
      return { reply, asked }
    }
    await expect.poll(() => host.workersReady, { timeout: 30_000 }).toBe(true)
    const many = [...people.slice(0, 40), 'nobody', 'constructor']
    for (const [author, names, can, holders] of [['p2', [], 0, 0], ['p1', ['p2', 'p3', 'p1', 'constructor'], 3, 0], ['p4', many, 16, 1]] as const) {
      const [there, here] = [await call(sandbox, author, names), await call(alone, author, names)]
      expect(there.reply).toEqual(here.reply)
      expect(there.reply).toMatchObject({ ok: true, value: { state: [may(author), ...names.map(who => /^p\d/u.test(who) && may(who))] } })
      expect(there.asked).toEqual({ words: 1, can, holders })
    }
    for (const [who, held] of [['p2', 1], ['p3', 0]] as const) expect(await call(sandbox, 'p1', [who], 'sql')).toMatchObject({ reply: { ok: true, value: { state: held } }, asked: { can: 1, holders: 0 } })
    expect(host.poolStats()).toMatchObject({ workerCalls: 5, inProcessCalls: 0 })
  } finally { sandbox.dispose(); alone.dispose(); await host.close() }
}, 60_000)
