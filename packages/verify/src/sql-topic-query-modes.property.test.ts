import { afterAll, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { createSqliteCasDriver } from 'chronolog-db'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  LogService,
  LogSession,
  admitPrincipal,
  createApplicationSession,
  createLog,
  createLogGenesis,
  createLogIdentity,
  openApplicationDevice,
  type ApplicationSession,
} from '@chronolog/peer-session'

/**
 * Layer 3: the `chronolog_*` SQL functions answer a read as they answer a write. A program that
 * reads another topic in SQL (`chronolog_topic_query(topic, input)`, `chronolog_topic`,
 * `chronolog_topics`, `chronolog_topic_last_op`, `chronolog_can`) and in the VM (`ctx.query`)
 * stores the answers in a write; a read of the same program with the same input, against the
 * state that write left, gets the same answers. Checked for random inputs on both engines: the
 * page log (`LogSession`, whose reads once ran nested queries with no topic programs, so
 * `chronolog_topic_query` ignored its input and answered the whole state) and `TopicKernel`.
 */
const COUNTER = `export default {
  reduce(state) { return { ok: true, state: { n: (state?.n ?? 0) + 1 } }; },
  query(state, input) { return { echo: input, n: state?.n ?? 0 }; },
};`

// The answers the write stores and the read recomputes; none depends on the probe topic itself
const PROBE = `import { openDb } from 'chronolog:sqlite';
const ask = (input, ctx) => {
  const row = openDb(null).query(
    "SELECT chronolog_topic_query('counter', ?1), chronolog_topic('counter'), chronolog_topic_last_op('counter'), " +
    "chronolog_can('writer', ?2), chronolog_can('administrator', ?2), " +
    "(SELECT state_json FROM chronolog_topics WHERE topic = 'counter'), (SELECT last_op_id FROM chronolog_topics WHERE topic = 'counter')",
    [JSON.stringify(input), input.who]).rows[0];
  const json = (v) => v === null ? null : JSON.parse(v);
  return {
    topicQuery: json(row[0]), topic: json(row[1]), lastOp: row[2], writer: row[3], admin: row[4],
    topicsState: json(row[5]), topicsLastOp: row[6], vmQuery: ctx.query('counter', input),
  };
};
export default {
  reduce(state, tx, ctx) { return { ok: true, state: ask(tx.payload, ctx) }; },
  query(state, input, ctx) { return { stored: state, now: ask(input, ctx) }; },
};`

// JSON the signed payload carries unchanged: no floats (-0, non-canonical numbers)
const leaf = fc.oneof(fc.string({ maxLength: 12 }), fc.integer({ min: -1e9, max: 1e9 }), fc.boolean(), fc.constant(null))
const jsonArb: fc.Arbitrary<JsonValue> = fc.letrec<{ value: JsonValue }>(tie => ({
  value: fc.oneof({ depthSize: 'small', withCrossShrink: true }, leaf, fc.array(tie('value'), { maxLength: 3 }), fc.dictionary(fc.string({ minLength: 1, maxLength: 6 }), tie('value'), { maxKeys: 3 })),
})).value

interface Answers { readonly stored: unknown; readonly now: unknown }

const sessions: { close(): Promise<void> }[] = []
afterAll(async () => { for (const s of sessions.splice(0)) await s.close() })

describe('SQL chronolog_* functions answer a read as they answer a write', () => {
  it('page log (LogSession): a read recomputes exactly what the write stored', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['counter', 'probe'], order: 'arrival' }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = await LogSession.open({
      logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() }) },
    })
    await session.bootFromHost()
    for (const [topic, source] of [['counter', COUNTER], ['probe', PROBE]] as const) {
      const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
      expect((await session.bindTopic({ domain: 'app', topic, module, initialState: null })).ok).toBe(true)
    }
    const actors = [owner.publicKeyHex, writer.publicKeyHex, createLogIdentity().publicKeyHex]

    await fc.assert(fc.asyncProperty(jsonArb, fc.nat(2), fc.boolean(), async (q, who, tick) => {
      if (tick) await session.authorCommand({ domain: 'app', topic: 'counter', command: 'tick', input: null })
      const input = { who: actors[who]!, q }
      const res = await session.authorCommand({ domain: 'app', topic: 'probe', command: 'ask', input })
      expect(res.provisionalOutcome?.status).toBe('accepted')
      const stored = session.getEngine('app').getTopicState('probe') as { topicQuery: unknown }
      // The nested query ran the counter's program on this input, never answered its whole state
      expect(stored.topicQuery).toEqual({ echo: input, n: (session.getEngine('app').getTopicState('counter') as { n: number } | null)?.n ?? 0 })
      expect(await session.query('app', 'probe', input)).toEqual({ stored, now: stored })
      expect(await session.queryAtSnapshot(session.captureSnapshot(), 'app', 'probe', input)).toEqual({ stored, now: stored })
    }), { numRuns: 20 })
  }, 240_000)

  it.each([false, true])('TopicKernel (ApplicationSession, privateLog=%s): a read recomputes exactly what the write stored', async privateLog => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
      privateLog,
      imports: { 'app/counter': COUNTER, 'app/probe': PROBE },
      topics: { counter: { module: 'app/counter', initialState: null }, probe: { module: 'app/probe', initialState: null } },
    })
    const session: ApplicationSession = await createApplicationSession({
      device, genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }),
    })
    sessions.push(session)
    const actors = [device.identity.publicKey, createLogIdentity().publicKeyHex]
    const visibility = privateLog ? 'encrypted' : 'public'
    let at = 1_000n

    await fc.assert(fc.asyncProperty(jsonArb, fc.nat(1), fc.boolean(), async (q, who, tick) => {
      if (tick) {
        const t = await session.submit({ visibility, operationId: `tick-${at}`, authorTimestampMs: at++, updates: [{ topic: 'counter', input: null }] })
        expect((await t.materialized()).outcome).toBe('accepted')
      }
      const input = { who: actors[who]!, q }
      const op = await session.submit({ visibility, operationId: `ask-${at}`, authorTimestampMs: at++, updates: [{ topic: 'probe', input }] })
      expect((await op.materialized()).outcome).toBe('accepted')
      const answer = (await session.query('probe', input)).value as Answers
      expect(answer.now).toEqual(answer.stored)
      expect((answer.stored as { topicQuery: { echo: unknown } }).topicQuery.echo).toEqual(input)
    }), { numRuns: 20 })
  }, 240_000)
})
