import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import type { ReducerBallot } from './reducer-types.js'
import { seedStandardModules } from './std-modules.js'

const HOUR = 3_600_000, VOTE = '5a'.repeat(32), LOG = '12'.repeat(32)
const name = (n: number): string => n.toString(16).padStart(2, '0').repeat(32)

/** A vote with its program: `say` gives somebody's word, `count` counts. Each says `ok` or why not. */
async function vote(rules: JsonValue, more: Partial<ReducerBallot> = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), sandbox = new QuickJsSandbox()
  const topics: Record<string, JsonValue> = {}
  let seq = 0
  const ballot = { vote: VOTE, kinds: ['bind'], openedMs: 0, expiresMs: 30 * 24 * HOUR, people: 5, ...more }
  const send = async (topic: string, voter: string | null | undefined, command: string, payload: JsonValue, atMs: number): Promise<string> => {
    const opId = (++seq).toString(16).padStart(64, '0')
    const res = await sandbox.invoke({
      imports, builtins: {}, moduleSpecifier: 'chronolog/votes', exportName: 'default', method: 'reduce', logId: LOG, state: topics[topic] ?? null, payload, topics, config: { rules },
      tx: { logId: LOG, author: 'ab'.repeat(1952), authorTimestampMs: atMs, operationId: opId, opId, intent: command, updates: [{ topic, input: payload, intent: command }], updateIndex: 0, visibility: 'public', ...(voter === undefined ? {} : { ballot: { ...ballot, voter } }) },
      authorityGrants: {}, cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 5_000_000,
    } as unknown as Parameters<QuickJsSandbox['invoke']>[0])
    if (!res.ok) return res.code
    const out = res.value as { ok: boolean; code?: string; state?: JsonValue }
    if (out.ok) topics[topic] = out.state!
    return out.ok ? 'ok' : out.code!
  }
  const say = (voter: string, says: JsonValue, atMs = 1, topic = `decision/${VOTE}/${voter.slice(0, 1)}`) => send(topic, voter, 'voice', { says }, atMs)
  const count = (atMs: number) => send(`decision/${VOTE}`, null, 'count', null, atMs)
  return { topics, send, say, count, outcome: () => topics[`decision/${VOTE}`] }
}

it('takes one word of each voter, the last one, and counts once the vote is over', async () => {
  const v = await vote({ need: [1, 2], of: 'voices', least: 3, voteMs: HOUR })
  expect([await v.say(name(1), 'no'), await v.say(name(1), 'yes', 2), await v.say(name(0x11), 'yes'), await v.say(name(0x22), { for: name(1) }), await v.say(name(0x33), 'no')]).toEqual(['ok', 'ok', 'ok', 'ok', 'ok'])
  expect(await v.count(HOUR - 1)).toBe('votes:open')
  expect(await v.say(name(0x33), 'yes', HOUR)).toBe('votes:over')
  expect(await v.count(HOUR)).toBe('ok')
  expect(v.outcome()).toEqual({ outcome: 'passed', people: 5, yes: 3, no: 1, abstain: 0 })
  expect(await v.count(HOUR + 1)).toBe('votes:decided')
})

it('refuses who has no voice, a wrong place, and what is no word', async () => {
  const v = await vote({ need: 2 }), topic = `decision/${VOTE}/0`
  expect(await v.send(topic, null, 'voice', { says: 'yes' }, 1)).toBe('votes:no_voice')
  expect(await v.send(topic, undefined, 'voice', { says: 'yes' }, 1)).toBe('votes:unknown')
  expect(await v.say(name(1), 'yes', 1, `decision/${VOTE}/1`)).toBe('votes:elsewhere')
  expect(await v.say(name(1), 'yes', 1, `decision/${'00'.repeat(32)}/0`)).toBe('votes:elsewhere')
  for (const says of ['maybe', 1, null, { for: name(1) }, { for: 'ann' }, { for: name(2), and: 1 }] as JsonValue[]) expect(await v.say(name(1), says)).toBe('votes:no_word')
  expect(await v.send(topic, name(1), 'count', null, 1)).toBe('votes:unknown_command')
  expect(v.topics).toEqual({})
})

it('counts a number of voices as soon as they are there, and refuses without rules', async () => {
  const v = await vote({ need: 2 })
  await v.say(name(1), 'yes')
  expect(await v.count(2)).toBe('votes:open')
  await v.say(name(2), 'yes')
  expect([await v.count(3), v.outcome()]).toEqual(['ok', { outcome: 'passed', people: 5, yes: 2, no: 0, abstain: 0 }])
  const none = await vote({ need: 0 })
  expect(await none.say(name(1), 'yes')).toBe('votes:no_rules')
})

it('has room for thousands: 256 topics from 4097 people on', async () => {
  const v = await vote({ need: [1, 2], voteMs: HOUR }, { people: 5000 }), voter = 'ab'.repeat(32)
  expect(await v.say(voter, 'yes')).toBe('votes:elsewhere')
  expect(await v.say(voter, 'yes', 1, `decision/${VOTE}/ab`)).toBe('ok')
  for (let s = 0; s < 256; s++) v.topics[`decision/${VOTE}/${s.toString(16).padStart(2, '0')}`] = Object.fromEntries(Array.from({ length: 19 }, (_, i) => [`${s.toString(16).padStart(2, '0')}${i.toString(16).padStart(62, '0')}`, i < 10 ? 'yes' : 'no']))
  expect(await v.count(HOUR)).toBe('ok')
  expect(v.outcome()).toEqual({ outcome: 'passed', people: 5000, yes: 2560, no: 2304, abstain: 0 })
})
