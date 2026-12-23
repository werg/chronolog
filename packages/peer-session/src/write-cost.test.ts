/** What a write costs on the wire: up once, and nothing of it comes back but that the service has it. */
import { bytesToHex } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished } from 'vitest'
import { admitAs } from './datalog-authority.js'
import { said } from './entries.fixture.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from './log-service.js'
import { createLog, createLogIdentity, groupEpoch, LogSession, type LogPrincipalIdentity } from './log-session.js'
import type { WholeKey } from './log-keys.js'
import { decodeLogValue, encodeLogValue } from './log-wire.js'

const GROUP = 'c5'.repeat(32), KEY = new Uint8Array(32).fill(5)

/** The bytes of a pull's answer but for what a domain's signers say of it, and their keys: that comes with their next word, whoever wrote. */
const withoutSigners = ({ down, answer }: { readonly down: number; readonly answer: unknown }) => {
  const { votes, keys } = (answer as { result: { votes: unknown; keys: unknown } }).result
  return down - encodeLogValue(votes).length - encodeLogValue(keys).length
}

async function page() {
  const clock = { t: Date.now() }, now = () => clock.t
  const host = openLogServiceHost({ origins: ['https://service.test'], identity: createLogIdentity(), store: new MemoryBytesStore(), now }), serve = createLogServiceHandler(host)
  const owner = createLogIdentity(), genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, initialGroups: [groupEpoch(GROUP, KEY)],
    domains: [{ domain: 'open', isDefaultDomain: true, topics: ['a'] }, { domain: 'team', topics: ['b'], privacy: { content: { group: GROUP } } }],
  })
  const open = async (identity: LogPrincipalIdentity) => {
    const calls: { method: string; asked: unknown; up: number; down: number; answer: unknown }[] = []
    const api = connectLogService('https://service.test/log', { signals: false, fetch: async (url, init) => {
      const request = new Request(url, init), up = new Uint8Array(await request.clone().arrayBuffer())
      const response = (await serve(request))!, bytes = new Uint8Array(await response.clone().arrayBuffer())
      calls.push({ method: new URL(url).pathname.split('/').at(-1)!, asked: up.length === 0 ? null : decodeLogValue(up), up: up.length, down: bytes.length, answer: decodeLogValue(bytes) })
      return response
    } })
    const session = new LogSession({ logId: genesis.logId, identity, host: api, genesis, domains: genesis.domains, now })
    onTestFinished(() => session.close())
    session.setGroupKey(GROUP, 1, KEY)
    await session.bootFromHost(); await session.syncWithHost()
    calls.length = 0
    return { session, calls }
  }
  return { clock, owner, open, now }
}

it.each(['open', 'team'])('a write goes up once and the writer gets a receipt, another device of theirs gets it whole: %s', async domain => {
  const p = await page(), writer = await p.open(p.owner), second = await p.open(p.owner)
  p.clock.t += 10
  const { factId } = await writer.session.authorCommand({ domain, topic: domain === 'open' ? 'a' : 'b', command: 'add', input: { text: 'x'.repeat(2_000) } })
  await writer.session.syncWithHost()
  const size = writer.session.heldEntries(domain)![0]!.entry.length, sent = writer.calls.filter(c => c.method === 'submitEntries' && (c.asked as [string, { domain: string }])[1].domain === domain), pulled = writer.calls.filter(c => c.method === 'pullAfter')
  expect(size).toBeGreaterThan(5_000)
  // Up: the entry's bytes, its author's key since it is their first, and little else (`keys-beside.test.ts`)
  expect(sent).toHaveLength(1)
  expect(sent[0]!.up).toBeLessThan(size + 1_952 + 300)
  expect(sent[0]!.down).toBeLessThan(250)
  // Down: a pull a domain, none with the entry in it
  expect(pulled).toHaveLength(3)
  for (const c of pulled) expect(withoutSigners(c)).toBeLessThan(700)
  expect(pulled.flatMap(c => (c.answer as { result: { entries: { copy: string; entry?: Uint8Array }[] } }).result.entries)).toEqual([expect.not.objectContaining({ entry: expect.anything() })])
  expect(writer.session.pendingCount).toBe(0)
  expect(writer.session.knownFact(domain, factId)).toBeDefined()
  // The next one asks for nothing special any more
  writer.calls.length = 0
  await writer.session.syncWithHost()
  expect(writer.calls.reduce((n, c) => n + c.down, 0)).toBeLessThan(1_500)

  await second.session.syncWithHost()
  const got = second.calls.filter(c => c.method === 'pullAfter')
  expect(got.reduce((n, c) => n + c.down, 0)).toBeGreaterThan(size)
  expect(got.reduce((n, c) => n + withoutSigners(c), 0)).toBeLessThan(size + 1_800)
  // Their first entry brings their key along, and no later one does
  const theirKey = () => second.calls.filter(c => c.method === 'pullAfter').flatMap(c => (c.answer as { result: { keys: WholeKey[] } }).result.keys).filter(([, key]) => bytesToHex(key) === p.owner.publicKeyHex)
  expect(theirKey()).toHaveLength(1)
  expect(second.session.knownFact(domain, factId)).toEqual(writer.session.knownFact(domain, factId))
  p.clock.t += 10
  await writer.session.authorCommand({ domain, topic: domain === 'open' ? 'a' : 'b', command: 'add', input: 1 })
  await writer.session.syncWithHost()
  second.calls.length = 0
  await second.session.syncWithHost()
  expect([second.session.heldEntries(domain)!.length, theirKey()]).toEqual([2, []])
})

it('a change of the authority comes back with the answer, without its bytes, and counts for its writer at once', async () => {
  const p = await page(), writer = await p.open(p.owner), member = createLogIdentity()
  p.clock.t += 10
  expect((await writer.session.submitAuthority([...admitAs(member.publicKeyHex, 'writer')])).ok).toBe(true)
  const [submitted, ...rest] = writer.calls
  expect(submitted!.method).toBe('submitAuthorityEntry')
  expect(withoutSigners({ down: submitted!.down, answer: { result: (submitted!.answer as { result: { authorityPage: object } }).result.authorityPage } })).toBeLessThan(1_200)
  expect(rest.filter(c => c.method === 'pullAfter')).toEqual([])
  expect(writer.session.authority!.latest().registers.devices.has(member.id)).toBe(true)
})

it('nobody can make the service leave out more than it was asked for', async () => {
  const p = await page(), writer = await p.open(p.owner)
  p.clock.t += 10
  await writer.session.authorCommand({ domain: 'open', topic: 'a', command: 'add', input: 1 })
  await writer.session.syncWithHost()
  const host = writer.session.host!, logId = writer.session.logId
  for (const have of ['x', ['x'], [1], Array.from({ length: 129 }, (_, i) => i.toString(16).padStart(64, '0'))]) await expect(host.pullAfter(logId, 'open', '', { have: have as string[] })).rejects.toThrow('PULL_HAVE_INVALID')
  const page1 = await host.pullAfter(logId, 'open', '', { have: ['0'.repeat(64)] })
  expect(said(page1.entries[0]!.entry!).commands).toHaveLength(1)
})
