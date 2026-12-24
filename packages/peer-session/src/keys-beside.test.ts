/** A signature names its signer by the key's id. The key itself goes along only to somebody who may lack it, and whoever lacks it after all asks. */
import { KEY_SCHEME, bytesToHex, compareBytes, principalIdHexSync, principalIdSync, type PrincipalId } from '@chronolog/canonical'
import { encodeKernelCbor, entryContents, entryPart, entryRoot, keysBeside, readContents, type EntryPart } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, onTestFinished } from 'vitest'
import { epochKeyCommitment } from '@chronolog/crypto'
import { admitAs, AUTHORITY_DOMAIN } from './datalog-authority.js'
import { give, handIn, sealed, written } from './entries.fixture.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from './log-service.js'
import { addGroupPseudonyms, buildLogGenesis, createLog, createLogIdentity, createPseudonym, groupEpoch, LogSession, type DomainLogGenesis, type LogPrincipalIdentity } from './log-session.js'
import { LogStoreKeys } from './log-session-storage.js'
import { decodeLogValue } from './log-wire.js'
import type { WholeKey } from './log-keys.js'
import { said } from './votes.fixture.js'

const GROUP = 'c5'.repeat(32), KEY = new Uint8Array(32).fill(5)
interface Call { readonly method: string; readonly up: number; readonly down: number; readonly asked: unknown; readonly answer: unknown }
type Host = ReturnType<typeof openLogServiceHost>

/** A log with a member, and devices that ask its service over the wire. `sealed`: its domain is private. */
async function page(privately = false) {
  const clock = { t: Date.now() }, now = () => clock.t, store = new MemoryBytesStore(), identity = createLogIdentity()
  const start = () => openLogServiceHost({ origins: ['https://service.test'], identity, store, now })
  const at: { host: Host } = { host: start() }, owner = createLogIdentity(), member = createLogIdentity()
  const genesis = await createLog(at.host, {
    creator: owner, createdAtMs: clock.t, initialAuthority: admitAs(member.id, 'writer'), ...(privately ? { initialGroups: [groupEpoch(GROUP, KEY)] } : {}),
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['a'], ...(privately ? { privacy: { content: { group: GROUP } } } : {}) }],
  })
  const { logId } = genesis
  const open = async (who: LogPrincipalIdentity, own?: MemoryBytesStore) => {
    const calls: Call[] = []
    const api = connectLogService('https://service.test/log', { signals: false, fetch: async (url, init) => {
      const request = new Request(url, init), body = new Uint8Array(await request.clone().arrayBuffer())
      const response = (await createLogServiceHandler(at.host)(request))!, bytes = new Uint8Array(await response.clone().arrayBuffer())
      calls.push({ method: new URL(request.url).pathname.split('/').at(-1)!, up: body.length, down: bytes.length, asked: body.length === 0 ? null : decodeLogValue(body), answer: decodeLogValue(bytes) })
      return response
    } })
    const session = await LogSession.open({ logId, identity: who, host: api, genesis, domains: genesis.domains, now, ...(own === undefined ? {} : { store: own }) })
    onTestFinished(() => session.close())
    if (privately) session.setGroupKey(GROUP, KEY)
    await session.bootFromHost(); await session.syncWithHost()
    return { session, calls, opening: calls.splice(0) }
  }
  const write = async (from: LogSession, text: string) => {
    clock.t += 10
    const { factId } = await from.authorCommand({ domain: 'notes', topic: 'a', command: 'add', input: { text } })
    await from.syncWithHost()
    return factId
  }
  return { clock, now, store, at, start, owner, member, genesis, logId, open, write }
}

const isKey = (value: unknown): value is WholeKey => Array.isArray(value) && value.length === 2 && value[0] === KEY_SCHEME
/** Every whole key in a message, wherever it stands, by its id. */
function keysIn(value: unknown): PrincipalId[] {
  if (isKey(value)) return [principalIdHexSync(value[1])]
  if (value instanceof Uint8Array || typeof value !== 'object' || value === null) return []
  return Object.values(value).flatMap(keysIn)
}
const keysOf = (calls: readonly Call[], way: 'asked' | 'answer', method = /./u) => calls.filter(c => method.test(c.method)).flatMap(c => keysIn(c[way]))
const about = (calls: readonly Call[], method: string) => calls.filter(c => c.method === method)

describe.each([false, true])('whole keys (private: %s)', privately => {
  it('go up with the first thing a device writes and down once to each reader', async () => {
    const p = await page(privately), writer = await p.open(p.member), reader = await p.open(p.owner)
    const rounds: { up: number; keys: PrincipalId[][] }[] = [], theirs = (ids: PrincipalId[]) => ids.filter(id => id === p.member.id)
    for (const text of ['one', 'two', 'three']) {
      writer.calls.length = 0; reader.calls.length = 0
      const id = await p.write(writer.session, text)
      await reader.session.syncWithHost()
      expect(reader.session.knownFact('notes', id)).toBeDefined()
      rounds.push({ up: about(writer.calls, 'submitEntries')[0]!.up, keys: [keysOf(writer.calls, 'asked'), theirs(keysOf(reader.calls, 'answer')), theirs(keysOf(writer.calls, 'answer'))] })
      expect(about(writer.calls, 'submitEntries')).toHaveLength(1)
      expect([...about(writer.calls, 'keys'), ...about(reader.calls, 'keys')]).toEqual([])
    }
    expect(rounds.map(r => r.keys)).toEqual([[[p.member.id], [p.member.id], []], [[], [], []], [[], [], []]])
    // A small write is its signature and little else
    expect(rounds[1]!.up).toBeLessThan(3_309 + 700)
    // Whoever comes later gets each key once, however much was written
    const late = await p.open(p.owner), came = keysOf(late.opening, 'answer')
    expect(late.session.heldEntries('notes')).toHaveLength(3)
    expect(came).toContain(p.member.id)
    expect(new Set(came).size).toBe(came.length)
  })

  it('come again to a service that was put back from an older copy, with the next write', async () => {
    const p = await page(privately), writer = await p.open(p.member)
    await p.write(writer.session, 'one')
    // The copy is from before the member wrote for the first time: neither the entry nor the key is in it
    await p.store.delete(LogStoreKeys.key(p.logId, p.member.id))
    p.at.host = p.start()
    writer.calls.length = 0
    const id = await p.write(writer.session, 'two'), sent = about(writer.calls, 'submitEntries')
    expect(sent.map(c => keysIn(c.asked))).toEqual([[], [p.member.id]])
    expect(JSON.stringify(sent[0]!.answer)).toContain('KEY_NEEDED')
    expect(writer.session.pendingCount).toBe(0)
    writer.calls.length = 0
    await p.write(writer.session, 'three')
    expect(about(writer.calls, 'submitEntries').map(c => keysIn(c.asked))).toEqual([[]])
    const reader = await p.open(p.owner)
    expect(reader.session.knownFact('notes', id)).toBeDefined()
    expect(reader.session.heldEntries('notes')).toHaveLength(3)
  })

  it('are asked for by id where a reader lost a part of its storage', async () => {
    const p = await page(privately), writer = await p.open(p.member), own = new MemoryBytesStore()
    const ids = [await p.write(writer.session, 'one')], before = await p.open(p.owner, own)
    expect(before.session.heldEntries('notes')).toHaveLength(1)
    await before.session.close()
    const lost = (await own.keys('')).filter(k => k.endsWith(`id/${p.member.id}`))
    expect(lost).toHaveLength(1)
    await own.delete(lost[0]!)
    ids.push(await p.write(writer.session, 'two'))
    const again = await p.open(p.owner, own)
    await again.session.syncWithHost()
    expect(ids.map(id => again.session.knownFact('notes', id) !== undefined)).toEqual([true, true])
    expect(again.session.keyOf(p.member.id)).toEqual(p.member.publicKey)
    expect((await own.keys('')).filter(k => k.endsWith(`id/${p.member.id}`))).toEqual(lost)
  })
})

describe('without a key', () => {
  it('a device of a log with no service takes nothing for wrong, and asks the others for it', async () => {
    const p = await page(), told: (readonly PrincipalId[])[] = []
    const alone = (who: LogPrincipalIdentity) => {
      const session = new LogSession({ logId: p.logId, identity: who, genesis: p.genesis, domains: p.genesis.domains, now: p.now })
      onTestFinished(() => session.close())
      return session
    }
    const a = alone(p.member), b = alone(p.owner)
    b.askForKeys(ids => { told.push(ids) })
    p.clock.t += 10
    const { factId } = await a.authorCommand({ domain: 'notes', topic: 'a', command: 'add', input: 1 }), { entry } = a.heldEntries('notes')![0]!
    expect(await b.ingestPeerEntries('notes', [entry])).toMatchObject({ rejected: 0 })
    expect(told).toEqual([[p.member.id]])
    // It has it and doesn't read it: nothing that counts entries, and no vote, goes by it yet
    expect(b.knownFact('notes', factId)).toBeUndefined()
    // Somebody else's key, a key under another's id, and then theirs
    b.takeKeys([[KEY_SCHEME, createLogIdentity().publicKey]])
    await new Promise(resolve => setTimeout(resolve, 5))
    expect(b.knownFact('notes', factId)).toBeUndefined()
    b.takeKeys([[KEY_SCHEME, p.member.publicKey]])
    await expect.poll(() => b.knownFact('notes', factId)).toBeDefined()
  })

  it('a voter names no entry whose signer it can\'t check, goes on with the others, and takes it up when the key comes', async () => {
    const clock = { t: 1_000_000 }, owner = createLogIdentity(), late = createLogIdentity(), known = createLogIdentity(), policy = { signers: { roles: ['owner'] }, slackMs: 200, intervalMs: 0 } as const
    const { genesis, entries } = buildLogGenesis({
      creator: owner, createdAtMs: clock.t, finality: policy, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['a'], finality: policy }],
      initialAuthority: [...admitAs(late.id, 'writer'), ...admitAs(known.id, 'writer')],
    })
    const voter = new LogSession({ logId: genesis.logId, identity: owner, genesis, domains: genesis.domains, now: () => clock.t })
    onTestFinished(() => voter.close())
    await give(voter, AUTHORITY_DOMAIN, entries)
    clock.t += 10
    const by = (who: LogPrincipalIdentity) => written(who, { logId: genesis.logId, domain: 'notes', at: clock.t, commands: [{ topic: 'a', command: 'add', input: 1 }] })
    const [mine, theirs] = [by(known), by(late)], listed = () => voter.votesOn('notes').flatMap(v => said(v).list.map(l => bytesToHex(l.copy))).sort()
    await give(voter, 'notes', [mine])
    expect(await voter.ingestPeerEntries('notes', [theirs.entry])).toMatchObject({ rejected: 0 })
    clock.t += 10
    await voter.publishVotes()
    expect(listed()).toEqual([mine.said.id])
    voter.takeKeys([[KEY_SCHEME, late.publicKey]])
    await expect.poll(() => voter.knownFact('notes', theirs.said.id)).toBeDefined()
    for (let i = 0; i < 4; i++) { clock.t += 60; await voter.publishVotes() }
    expect(listed()).toEqual([mine.said.id, theirs.said.id].sort())
  })

  it('the service tells a stranger nothing of whose key it has', async () => {
    const p = await page(true), writer = await p.open(p.member), stranger = createLogIdentity(), nobody = createLogIdentity()
    await p.write(writer.session, 'one')
    const seal = { group: GROUP, key: KEY }
    // By a member whose key is there, by one who never showed theirs, by somebody unknown: each badly signed, and each without a key
    const answers = await Promise.all([p.member, p.owner, nobody].map(async as => {
      const { entry } = await sealed(written(as, { logId: p.logId, domain: 'notes', at: p.clock.t, commands: [{ topic: 'a', command: 'add', input: 1 }] }), stranger, seal)
      return [await handIn(p.at.host.service, p.logId, { domain: 'notes', entry, keys: [] }), await handIn(p.at.host.service, p.logId, { domain: 'nowhere', entry, keys: [] })]
    }))
    expect(answers[0]).toMatchObject([{ ok: false, code: 'KEY_NEEDED' }, { ok: false }])
    expect(answers[1]).toEqual(answers[0])
    expect(answers[2]).toEqual(answers[0])
    // And who asks for a key has to be somebody who reads who is on the log
    await expect(p.at.host.service.keys(p.logId, [p.member.id])).rejects.toThrow()
  })
})

it('of who signed inside a sealed entry the key lies under the seal: a reader asks nobody, and who carries the entry learns nothing', async () => {
  const clock = { t: Date.now() }, now = () => clock.t, owner = createLogIdentity(), member = createLogIdentity(), [ours, theirs] = [createPseudonym(), createPseudonym()]
  const policy = { signers: { roles: ['owner'] }, slackMs: 200, intervalMs: 0 } as const
  const { genesis, entries } = buildLogGenesis({
    creator: owner, createdAtMs: clock.t, finality: policy, initialAuthority: admitAs(member.id, 'writer'), initialGroups: [groupEpoch(GROUP, KEY, [ours.publicKey, theirs.publicKey])],
    domains: [{ domain: 'hidden', isDefaultDomain: true, topics: ['a'], finality: policy, privacy: { content: { group: GROUP }, authorTime: 'sealed', author: 'pseudonym' } }],
  }), { logId } = genesis, store = new MemoryBytesStore()
  const open = async (keys = true, own?: MemoryBytesStore) => {
    const session = await LogSession.open({ logId, identity: owner, genesis, domains: genesis.domains, now, ...(own === undefined ? {} : { store: own }) }), told: (readonly PrincipalId[])[] = []
    onTestFinished(() => session.close())
    if (keys) session.setGroupKey(GROUP, KEY)
    session.askForKeys(ids => { told.push(ids) })
    await give(session, AUTHORITY_DOMAIN, entries)
    return { session, told }
  }
  clock.t += 10
  const own = written(member, { logId, domain: 'hidden', at: clock.t, commands: [{ topic: 'a', command: 'add', input: 1 }] }), seal = { group: GROUP, epoch: 1, key: KEY, hidden: theirs.seed }
  const [bare, whole] = [await sealed(own, member, { ...seal, inside: [] }), await sealed(own, member, seal)]

  // Without it the copy is none, for everybody alike, also for who knows the key: nobody waits for one that may not exist
  const without = await open()
  without.session.passKeys([[KEY_SCHEME, member.publicKey]])
  expect(await give(without.session, 'hidden', [bare])).toMatchObject({ rejected: 1 })
  expect([without.session.knownFact('hidden', own.said.id), without.told]).toEqual([undefined, []])

  const reader = await open(true, store)
  expect(await give(reader.session, 'hidden', [whole])).toMatchObject({ rejected: 0 })
  expect(reader.session.knownFact('hidden', own.said.id)).toBeDefined()
  expect(reader.told).toEqual([])
  // It can now show it to others, and knows it again after a restart
  expect(reader.session.keyOf(member.id)).toEqual(member.publicKey)
  await reader.session.close()
  const again = await open(true, store)
  expect(again.session.knownFact('hidden', own.said.id)).toBeDefined()
  expect([again.session.keyOf(member.id), again.told]).toEqual([member.publicKey, []])

  // Who has no key of the group sees nobody's name but the pseudonym's
  const carrier = await open(false)
  await give(carrier.session, 'hidden', [whole])
  expect([carrier.session.keyOf(member.id), carrier.told]).toEqual([null, []])

  // The key comes later: then the same
  carrier.session.setGroupKey(GROUP, KEY)
  await expect.poll(() => carrier.session.knownFact('hidden', own.said.id)).toBeDefined()
  expect([carrier.session.keyOf(member.id), carrier.told]).toEqual([member.publicKey, []])
})

it('an entry takes under its seal the keys of all who signed in it, and no others', () => {
  const [author, along, signer, absent, stranger] = Array.from({ length: 5 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
  const wholeOf = ({ publicKey }: LogPrincipalIdentity) => [KEY_SCHEME, publicKey] as const, inOrder = (...keys: readonly LogPrincipalIdentity[]) => keys.map(wholeOf).sort((a, b) => compareBytes(a[1], b[1]))
  const keyOf = keysBeside([author, along, signer, stranger].map(wholeOf)), seed = new Uint8Array(32).fill(3), idOf = ({ publicKey }: LogPrincipalIdentity) => principalIdSync(publicKey)
  const inner: EntryPart[] = [['request', 'a', null], ['do/0', 'a', 'add', 1], ['with', [idOf(along), idOf(signer)].sort(compareBytes)]]
  const head = { log: new Uint8Array(32).fill(1), domain: 'notes', by: idOf(author), at: 1 }
  const around: EntryPart[] = [entryPart({ head, seed, parts: inner, seal: { signatures: [] } })]
  const read = (parts: readonly EntryPart[], contents: Uint8Array) => readContents({ root: entryRoot(seed, parts), content: null }, contents)
  expect(read(inner, entryContents(seed, inner, keyOf))?.keys).toEqual(inOrder(along, signer))
  // Around a hidden author's stands a pseudonym
  expect(read(around, entryContents(seed, around, keyOf))?.keys).toEqual(inOrder(author, along, signer))
  expect(() => entryContents(seed, [inner[0]!, ['with', [idOf(absent)]]], keyOf)).toThrow('ENTRY_KEY')

  // A copy with one too few, one too many or another one is none
  const with_ = (keys: unknown) => read(around, encodeKernelCbor([seed, around, keys]))
  expect(with_(inOrder(author, along, signer))).not.toBeNull()
  for (const keys of [[], inOrder(author, along), inOrder(author, along, stranger), inOrder(author, along, signer, stranger), inOrder(author, along, signer).reverse(), [wholeOf(author), wholeOf(author), wholeOf(author)], [[KEY_SCHEME, new Uint8Array(3)]], null]) expect(with_(keys)).toBeNull()
  expect(read(around, encodeKernelCbor([seed, around]))).toBeNull()
})

it('the key of a pseudonym is stored like any other, and with nothing of the member behind it', async () => {
  const clock = { t: Date.now() }, now = () => clock.t, store = new MemoryBytesStore(), host = openLogServiceHost({ identity: createLogIdentity(), store, now }).service
  const owner = createLogIdentity(), member = createLogIdentity(), [ours, theirs] = [createPseudonym(), createPseudonym()]
  const genesis: DomainLogGenesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, initialAuthority: admitAs(member.id, 'writer'), initialGroups: [groupEpoch(GROUP, KEY, [ours.publicKey])],
    domains: [{ domain: 'open', isDefaultDomain: true, topics: ['b'], privacy: { content: { group: GROUP } } }, { domain: 'hidden', topics: ['a'], privacy: { content: { group: GROUP }, authorTime: 'sealed', author: 'pseudonym' } }],
  }), { logId } = genesis
  clock.t += 10
  await addGroupPseudonyms(host, logId, { admitter: owner, group: GROUP, epoch: epochKeyCommitment(KEY), pseudonyms: [theirs.publicKey] })
  const seal = { group: GROUP, key: KEY }, by = (domain: string, topic: string) => written(member, { logId, domain, at: clock.t += 10, commands: [{ topic, command: 'add', input: 1 }] })
  expect(await handIn(host, logId, { domain: 'hidden', ...await sealed(by('hidden', 'a'), member, { ...seal, hidden: theirs.seed }) })).toMatchObject({ ok: true })
  expect(await handIn(host, logId, { domain: 'open', ...await sealed(by('open', 'b'), member, seal) })).toMatchObject({ ok: true })
  // No row of the store has something of both. The pseudonyms are hashes in the authority's entries, beside nobody's name
  const id = (key: Uint8Array) => bytesToHex(key), found = { pseudonym: 0, member: 0, both: 0 }
  const names = (key: Uint8Array) => [id(key), principalIdHexSync(key)]
  for (const place of await store.keys('')) {
    const text = place + bytesToHex((await store.get(place))!), hasPseudonym = names(theirs.publicKey).some(name => text.includes(name)), hasMember = names(member.publicKey).some(name => text.includes(name))
    if (hasPseudonym) found.pseudonym++
    if (hasMember) found.member++
    if (hasPseudonym && hasMember) found.both++
  }
  expect(found.pseudonym).toBeGreaterThan(0)
  expect(found.member).toBeGreaterThan(0)
  expect(found.both).toBe(0)
})
