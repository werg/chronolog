import { principalIdSync, bytesToHex, hexToBytes, KEY_SCHEME, perfCounters } from '@chronolog/canonical'
import { decodeAnyEntry, encodeEntry, encodeSentEntry, entryContents, entryCopy, entryId, entryRoot, sealEntries, withoutSeal, type EntryHead, type EntryPart } from '@chronolog/kernel'
import { clearMLDSA65Memo } from '@chronolog/protocol/primitives'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { describe, expect, it, onTestFinished } from 'vitest'
import { entryRow, sealFor, votedOn, votesDomain, votesRecord } from './entry-log.js'
import type { GivenEntry } from './log-session-types.js'
import { notaryPolicy } from './log-anchors.js'
import { AUTHORITY_DOMAIN, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, reconcilePeerSessions, type LogPrincipalIdentity, type LogServiceApi } from './index.js'

const T0 = 1_000_000, GROUP = 'ab'.repeat(32)
const given = (entry: Uint8Array, by: LogPrincipalIdentity): GivenEntry => ({ entry, keys: [[KEY_SCHEME, by.publicKey]] })
const said = (text: string): EntryPart[] => [['request', text]]

/**
 * A log with a public domain `app` and a private one `team`; `a` made it. A notary that is away closes it, so no session
 * votes by itself; `a`, and `b` where `both`, are on the list `roots` and so may.
 */
async function log({ both = false } = {}) {
  const a = createLogIdentity(), b = createLogIdentity(), clock = { t: T0 }, now = () => clock.t, key = generateEpochKey()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, {
    creator: a, createdAtMs: T0, finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 1_000, intervalMs: 0 }),
    signers: { roots: { keys: [a.id, ...both ? [b.id] : []], quorum: 'any' } },
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }, { domain: 'team', topics: ['p'], privacy: { content: { group: GROUP } } }],
    initialGroups: [groupEpoch(GROUP, key)],
  })
  const calls: string[] = []
  const counted = new Proxy(host, { get: (target, name) => { const value: unknown = Reflect.get(target, name, target); return typeof value !== 'function' ? value : (...args: unknown[]) => { calls.push(String(name)); return (value as (...a: unknown[]) => unknown).apply(target, args) } } }) as unknown as LogServiceApi
  const open = async (identity: LogPrincipalIdentity, options: { readonly host?: LogServiceApi | null; readonly key?: boolean; readonly store?: BytesStore } = {}) => {
    const session = new LogSession({ logId: genesis.logId, identity, genesis, domains: genesis.domains, now, ...(options.host === null ? {} : { host: options.host ?? counted }), ...(options.store === undefined ? {} : { store: options.store }) })
    onTestFinished(() => session.close())
    if (options.key !== false) session.setGroupKey(GROUP, key)
    if (options.host !== null) { await session.bootFromHost(); await session.syncWithHost() }
    return session
  }
  const admit = async (who: LogPrincipalIdentity, role: string) => { clock.t += 5; await admitPrincipal(host, genesis.logId, { admitter: a, principalHex: who.publicKeyHex, role }) }
  /** A vote on `domain`, sealed with a key where one is given. */
  const vote = async (who: LogPrincipalIdentity, domain: string, text: string, sealed?: Uint8Array, after?: string) => {
    const head: EntryHead = { log: hexToBytes(genesis.logId), domain: votesDomain(domain), by: principalIdSync(who.publicKey), at: clock.t }
    const seed = crypto.getRandomValues(new Uint8Array(32)), parts: EntryPart[] = [...said(text), ...after === undefined ? [] : [['after', hexToBytes(after)] as const]], root = entryRoot(seed, parts), id = entryId(head, root)
    const sealing = sealed === undefined ? null : await sealFor(GROUP, sealed, entryContents(seed, parts), id)
    const [seal] = sealEntries([entryCopy(id, sealing)], who.signingSeed)
    return { id: bytesToHex(id), bytes: sealing === null ? encodeEntry({ head, seed, parts, seal: seal! }) : encodeSentEntry({ head, root, content: null, sealing, seal: seal! }) }
  }
  const texts = (session: LogSession, domain: string) => session.votesOn(domain).map(v => v.parts[0]![1]).sort()
  /** What the service holds of the votes on `app`. */
  const atService = async (domain = 'app') => (await host.pullAfter(genesis.logId, domain, '', { votesAfter: '' }).then(p => p.votes, () => []))
  return { a, b, key, clock, host, genesis, calls, open, admit, vote, texts, atService }
}

describe('votes as entries in a page log', () => {
  it('names a domain of votes and takes the name apart again', () => {
    expect(votedOn(votesDomain('app'))).toBe('app')
    expect(votedOn('app')).toBeNull()
    expect(votedOn(votesDomain(votesDomain('app')))).toBeNull()
  })

  it('goes from one device over the service to another, and is there after both open again', async () => {
    const l = await log({ both: true }), store = new MemoryBytesStore(), otherStore = new MemoryBytesStore()
    await l.admit(l.b, 'admin')
    const a = await l.open(l.a, { store }), b = await l.open(l.b, { store: otherStore })
    const heard: string[] = []
    b.onVotes((domain, votes) => { heard.push(`${domain} ${votes.map(v => String(v.parts[0]![1])).join()}`) })
    for (const domain of ['app', AUTHORITY_DOMAIN]) await a.giveVote(domain, (await l.vote(l.a, domain, `on ${domain}`)).bytes)
    await a.syncWithHost()
    await b.syncWithHost()
    expect(heard.sort()).toEqual(['app on app', 'authority on authority'])
    await b.giveVote('app', (await l.vote(l.b, 'app', 'by b')).bytes)
    await b.syncWithHost()
    await a.syncWithHost()
    expect(l.texts(a, 'app')).toEqual(['by b', 'on app'])
    await a.close()
    await b.close()
    // Without the service: from the store alone
    for (const [who, kept] of [[l.a, store], [l.b, otherStore]] as const) {
      const again = await LogSession.open({ logId: l.genesis.logId, identity: who, store: kept, domains: l.genesis.domains, now: () => l.clock.t })
      onTestFinished(() => again.close())
      expect(l.texts(again, 'app')).toEqual(['by b', 'on app'])
      expect(l.texts(again, AUTHORITY_DOMAIN)).toEqual(['on authority'])
    }
  })

  /** `count` votes on `app`, each naming the one before it. */
  const chain = async (l: Awaited<ReturnType<typeof log>>, count: number) => {
    const votes: { readonly id: string; readonly bytes: Uint8Array }[] = []
    for (let i = 0; i < count; i++) { l.clock.t += 5; votes.push(await l.vote(l.a, 'app', `v${i}`, undefined, votes.at(-1)?.id)) }
    return votes
  }
  const signed = (rows: readonly { readonly entry?: Uint8Array }[]) => rows.map(({ entry }) => decodeAnyEntry(entry!).seal !== null)
  const checks = () => perfCounters()['mldsa65.verify:chronolog/entries/v2'] ?? 0

  it('go out with one signature for a chain, and a device checks one', async () => {
    const l = await log(), votes = await chain(l, 5), items = votes.map(({ bytes }) => given(bytes, l.a))
    expect((await l.host.submitEntries(l.genesis.logId, { domain: votesDomain('app'), items })).every(r => r.ok)).toBe(true)
    expect(signed(await l.atService())).toEqual([false, false, false, false, true])
    clearMLDSA65Memo()
    const before = checks(), store = new MemoryBytesStore(), a = await l.open(l.a, { store })
    expect(l.texts(a, 'app')).toEqual(['v0', 'v1', 'v2', 'v3', 'v4'])
    // This one, and the genesis' own of the authority if it has any
    expect(checks() - before).toBeLessThanOrEqual(2)
    await a.close()
    const again = await LogSession.open({ logId: l.genesis.logId, identity: l.a, store, domains: l.genesis.domains, now: () => l.clock.t })
    onTestFinished(() => again.close())
    expect(l.texts(again, 'app')).toHaveLength(5)
    // Over a link, to somebody who has none of them
    const last = await l.open(l.a, { host: null })
    await last.ingestPeerVotes('app', again.peerVotes('app', again.peerVoteItems('app').map(i => i.id)), { keys: items[0]!.keys })
    expect(l.texts(last, 'app')).toHaveLength(5)
  })

  it('wait for the one that stands for them, in whatever order they come', async () => {
    const l = await log(), votes = await chain(l, 3), [first, second, third] = votes.map(v => v.bytes), keys = given(third!, l.a).keys
    const forged = third!.slice()
    forged[forged.length - 10]! ^= 1
    const a = await l.open(l.a, { host: null }), take = (...some: Uint8Array[]) => a.ingestPeerVotes('app', some, { keys })
    await take(withoutSeal(second!))
    await take(withoutSeal(first!))
    expect(await take(forged)).toMatchObject({ rejected: 1 })
    expect(l.texts(a, 'app')).toEqual([])
    await take(third!)
    expect(l.texts(a, 'app')).toEqual(['v0', 'v1', 'v2'])
    // One who has the signature gives it: it is kept from then on, a wrong one never
    const wrong = first!.slice(), kept = () => signed([{ entry: a.peerVotes('app', [a.votesOn('app').find(v => v.id === votes[0]!.id)!.copy])[0]! }])
    wrong[wrong.length - 10]! ^= 1
    await take(wrong)
    expect(kept()).toEqual([false])
    await take(first!)
    expect(kept()).toEqual([true])
  })

  it('is given whole to who asks for one by name', async () => {
    const l = await log(), votes = await chain(l, 3)
    await l.host.submitEntries(l.genesis.logId, { domain: votesDomain('app'), items: votes.map(({ bytes }) => given(bytes, l.a)) })
    const { entries } = await l.host.entriesNamed(l.genesis.logId, votesDomain('app'), [votes[0]!.id])
    expect(entries.map(e => e.entry)).toEqual([votes[0]!.bytes])
  })

  it('counts for nobody where it was changed or left out, and who needs that very one sees that nobody signed it', async () => {
    const l = await log(), votes = await chain(l, 3), a = await l.open(l.a, { host: null }), keys = given(votes[0]!.bytes, l.a).keys
    // Another in the place of the second, which says something else at the same time: the third doesn't name it
    l.clock.t -= 5
    const other = await l.vote(l.a, 'app', 'made up', undefined, votes[0]!.id)
    l.clock.t += 5
    await a.ingestPeerVotes('app', [withoutSeal(votes[0]!.bytes), withoutSeal(other.bytes), votes[2]!.bytes], { keys })
    expect(l.texts(a, 'app')).toEqual(['v2'])
    await a.ingestPeerVotes('app', [withoutSeal(votes[1]!.bytes)], { keys })
    expect(l.texts(a, 'app')).toEqual(['v0', 'v1', 'v2'])
    // A service that was only given it bare says so, until somebody brings the signature
    const submit = (...some: Uint8Array[]) => l.host.submitEntries(l.genesis.logId, { domain: votesDomain('app'), items: some.map(bytes => given(bytes, l.a)) })
    const named = async () => (await l.host.entriesNamed(l.genesis.logId, votesDomain('app'), [votes[1]!.id])).entries.map(({ entry }) => entry)
    await submit(votes[2]!.bytes, withoutSeal(votes[1]!.bytes))
    expect(await named()).toEqual([withoutSeal(votes[1]!.bytes)])
    await submit(votes[1]!.bytes)
    expect(await named()).toEqual([votes[1]!.bytes])
  })

  it('is taken by a service without its signature only where one stands for it', async () => {
    const l = await log(), votes = await chain(l, 4), submit = (...some: Uint8Array[]) => l.host.submitEntries(l.genesis.logId, { domain: votesDomain('app'), items: some.map(bytes => given(bytes, l.a)) })
    expect((await submit(withoutSeal(votes[2]!.bytes))).map(r => r.ok ? 'ok' : r.code)).toEqual(['INVALID_SIGNATURE'])
    // The newest first: each has the one after it there
    expect((await submit(votes[3]!.bytes, withoutSeal(votes[2]!.bytes), withoutSeal(votes[1]!.bytes))).map(r => r.ok)).toEqual([true, true, true])
    expect((await submit(withoutSeal(votes[0]!.bytes))).map(r => r.ok)).toEqual([true])
    // Somebody else's vote stands for nobody's
    const other = await l.vote(l.b, 'app', 'by b')
    l.clock.t += 5
    await submit((await l.vote(l.a, 'app', 'names it', undefined, other.id)).bytes)
    expect((await l.host.submitEntries(l.genesis.logId, { domain: votesDomain('app'), items: [given(withoutSeal(other.bytes), l.b)] })).map(r => r.ok)).toEqual([false])
  })

  it('takes the same one again, and drops one for good', async () => {
    const l = await log(), store = new MemoryBytesStore(), a = await l.open(l.a, { store }), [one, two] = [await l.vote(l.a, 'app', 'one'), await l.vote(l.a, 'app', 'two')]
    for (const { bytes } of [one, two, two]) await a.giveVote('app', bytes)
    await a.syncWithHost()
    expect(l.texts(a, 'app')).toEqual(['one', 'two'])
    a.forgetVotes('app', a.votesOn('app').filter(v => v.id === one.id).map(v => v.copy))
    expect([l.texts(a, 'app'), a.peerVoteItems('app').length]).toEqual([['two'], 1])
    await a.close()
    const again = await LogSession.open({ logId: l.genesis.logId, identity: l.a, store, domains: l.genesis.domains, now: () => l.clock.t })
    onTestFinished(() => again.close())
    expect(l.texts(again, 'app')).toEqual(['two'])
  })

  it('costs a new device no request of its own', async () => {
    const l = await log(), a = await l.open(l.a)
    const requests = async () => { l.calls.length = 0; await l.open(l.a); return l.calls.slice().sort() }
    const before = await requests()
    await a.giveVote('app', (await l.vote(l.a, 'app', 'one')).bytes)
    await a.syncWithHost()
    expect(await l.atService()).toHaveLength(1)
    expect(await requests()).toEqual(before)
    expect(before).not.toContain('submitEntries')
    const late = await l.open(l.a)
    expect(l.texts(late, 'app')).toEqual(['one'])
  })

  it('goes over a link, sealed as it was, also through a device that has no key', async () => {
    const l = await log(), c = createLogIdentity()
    await l.admit(l.b, 'admin')
    await l.admit(c, 'admin')
    const [a, b, last] = [await l.open(l.a, { store: new MemoryBytesStore() }), await l.open(l.b, { key: false }), await l.open(c)]
    for (const s of [a, b, last]) s.setOnline(false)
    const team = await l.vote(l.a, 'team', 'secret', l.key)
    await a.giveVote('team', team.bytes)
    await a.giveVote('app', (await l.vote(l.a, 'app', 'open')).bytes)
    const { b: stats } = await reconcilePeerSessions(a, b)
    expect(stats.rejected).toBe(0)
    expect(l.texts(b, 'app')).toEqual(['open'])
    // It reads no private domain, so it gets nothing of one
    expect(b.peerVoteItems('team')).toEqual([])
    await b.ingestPeerVotes('team', [team.bytes])
    expect([b.peerVoteItems('team').length, l.texts(b, 'team')]).toEqual([1, []])
    await last.ingestPeerVotes('team', b.peerVotes('team', b.peerVoteItems('team').map(i => i.id)))
    expect(l.texts(last, 'team')).toEqual(['secret'])
    // Its key comes: what waited is read, and given out once
    const heard: unknown[] = []
    b.onVotes((domain, votes) => { heard.push([domain, votes.map(v => v.id)]) })
    b.setGroupKey(GROUP, l.key)
    await expect.poll(() => heard).toEqual([['team', [team.id]]])
    expect(l.texts(b, 'team')).toEqual(['secret'])
  })

  it('takes nothing with a wrong signature, or from another log or domain', async () => {
    const l = await log(), a = await l.open(l.a)
    const good = await l.vote(l.a, 'app', 'good'), forged = good.bytes.slice()
    forged[forged.length - 10]! ^= 1
    const wrong = [forged, new Uint8Array([1, 2, 3]), (await l.vote(l.a, 'team', 'elsewhere', l.key)).bytes]
    expect(await a.ingestPeerVotes('app', [...wrong, good.bytes])).toMatchObject({ rejected: 3, added: [expect.any(String)] })
    const own = (await l.vote(l.a, 'app', 'never signed')).bytes
    own[own.length - 10]! ^= 1
    await expect(a.giveVote('app', own)).rejects.toThrow('ENTRY_NOT_TAKEN')
    const results = await l.host.submitEntries(l.genesis.logId, { domain: votesDomain('app'), items: [
      given(forged, l.a), given(good.bytes, l.b), given((await l.vote(l.b, 'app', 'no signer')).bytes, l.b), given(good.bytes, l.a), given(good.bytes, l.a),
    ] })
    // A key beside it that isn't its author's is no help and no harm: the service has the right one
    expect(results.map(r => r.ok ? 'ok' : r.code)).toEqual(['INVALID_SIGNATURE', 'ok', 'UNAUTHORIZED', 'ok', 'ok'])
    expect(await l.atService()).toHaveLength(1)
  })

  it('takes an open vote on a private domain, for a voter who cannot read it, and nothing else open there', async () => {
    const l = await log(), a = await l.open(l.a), [team] = l.genesis.domains.filter(d => d.domain === 'team'), { logId } = l.genesis
    const open = (domain: string) => {
      const head: EntryHead = { log: hexToBytes(logId), domain, by: principalIdSync(l.a.publicKey), at: l.clock.t }, seed = crypto.getRandomValues(new Uint8Array(32)), parts = said('in the open')
      const [seal] = sealEntries([entryCopy(entryId(head, entryRoot(seed, parts)), null)], l.a.signingSeed)
      return encodeEntry({ head, seed, parts, seal: seal! })
    }
    expect(await a.ingestPeerVotes('team', [open(votesDomain('team'))])).toMatchObject({ rejected: 0, added: [expect.any(String)] })
    // It is the domain of votes that allows it, not the missing seal
    expect(await a.ingestPeerVotes('team', [open('team')])).toMatchObject({ rejected: 1, added: [] })
    expect(() => entryRow(logId, team!, open('team'))).toThrow('ENTRY_GROUP')
    expect(() => entryRow(logId, votesRecord(team!), open(votesDomain('team')))).not.toThrow()
    expect(await l.host.submitEntries(logId, { domain: 'team', items: [given(open('team'), l.a)] }).then(all => all.some(one => one.ok), () => false)).toBe(false)
  })

  it('waits for the author to be known, also after a start, and counts then', async () => {
    const l = await log({ both: true }), store = new MemoryBytesStore(), a = await l.open(l.a, { store })
    a.setOnline(false)
    await l.admit(l.b, 'admin')
    const vote = await l.vote(l.b, 'app', 'early')
    // A digest leaves the signature out: one with a false signature came first
    const forged = vote.bytes.slice()
    forged[forged.length - 10]! ^= 1
    expect(await a.ingestPeerVotes('app', [forged])).toMatchObject({ accepted: [], added: [], rejected: 0 })
    expect(l.texts(a, 'app')).toEqual([])
    await a.close()
    const again = await LogSession.open({ logId: l.genesis.logId, identity: l.a, host: l.host, store, domains: l.genesis.domains, now: () => l.clock.t })
    onTestFinished(() => again.close())
    expect(l.texts(again, 'app')).toEqual([])
    expect((await l.host.submitEntries(l.genesis.logId, { domain: votesDomain('app'), items: [given(vote.bytes, l.b)] }))[0]!.ok).toBe(true)
    await again.syncWithHost()
    expect(l.texts(again, 'app')).toEqual(['early'])
  })

  it('sends what the service did not get with a later sync, also after a start', async () => {
    const l = await log(), store = new MemoryBytesStore(), a = await l.open(l.a, { store })
    a.setOnline(false)
    await a.giveVote('app', (await l.vote(l.a, 'app', 'offline')).bytes)
    await a.close()
    expect(await l.atService()).toHaveLength(0)
    const again = await LogSession.open({ logId: l.genesis.logId, identity: l.a, host: l.host, store, domains: l.genesis.domains, now: () => l.clock.t })
    onTestFinished(() => again.close())
    await again.syncWithHost()
    expect(await l.atService()).toHaveLength(1)
  })

  it('sends votes of several domains in one request, and by domain where one of them is refused', async () => {
    const l = await log(), a = await l.open(l.a, { store: new MemoryBytesStore() }), next = generateEpochKey()
    const sent = async (give: () => Promise<void>) => {
      a.setOnline(false)
      await give()
      a.setOnline(true)
      l.calls.length = 0
      await a.syncWithHost()
      return l.calls.filter(c => c.startsWith('submit'))
    }
    expect(await sent(async () => {
      for (const domain of ['app', AUTHORITY_DOMAIN]) await a.giveVote(domain, (await l.vote(l.a, domain, `on ${domain}`)).bytes)
      await a.giveVote('team', (await l.vote(l.a, 'team', 'one', l.key)).bytes)
    })).toEqual(['submitTogether'])
    expect([await l.atService(), await l.atService(AUTHORITY_DOMAIN)].map(v => v.length)).toEqual([1, 1])
    l.clock.t += 5
    expect((await a.submitAuthority([{ relation: 'group_epoch', ...groupEpoch(GROUP, next) }])).ok).toBe(true)
    a.setGroupKey(GROUP, next)
    expect(await sent(async () => {
      await a.giveVote('team', (await l.vote(l.a, 'team', 'late', l.key)).bytes)
      await a.giveVote('app', (await l.vote(l.a, 'app', 'two')).bytes)
    })).toEqual(['submitTogether', 'submitEntries', 'submitEntries'])
    expect(await l.atService()).toHaveLength(2)
  })

  it('seals a vote again when its epoch is over: another copy of the same vote', async () => {
    const l = await log(), a = await l.open(l.a, { store: new MemoryBytesStore() }), next = generateEpochKey()
    a.setOnline(false)
    const vote = await l.vote(l.a, 'team', 'kept', l.key)
    await a.giveVote('team', vote.bytes)
    const [before] = a.votesOn('team')
    a.setOnline(true)
    l.clock.t += 5
    expect((await a.submitAuthority([{ relation: 'group_epoch', ...groupEpoch(GROUP, next) }])).ok).toBe(true)
    a.setGroupKey(GROUP, next)
    // The first try is refused, the second goes sealed for the new epoch
    await a.syncWithHost()
    await a.syncWithHost()
    const held = a.votesOn('team')
    expect(held.map(v => v.id)).toEqual([vote.id])
    expect(held[0]!.copy).not.toBe(before!.copy)
    const other = await l.open(l.a, { key: false })
    other.setGroupKey(GROUP, next)
    await expect.poll(() => l.texts(other, 'team')).toEqual(['kept'])
  })
})
