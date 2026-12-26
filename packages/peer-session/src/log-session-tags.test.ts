import { bytesToHex, hexToBytes, NO_STEP, principalIdSync } from '@chronolog/canonical'
import { voteParts } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { wantedNeighbours } from './log-peer-mesh.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'
import { ONE_TAG } from './tag-mail.js'
import { MAX_TAGGED_BYTES, SessionTags, type ConfirmStatus, type ConfirmVote, type PairHalf, type TagLink, type TaggedVote } from './log-session-tags.js'
import { signVote } from './own-votes.js'

const LOG = 'ab'.repeat(32), PAY = 'pay'
const people = (n: number): LogPrincipalIdentity[] => Array.from({ length: n }, (_, i) => createLogIdentity({ signingSeed: new Uint8Array(32).fill(i + 1), wrapSeed: new Uint8Array(64).fill(i + 1) })).sort((a, b) => (a.id < b.id ? -1 : 1))

/** `group` linked as the mesh links them. Whatever is sent arrives, in order, once `settle` runs. */
function mesh(group: readonly LogPrincipalIdentity[], fanout: number, stores = group.map(() => new MemoryBytesStore())) {
  const ids = new Set(group.map(p => p.id)), wrap = new Map(group.map(p => [p.id, bytesToHex(p.wrapPublicKey)])), clock = { t: 1_000 }
  const got = group.map(() => [] as string[]), queue: (() => void | Promise<void>)[] = [], cost = { votes: 0, voteBytes: 0, halves: 0, halfBytes: 0, lasts: 0 }
  const links = group.map((): TagLink[] => []), everybody = { voters: { from: 0, signers: [...ids] }, enough: group.length - 1 }, lasts = new Map<string, string>(), named = group.map(() => [] as string[]), wants: string[] = []
  const all = group.map((identity, i) => new SessionTags({
    logId: LOG, identity, store: stores[i]!, now: () => clock.t, wrapKeyOf: id => wrap.get(id), groups: domain => (domain === PAY ? { open: [everybody], all: [everybody] } : null), tagsFrom: 4, voters: () => ids, last: () => lasts.get(identity.id) ?? null, show: async () => undefined,
    named: async (_domain, copy, by) => { named[i]!.push(`${by.slice(0, 8)}/${copy.slice(0, 8)}`); return false },
    take: async (domain, votes) => { got[i]!.push(...votes.map(entry => `${domain}/${bytesToHex(entry).slice(-16)}`)) }, domains: () => [PAY], vote: () => undefined, bytes: () => undefined, links: () => links[i]!, relay: () => null, here: () => undefined,
  }))
  const ends = new Map<string, ReturnType<typeof link>>()
  /** What `a` says to `b`. */
  const link = (a: number, b: number): { -readonly [K in keyof TagLink]: TagLink[K] } => ({
    peer: group[b]!.id,
    sendTagged: vote => { cost.votes++; cost.voteBytes += vote.entry.length + vote.tags.length; queue.push(() => { all[b]!.receive(ends.get(`${b}/${a}`)!, vote) }) },
    sendPair: half => { cost.halves++; cost.halfBytes += half.box.length + 80; queue.push(() => all[b]!.receiveHalf(ends.get(`${b}/${a}`)!, half)) },
    sendLast: last => { cost.lasts++; queue.push(() => all[b]!.receiveLast(ends.get(`${b}/${a}`)!, last)) },
    sendHere: () => undefined,
    want: (_domain, copies) => { wants.push(...copies.map(copy => `${a}>${b}/${copy.slice(0, 8)}`)) },
  })
  for (const [a, p] of group.entries()) for (const id of wantedNeighbours(p.id, ids, fanout)) { const b = group.findIndex(q => q.id === id), one = link(a, b); ends.set(`${a}/${b}`, one); links[a]!.push(one) }
  const settle = async (): Promise<void> => { while (queue.length > 0) await queue.shift()!() }
  const prepare = async (): Promise<void> => { for (const tags of all) await tags.prepare(ids); await settle() }
  return { all, ends, got, queue, clock, cost, settle, prepare, stores, lasts, named, wants }
}
async function vote(by: LogPrincipalIdentity, at = 1_000, signed = false): Promise<{ readonly copy: Uint8Array; readonly entry: Uint8Array }> {
  const head = { log: hexToBytes(LOG), domain: `votes/${PAY}`, by: principalIdSync(by.publicKey), at }
  return signVote(by, head, [['after', null], ...voteParts({ places: [{ under: NO_STEP, from: 0, topic: 'account/ada', after: new Uint8Array(32), entry: new Uint8Array(32).fill(1) }] })], undefined, signed)
}

describe('votes by tag between devices', () => {
  it.each([[5, 8], [24, 8], [40, 14]])('%i voters with at most %i links: all have keys after one round, and each gets a vote once', async (n, fanout) => {
    const group = people(n), net = mesh(group, fanout)
    expect(net.all[0]!.reaches(PAY)).toEqual([])
    await net.prepare()
    for (const tags of net.all) expect(tags.reaches(PAY).length).toBe(n - 1)
    // Keys are made once
    const { halves } = net.cost
    net.clock.t += 60_000
    await net.prepare()
    expect(net.cost.halves).toBe(halves)
    for (const from of [0, 3]) {
      const before = net.cost.voteBytes, { copy, entry } = await vote(group[from]!)
      net.all[from]!.send(PAY, copy, entry)
      await net.settle()
      expect(net.got.map(g => g.splice(0).length)).toEqual(group.map((_, i) => (i === from ? 0 : 1)))
      if (process.env['GROUP_COST'] !== undefined) console.log(JSON.stringify({ n, bytesEach: (net.cost.voteBytes - before) / n, entry: entry.length, halfBytesEach: net.cost.halfBytes / n }))
    }
  })

  it('are taken only from who votes, with the tag that the two alone can make, and never where they are signed', async () => {
    const group = people(5), [ada, ben, eve] = group as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity], net = mesh(group, 8), sent: TaggedVote[] = []
    await net.prepare()
    /** The tags `by` makes for ben. */
    const tagsBy = async (by: LogPrincipalIdentity, { copy, entry }: Awaited<ReturnType<typeof vote>>) => {
      const one = net.all[group.indexOf(by)]!, end = net.ends.get(`${group.indexOf(by)}/1`)!, send = end.sendTagged
      end.sendTagged = v => { sent.push(v) }
      one.send(PAY, copy, entry)
      end.sendTagged = send
      await net.settle()
      net.got.forEach(g => g.splice(0))
      return sent.pop()!.tags
    }
    // Eve is the one who brings all of it
    const give = async (entry: Uint8Array, tags: Uint8Array) => { net.ends.get('2/1')!.sendTagged({ domain: PAY, entry, tags }); await net.settle(); return net.got[1]!.splice(0).length }
    const adas = await vote(ada), other = await vote(ada, 2_000), eves = await vote(eve), tags = await tagsBy(ada, adas), place = hexToBytes(ben.id).subarray(0, 8)
    expect(tags.length).toBe(ONE_TAG)
    expect(await give(adas.entry, tags)).toBe(1)
    // For another vote of hers, for one of somebody else, with one bit changed, none at all, or eve's own on ada's vote
    expect(await give(other.entry, tags)).toBe(0)
    expect(await give(eves.entry, tags)).toBe(0)
    expect(await give(adas.entry, tags.map((b, i) => (i === ONE_TAG - 1 ? b ^ 1 : b)))).toBe(0)
    expect(await give(adas.entry, new Uint8Array(0))).toBe(0)
    expect(await give(adas.entry, tags.subarray(1))).toBe(0)
    const evesTags = await tagsBy(eve, eves)
    expect(await give(eves.entry, evesTags)).toBe(1)
    expect(await give(adas.entry, evesTags)).toBe(0)
    // What is signed goes the other way, and nobody votes who has no vote
    const signed = await vote(ada, 3_000, true)
    expect(await give(signed.entry, await tagsBy(ada, signed))).toBe(0)
    expect(await give((await vote(createLogIdentity())).entry, new Uint8Array([...place, ...new Uint8Array(16)]))).toBe(0)
    expect(await give(new Uint8Array(MAX_TAGGED_BYTES + 1), tags)).toBe(0)
  })

  it('a false tag that comes first keeps no right one back, and nobody can flood others through this device', async () => {
    const group = people(24), net = mesh(group, 8)
    await net.prepare()
    const { copy, entry } = await vote(group[0]!), ids = group.map(p => hexToBytes(p.id).subarray(0, 8))
    // One tells all its neighbours nonsense about the vote of another
    const false_ = new Uint8Array(ids.flatMap(id => [...id, ...new Uint8Array(16).fill(9)]))
    for (const [name, end] of net.ends) if (name.startsWith('5/')) end.sendTagged({ domain: PAY, entry, tags: false_ })
    await net.settle()
    expect(net.got.flat()).toEqual([])
    net.all[0]!.send(PAY, copy, entry)
    await net.settle()
    expect(net.got.map(g => g.length)).toEqual(group.map((_, i) => (i === 0 ? 0 : 1)))
    // So many of a kind in a minute from one link, and no more
    const [name, end] = [...net.ends].find(([n]) => n.startsWith('5/'))!, to = Number(name.split('/')[1]), before = net.cost.halves
    const half: PairHalf = { from: group[5]!.id, to: group[(to + 9) % 24]!.id, box: new Uint8Array(1088), confirms: null, waits: true }
    for (let i = 0; i < 2_000; i++) end.sendPair(half)
    await net.settle()
    expect(net.cost.halves - before - 2_000).toBeLessThan(5 * 12 * 24)
  })

  it('one who was away hears from everybody what they said last, over any way, and asks for it', async () => {
    const group = people(24), net = mesh(group, 8), [me, ada, ben] = [group[4]!, group[0]!, group[9]!]
    await net.prepare()
    net.lasts.set(ada.id, 'a1'.repeat(32))
    net.lasts.set(ben.id, 'b2'.repeat(32))
    net.all[4]!.look()
    await expect.poll(async () => { await net.settle(); return net.named[4] }).toEqual(expect.arrayContaining([`${ada.id.slice(0, 8)}/a1a1a1a1`, `${ben.id.slice(0, 8)}/b2b2b2b2`]))
    // Those who said nothing that needs a tag don't answer, and nobody else heard any of it
    expect(net.named.map(n => n.length)).toEqual(group.map((_, i) => (i === 4 ? 2 : 0)))
    expect(net.wants.map(w => w.split('/')[1]).sort()).toEqual(['a1a1a1a1', 'b2b2b2b2'])
    // Once is enough while links are there
    const { lasts } = net.cost
    net.clock.t += 60_000
    net.all[4]!.look()
    await new Promise(r => setTimeout(r, 20))
    await net.settle()
    expect(net.cost.lasts).toBe(lasts)
    // Somebody who passes it on can't put another vote in its place
    const [name, end] = [...net.ends].find(([n]) => n.endsWith('/4'))!
    expect(name).not.toBe('4/4')
    end.sendLast({ domain: PAY, from: ada.id, to: me.id, last: { copy: new Uint8Array(32).fill(3), tag: new Uint8Array(16) }, waits: false })
    await net.settle()
    expect(net.named[4]!.length).toBe(2)
  })

  it('a device that starts anew has its keys from its store, and one whose store is gone makes new ones', async () => {
    const group = people(5), net = mesh(group, 8)
    await net.prepare()
    const again = mesh(group, 8, net.stores)
    await again.prepare()
    expect(again.cost.halves).toBe(0)
    expect(again.all[0]!.reaches(PAY).length).toBe(4)
    const lost = mesh(group, 8, net.stores.map((s, i) => (i === 2 ? new MemoryBytesStore() : s)))
    await lost.prepare()
    lost.clock.t += 6_000
    await lost.prepare()
    const { copy, entry } = await vote(group[2]!)
    lost.all[2]!.send(PAY, copy, entry)
    await lost.settle()
    expect(lost.got.map(g => g.length)).toEqual([1, 1, 0, 1, 1])
  })

  it('a non-voter confirms by tag from L + 1 voters, refuses L colluding liars, and never triggers signed votes', async () => {
    const voters = people(10), phone = createLogIdentity({ signingSeed: new Uint8Array(32).fill(99), wrapSeed: new Uint8Array(64).fill(99) })
    const allIds = [...voters, phone], voterSet = new Set(voters.map(v => v.id)), memberSet = new Set(allIds.map(p => p.id))
    const wrap = new Map(allIds.map(p => [p.id, bytesToHex(p.wrapPublicKey)])), clock = { t: 1_000 }
    const liars = 2, group = { voters: { from: 0, signers: voters.map(v => v.id), liars }, liars }
    const statusByVoter = new Map<string, ConfirmStatus | null>(), confirmedEvents: string[] = [], queue: (() => void | Promise<void>)[] = []
    const confirms: ConfirmVote[] = [], signedCalls: string[] = []
    const links = new Map(allIds.map(p => [p.id, [] as TagLink[]]))
    const tags = new Map<string, SessionTags>()
    const makeLink = (from: LogPrincipalIdentity, to: LogPrincipalIdentity): TagLink => ({
      peer: to.id,
      sendTagged: () => undefined,
      sendPair: half => { queue.push(() => tags.get(to.id)!.receiveHalf(ends.get(`${to.id}/${from.id}`)!, half)) },
      sendLast: () => undefined,
      sendHere: () => undefined,
      sendConfirm: msg => { confirms.push(msg); queue.push(() => tags.get(to.id)!.receiveConfirm(ends.get(`${to.id}/${from.id}`)!, msg)) },
      want: () => undefined,
    })
    const ends = new Map<string, TagLink>()
    for (const v of voters) {
      const p2v = makeLink(phone, v), v2p = makeLink(v, phone)
      ends.set(`${phone.id}/${v.id}`, p2v); ends.set(`${v.id}/${phone.id}`, v2p)
      links.get(phone.id)!.push(p2v); links.get(v.id)!.push(v2p)
    }
    const stores = new Map(allIds.map(p => [p.id, new MemoryBytesStore()]))
    const start = (identity: LogPrincipalIdentity): void => {
      tags.set(identity.id, new SessionTags({
        logId: LOG, identity, store: stores.get(identity.id)!, now: () => clock.t, wrapKeyOf: id => wrap.get(id),
        groups: domain => (domain === PAY && voterSet.has(identity.id) ? { open: [{ voters: group.voters, enough: 7 }], all: [{ voters: group.voters, enough: 7 }] } : null),
        tagsFrom: 4, voters: () => voterSet, member: id => memberSet.has(id),
        groupFor: domain => (domain === PAY ? group : null),
        statusOf: (_domain, factId) => statusByVoter.get(`${identity.id}/${factId}`) ?? null,
        onConfirm: (domain, factId, status) => { confirmedEvents.push(`${domain}/${factId.slice(0, 8)}:${status}`) },
        last: () => null, show: async d => { signedCalls.push(d) }, named: async () => false, take: async () => undefined,
        domains: () => [PAY], vote: () => undefined, bytes: () => undefined, links: () => links.get(identity.id)!, relay: () => null, here: () => undefined,
      }))
    }
    for (const identity of allIds) start(identity)
    const settle = async (): Promise<void> => {
      for (let round = 0; round < 10; round++) {
        await new Promise(r => setTimeout(r, 5))
        while (queue.length > 0) await queue.shift()!()
      }
    }
    const phoneTags = tags.get(phone.id)!, fact1 = '11'.repeat(32)
    expect(phoneTags.askConfirm(PAY, fact1)).toBe(true)
    await settle()
    // Only L + 1 = 3 voters were asked, not all 10
    const askedVoters = [...new Set(confirms.filter(c => c.reply === null).map(c => c.to))]
    expect(askedVoters).toHaveLength(liars + 1)
    expect(phoneTags.confirmed(PAY, fact1)).toBeUndefined()
    // L = 2 colluding voters saying 'final' is NOT enough
    for (const v of askedVoters.slice(0, liars)) { statusByVoter.set(`${v}/${fact1}`, 'final'); tags.get(v)!.notifyConfirm(PAY) }
    await settle()
    expect(phoneTags.confirmed(PAY, fact1)).toBeUndefined()
    // A forged tag from the 3rd voter is rejected
    await phoneTags.receiveConfirm(ends.get(`${phone.id}/${askedVoters[2]!}`)!, { domain: PAY, from: askedVoters[2]!, to: phone.id, fact: hexToBytes(fact1), reply: { status: 'final', tag: new Uint8Array(16).fill(5) } })
    expect(phoneTags.confirmed(PAY, fact1)).toBeUndefined()
    // Once the (L + 1)-th honest voter answers 'accepted', phone confirms 'accepted' (2 final + 1 accepted = 3 > L accepted)
    statusByVoter.set(`${askedVoters[2]!}/${fact1}`, 'accepted')
    tags.get(askedVoters[2]!)!.notifyConfirm(PAY)
    await settle()
    expect(phoneTags.confirmed(PAY, fact1)).toBe('accepted')
    // Once it progresses to 'final', phone confirms 'final' with zero signed votes. Topics close once a minute and wait for what is late, so that can be more than a minute after it asked
    clock.t += 62_000
    statusByVoter.set(`${askedVoters[2]!}/${fact1}`, 'final')
    tags.get(askedVoters[2]!)!.notifyConfirm(PAY)
    await settle()
    expect(phoneTags.confirmed(PAY, fact1)).toBe('final')
    expect(confirmedEvents).toEqual([`${PAY}/11111111:accepted`, `${PAY}/11111111:final`])
    expect(signedCalls).toEqual([])
    // Second payment reuses PairKeys with 0 new key exchanges
    const fact2 = '22'.repeat(32)
    for (const v of askedVoters) statusByVoter.set(`${v}/${fact2}`, 'final')
    confirms.length = 0
    expect(phoneTags.askConfirm(PAY, fact2)).toBe(true)
    await settle()
    expect(phoneTags.confirmed(PAY, fact2)).toBe('final')
    expect(confirms.filter(c => c.reply === null)).toHaveLength(liars + 1)
    expect(confirms.filter(c => c.reply !== null)).toHaveLength(liars + 1)
    // Voters that start again have forgotten who asked: asking again tells them
    const fact3 = '33'.repeat(32)
    expect(phoneTags.askConfirm(PAY, fact3)).toBe(true)
    await settle()
    for (const v of voters) start(v)
    for (const v of askedVoters) { statusByVoter.set(`${v}/${fact3}`, 'final'); tags.get(v)!.notifyConfirm(PAY) }
    await settle()
    expect(phoneTags.confirmed(PAY, fact3)).toBeUndefined()
    expect(phoneTags.askConfirm(PAY, fact3)).toBe(true)
    await settle()
    expect(phoneTags.confirmed(PAY, fact3)).toBe('final')
  })
})
