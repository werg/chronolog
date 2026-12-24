import { bytesToHex, hexToBytes, NO_STEP } from '@chronolog/canonical'
import { decodeAnyEntry, voteParts } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { handedOver, saidBy } from './checkpoint-state-fixture.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { give } from './entries.fixture.js'
import { createLogIdentity } from './log-session-identity.js'
import { signVote } from './own-votes.js'
import { giveVotes } from './votes.fixture.js'
import { all, linkedSessions, states, write, type Device } from './linked-sessions.fixture.js'

/** Votes by tag in sessions (docs/FINALITY.md, "Votes by tag"). */
const world = (n: number, others = 0) => linkedSessions(n, others, undefined, { tagsFrom: 4 })
const unsigned = (entry: Uint8Array): boolean => decodeAnyEntry(entry).seal === null

/** The votes that went over links as votes that anybody can check, on `notes` or on the authority. */
const given = (cost: Awaited<ReturnType<typeof world>>['cost'], on = 'notes'): Uint8Array[] => cost('votes').flatMap(({ message }) => (message.t === 'votes' && message.d === on ? [...message.votes] : []))
const HOUR = 3_600_000
/** What a vote says, to read where a test fails. */
const said = (vote: Uint8Array): string => { const e = decodeAnyEntry(vote); return `${e.head.domain} ${bytesToHex(e.head.by).slice(0, 4)} ${e.head.at! % HOUR} ${'parts' in e ? e.parts.map(p => String(p[0])).join(' ') : ''}` }

/** Until these are in, and then until they are closed: with long steps before that, voters would think an exchange was lost, and agree in signed rounds. */
const settled = async (until: Awaited<ReturnType<typeof world>>['until'], devices: readonly Device[], ...ids: string[]): Promise<void> => { await until(all(devices, 'accepted', ...ids)); await until(all(devices, 'final', ...ids), 5_000) }

describe('votes by tag in sessions', () => {
  it('an entry is in and final by votes that nobody signed, and one signature in the next hour stands for all of them', async () => {
    const { devices, until, cost, sent, clock } = await world(4)
    // Keys are made once somebody has something to say: the votes on the first entry are signed
    const first = await write(devices[0]!, 'one', 'w')
    await until(all(devices, 'final', first), 5_000)
    expect(cost('pair').length).toBeGreaterThan(0)
    sent.length = 0
    const ids = [await write(devices[0]!, 'one', 'x'), await write(devices[1]!, 'two', 'y')]
    expect(await until(all(devices, 'accepted', ...ids))).toBeLessThanOrEqual(300)
    // Closing goes the same way, on the authority too
    await until(all(devices, 'final', ...ids), 5_000)
    await expect.poll(() => devices.map(states)).toEqual(devices.map(() => [['w', 'x'], ['y']]))
    expect(cost('tagged').length).toBeGreaterThan(0)
    expect([...given(cost), ...given(cost, 'authority')]).toEqual([])
    // Nobody would offer them to somebody else yet
    for (const { session } of devices) for (const domain of ['notes', 'authority']) {
      const tips = devices.map(d => session.votesOn(domain).filter(v => bytesToHex(v.head.by) === d.identity.id).at(-1)!.copy)
      expect(session.peerVotes(domain, tips)).toEqual([])
    }
    // The first closing in the next hour is signed, and those who had the votes by tag aren't given them again
    const from = Math.ceil(clock.t / HOUR) * HOUR
    clock.t = from + 1_000
    const next = await write(devices[2]!, 'two', 'z')
    await settled(until, devices, next)
    for (const domain of ['notes', 'authority']) {
      const votes = given(cost, domain)
      expect(votes.length).toBeGreaterThan(0)
      expect(votes.filter(unsigned)).toEqual([])
      await until(() => devices.every(({ session }) => { const shown = new Set(session.peerVoteItems(domain).map(v => v.id)); return session.votesOn(domain).every(v => v.head.at! >= from || shown.has(v.copy)) }))
    }
    for (const d of devices) await d.session.close()
  }, 60_000)

  it('whoever does not vote sees the entry in, and final, once it asks: then the voters sign what they said', async () => {
    const { devices, until, cost, sent } = await world(4, 1), voters = devices.slice(0, 4), reader = devices[4]!
    const first = await write(voters[0]!, 'one', 'w')
    await until(all(voters, 'final', first), 5_000)
    sent.length = 0
    const id = await write(voters[0]!, 'one', 'x')
    await until(all(voters, 'accepted', id))
    expect(reader.session.factStatus('notes', id)).toBe('provisional')
    expect(given(cost)).toEqual([])
    reader.session.askClosing('notes', id)
    expect(await until(all(devices, 'accepted', id))).toBeLessThanOrEqual(200)
    await until(all(voters, 'final', id), 5_000)
    expect(reader.session.factStatus('notes', id)).toBe('accepted')
    reader.session.askClosing('notes', id)
    await until(all(devices, 'final', id), 200)
    expect(given(cost).filter(unsigned)).toEqual([])
    for (const d of devices) await d.session.close()
  }, 60_000)

  it('a voter that was away gets what was said by tag meanwhile, and nobody signs anything for that', async () => {
    const { devices, open, link, until, cost, sent, quiet } = await world(6), ids = [await write(devices[0]!, 'one', 'a')]
    await settled(until, devices, ...ids)
    ids.push(await write(devices[0]!, 'one', 'b'))
    await settled(until, devices, ...ids)
    const [gone] = devices.splice(5, 1) as [Device]
    for (const stop of gone.stops.values()) stop()
    await gone.session.close()
    // More than one closing passes, and then nothing more happens that would tell it
    for (const text of ['c', 'd', 'e']) { ids.push(await write(devices[1]!, 'one', text)); await settled(until, devices, ...ids) }
    sent.length = 0
    const back = await open(gone.identity, gone.store)
    for (const d of devices) link(d, back)
    devices.push(back)
    await quiet()
    await until(all(devices, 'final', ...ids), 1_000)
    await expect.poll(() => states(back)).toEqual([['a', 'b', 'c', 'd', 'e'], []])
    expect(cost('last').length).toBeGreaterThan(0)
    expect([...given(cost), ...given(cost, 'authority')].filter(vote => !unsigned(vote)).map(said)).toEqual([])
    // A device that brings a vote in somebody's name finds no belief: nothing names it
    const stranger = createLogIdentity(), head = { log: hexToBytes(devices[0]!.session.logId), domain: 'votes/notes', by: hexToBytes(devices[0]!.identity.id), at: 1_766_400_000_500 }
    const { entry, copy } = await signVote(stranger, head, [['after', null], ...voteParts({ under: NO_STEP, closed: 1_766_400_000_400 })], undefined, false)
    await back.session.ingestPeerVotes('notes', [entry])
    expect(back.session.votesOn('notes').some(v => v.copy === bytesToHex(copy))).toBe(false)
    for (const d of devices) await d.session.close()
  }, 60_000)

  it('whoever starts from a state whose last votes nobody signed goes on once the others sign, and a voter that leaves signs what it said', async () => {
    const { devices, owner, entries, open, link, until, quiet } = await world(5), ids: string[] = []
    for (const text of ['a', 'b', 'c']) { ids.push(await write(devices[0]!, 'one', text)); await settled(until, devices, ids.at(-1)!) }
    const bundle = (await devices[0]!.session.exportCheckpoint('notes'))!, checkpoint = await saidBy(owner, bundle.base), late = await open(createLogIdentity())
    expect(bundle.base.throughMs).toBe(devices[0]!.session.finality('notes').finalThroughMs)
    await give(late.session, AUTHORITY_DOMAIN, entries)
    late.session.keys.add(owner.publicKey)
    const start = async () => (await late.session.installCheckpoints([handedOver(late.session, checkpoint, bundle)])).installed
    // It starts once the authority is final that far for it: for that the voters sign what they said there, and nothing else
    await giveVotes(devices[0]!.session, late.session)
    expect(await start()).toEqual([])
    for (const { session } of devices) session.heardAsk(AUTHORITY_DOMAIN, bundle.base.throughMs, null)
    await quiet()
    await giveVotes(devices[0]!.session, late.session)
    expect(await start()).toEqual(['notes'])
    for (const d of devices) link(d, late)
    await quiet()
    ids.push(await write(devices[1]!, 'one', 'd'))
    await settled(until, devices, ids[3]!)
    for (const { session } of devices) await session.showVotes()
    await until(all([late], 'final', ids[3]!))
    expect(states(late)).toEqual([['a', 'b', 'c', 'd'], []])
    for (const d of [...devices, late]) await d.session.close()
  }, 60_000)

  it('a voter that starts again goes on with the vote nobody has seen a signature of, and one that was cut off asks for what it misses', async () => {
    const { devices, open, link, until } = await world(5), ids = [await write(devices[0]!, 'one', 'a')]
    await until(all(devices, 'final', ...ids), 5_000)
    // Both are away while the next one comes in: with one of five away the others settle it, with two they are too few
    ids.push(await write(devices[0]!, 'one', 'b'))
    await until(all(devices, 'accepted', ...ids))
    const [gone] = devices.splice(4, 1) as [Device]
    for (const stop of gone.stops.values()) stop()
    await gone.session.close()
    ids.push(await write(devices[1]!, 'one', 'c'))
    await until(all(devices, 'accepted', ...ids), 200)
    const back = await open(gone.identity, gone.store)
    expect(back.session.votesOn('notes').length).toBeGreaterThan(0)
    for (const d of devices) link(d, back)
    devices.push(back)
    ids.push(await write(back, 'two', 'd'))
    await until(all(devices, 'final', ...ids), 1_000)
    await expect.poll(() => devices.map(states)).toEqual(devices.map(() => [['a', 'b', 'c'], ['d']]))
    // Everybody has the whole chain of each
    const chains = devices.map(({ session }) => session.votesOn('notes').map(v => v.copy).sort())
    expect(chains).toEqual(devices.map(() => chains[0]))
    for (const d of devices) await d.session.close()
  }, 60_000)

  it('signs no root before the closing is final for it, also after a restart', async () => {
    const { devices, open, link, until, quiet, clock } = await linkedSessions(5, 0, undefined, { tagsFrom: 4, roots: true })
    // Write an entry and let it become accepted by tags, before its minute closes
    const id = await write(devices[0]!, 'one', 'early')
    await until(all(devices, 'accepted', id))
    expect(devices.map(({ session }) => session.factStatus('notes', id))).toEqual(devices.map(() => 'accepted'))
    // None of them can export/sign a root before the closing is final
    for (const d of devices) expect(await d.session.exportCheckpoint('notes')).toBeNull()
    // Even if one signer prematurely votes a root for the unclosed cut, none of the others co-sign it
    clock.t += 1
    const premature = clock.t + 59_999
    expect(await devices[0]!.session.voteRoot('notes', { through: premature, authority: premature, root: new Uint8Array(32).fill(7) })).not.toBeNull()
    await quiet()
    const ownRoots = (d: Device) => d.session.votesOn('notes').filter(v => bytesToHex(v.head.by) === d.identity.id && v.parts.some(([name]) => name === 'root'))
    for (const d of devices.slice(1)) expect(ownRoots(d)).toEqual([])
    // Restart one voter while the closing is still open and the premature root is already stored
    const [gone] = devices.splice(4, 1) as [Device]
    for (const stop of gone.stops.values()) stop()
    await gone.session.close()
    const back = await open(gone.identity, gone.store)
    for (const d of devices) link(d, back)
    devices.push(back)
    await quiet()
    expect(back.session.factStatus('notes', id)).toBe('accepted')
    expect(await back.session.exportCheckpoint('notes')).toBeNull()
    expect(ownRoots(back)).toEqual([])
    // Once the closing settles as final, the reopened voter exports and signs the root cleanly
    await until(all(devices, 'final', id), 5_000)
    const bundle = await back.session.exportCheckpoint('notes')
    expect(bundle).not.toBeNull()
    clock.t += 1
    expect(await back.session.signCheckpoint(bundle!.base)).not.toBeNull()
    expect(ownRoots(back).length).toBeGreaterThan(0)
    for (const d of devices) await d.session.close()
  }, 60_000)

  it('a non-voting phone confirms an entry accepted and final by tag from L + 1 voters without triggering signed votes', async () => {
    const { devices, until, cost, sent } = await world(4, 1), voters = devices.slice(0, 4), phone = devices[4]!
    const first = await write(voters[0]!, 'one', 'w')
    await until(all(voters, 'final', first), 5_000)
    sent.length = 0
    const id = await write(voters[0]!, 'one', 'x')
    await until(all(voters, 'accepted', id))
    expect(phone.session.factStatus('notes', id)).toBe('provisional')
    expect(given(cost)).toEqual([])
    expect(phone.session.askConfirm('notes', id)).toBe(true)
    expect(await until(() => phone.session.factStatus('notes', id) === 'accepted')).toBeLessThanOrEqual(300)
    expect(given(cost)).toEqual([])
    await until(all(voters, 'final', id), 5_000)
    expect(await until(() => phone.session.factStatus('notes', id) === 'final')).toBeLessThanOrEqual(300)
    // Voters never signed a single vote for the phone's confirmation
    expect(given(cost)).toEqual([])
    expect(cost('confirm').length).toBeGreaterThanOrEqual(4)
    for (const d of devices) await d.session.close()
  }, 60_000)
})
