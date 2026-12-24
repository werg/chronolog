import { decodeAnyEntry } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { all, linkedSessions, states, write, type Device } from './linked-sessions.fixture.js'

/** Votes by tag in sessions (docs/FINALITY.md, "Votes by tag"). */
const world = (n: number, others = 0) => linkedSessions(n, others, undefined, { tagsFrom: 4 })
const unsigned = (entry: Uint8Array): boolean => decodeAnyEntry(entry).seal === null

/** The votes on `notes` that went over links as votes that anybody can check. */
const given = (cost: Awaited<ReturnType<typeof world>>['cost']): Uint8Array[] => cost('votes').flatMap(({ message }) => (message.t === 'votes' && message.d === 'notes' ? [...message.votes] : []))

describe('votes by tag in sessions', () => {
  it('an entry is in by votes that nobody signed, and one signature later stands for all of them', async () => {
    const { devices, until, cost, sent } = await world(4)
    // Keys are made once somebody has something to say: the votes on the first entry are signed
    const first = await write(devices[0]!, 'one', 'w')
    await until(all(devices, 'final', first), 5_000)
    expect(cost('pair').length).toBeGreaterThan(0)
    sent.length = 0
    const ids = [await write(devices[0]!, 'one', 'x'), await write(devices[1]!, 'two', 'y')]
    const took = await until(all(devices, 'accepted', ...ids))
    expect(took).toBeLessThanOrEqual(300)
    expect(cost('tagged').length).toBeGreaterThan(0)
    expect(given(cost)).toEqual([])
    // Nobody would offer them to somebody else yet
    const known = new Set(devices[0]!.session.peerVoteItems('notes').map(v => v.id))
    for (const { session } of devices) expect(session.votesOn('notes').filter(v => !known.has(v.copy) && session.peerVotes('notes', [v.copy]).length > 0)).toEqual([])
    await until(all(devices, 'final', ...ids), 5_000)
    await expect.poll(() => devices.map(states)).toEqual(devices.map(() => [['w', 'x'], ['y']]))
    // Closing signs, and those who had the votes by tag aren't given them again
    const votes = given(cost)
    expect(votes.length).toBeGreaterThan(0)
    expect(votes.filter(unsigned)).toEqual([])
    for (const { session } of devices) expect(session.peerVoteItems('notes').length).toBe(session.votesOn('notes').length)
    for (const d of devices) await d.session.close()
  }, 60_000)

  it('whoever does not vote sees the entry in once it asks: then the voters sign what they said', async () => {
    const { devices, until, cost, sent } = await world(4, 1), voters = devices.slice(0, 4), reader = devices[4]!
    const first = await write(voters[0]!, 'one', 'w')
    await until(all(devices, 'final', first), 5_000)
    sent.length = 0
    const id = await write(voters[0]!, 'one', 'x')
    await until(all(voters, 'accepted', id))
    expect(reader.session.factStatus('notes', id)).toBe('provisional')
    expect(given(cost)).toEqual([])
    reader.session.askClosing('notes', id)
    expect(await until(all(devices, 'accepted', id))).toBeLessThanOrEqual(200)
    expect(given(cost).filter(unsigned)).toEqual([])
    for (const d of devices) await d.session.close()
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
    // Everybody has the whole chain of each, and a signature stands for it
    const chains = devices.map(({ session }) => session.peerVoteItems('notes').map(v => v.id).sort())
    expect(chains).toEqual(devices.map(() => chains[0]))
    for (const d of devices) await d.session.close()
  }, 60_000)
})
