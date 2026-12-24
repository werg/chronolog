import { describe, expect, it } from 'vitest'
import { all, linkedSessions, states, write, type Device } from './linked-sessions.fixture.js'
import type { PeerFactMessage } from './log-peer-facts.js'

/** What is new goes in full over the link that is first, and by name over the others (`have`, `enough`). */
describe('new entries over many links', () => {
  it('come to each device in full about once, however many links it has', async () => {
    const { devices, until, sent, cost } = await linkedSessions(8), n = devices.length
    const first = await write(devices[0]!, 'one', 'a')
    await until(all(devices, 'final', first), 5_000)
    sent.length = 0
    const ids = [await write(devices[1]!, 'one', 'b'), await write(devices[2]!, 'two', 'c')]
    await until(all(devices, 'accepted', ...ids))
    const entries = cost('entries').flatMap(({ message }) => (message.t === 'entries' && message.d === 'notes' ? message.entries : [])), votes = cost('votes').flatMap(({ message }) => (message.t === 'votes' && message.d === 'notes' ? message.votes : []))
    // Each author gives its own to all at once, and nobody passes it on but by name
    expect(entries.length).toBe(ids.length * (n - 1))
    expect(votes.length).toBe(new Set(votes.map(v => v.join())).size * (n - 1))
    expect(cost('have').length).toBeGreaterThan(0)
    for (const d of devices) await d.session.close()
  }, 60_000)

  it('come over another link where the one that was always first is gone', async () => {
    // The last two have one another, and each a link to the first
    const { devices, until, sent, cost } = await linkedSessions(4, 2, (a, b) => b < 4 || a === 0 || a === 4), [ada, , , , left, right] = devices as [Device, Device, Device, Device, Device, Device]
    const ids = [await write(ada, 'one', 'a')]
    await until(all(devices, 'final', ...ids), 5_000)
    ids.push(await write(ada, 'one', 'b'))
    await until(all(devices, 'accepted', ...ids))
    // Both get everything from her first, and one has told the other so
    const between = (t: PeerFactMessage['t']) => cost(t).filter(({ from, to }) => [from, to].every(id => id === left.identity || id === right.identity))
    expect(between('enough').length).toBeGreaterThan(0)
    right.stops.get(ada)!()
    sent.length = 0
    ids.push(await write(ada, 'two', 'c'))
    await until(all(devices, 'accepted', ...ids))
    await expect.poll(() => states(right)).toEqual([['a', 'b'], ['c']])
    // By name first, and in full once it asks. After that all goes over this link again
    expect([between('have').length, between('want').length].every(n => n > 0)).toBe(true)
    sent.length = 0
    ids.push(await write(ada, 'two', 'd'))
    await until(all(devices, 'accepted', ...ids))
    expect(between('want')).toEqual([])
    for (const d of devices) await d.session.close()
  }, 60_000)
})
