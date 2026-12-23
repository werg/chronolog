import { describe, expect, it } from 'vitest'
import { CONTACT_MS, ContactClock } from './contact-clock.js'

const DAY = 86_400_000, WAIT = 7 * DAY

describe('the time a device was in touch', () => {
  it('counts what lies between two contacts, once the second is over, and at most a day of it', () => {
    const clock = new ContactClock()
    expect(clock.contact(0, WAIT)).not.toBeNull()
    const since = clock.since(0)
    clock.contact(DAY / 2, WAIT)
    // What this contact brings is judged before its time is added
    expect(clock.heldMs(since)).toBe(0)
    clock.contact(DAY, WAIT)
    expect(clock.heldMs(since)).toBe(DAY / 2)
    clock.contact(40 * DAY, WAIT)
    clock.contact(40 * DAY + CONTACT_MS, WAIT)
    expect(clock.heldMs(since)).toBe(2 * DAY)
  })

  it('takes what comes within ten minutes for one contact, and has nothing to keep then', () => {
    const clock = new ContactClock()
    const first = clock.contact(0, WAIT)
    expect(clock.contact(CONTACT_MS - 1, WAIT)).toBeNull()
    expect(clock.contact(CONTACT_MS, WAIT)).toEqual({ countedMs: 0, pendingMs: CONTACT_MS, atMs: CONTACT_MS })
    expect(first).toEqual({ countedMs: 0, pendingMs: 0, atMs: 0 })
  })

  it('lets a phone opened once a week follow by itself for seven weeks', () => {
    const clock = new ContactClock()
    clock.contact(0, WAIT)
    const since = clock.since(0), held: number[] = []
    for (let week = 1; week <= 9; week++) { clock.contact(week * 7 * DAY, WAIT); held.push(clock.heldMs(since) / DAY) }
    expect(held).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8])
  })

  it('never runs backwards when the clock is set back', () => {
    const clock = new ContactClock({ countedMs: 3 * DAY, pendingMs: 0, atMs: 100 * DAY })
    clock.contact(DAY, WAIT)
    clock.contact(2 * DAY, WAIT)
    expect(clock.heldMs({ contactMs: 0, atMs: 0 })).toBe(3 * DAY)
    expect(clock.heldMs(clock.since(2 * DAY))).toBe(0)
  })
})
