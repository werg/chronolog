import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { RtcSignalMessage } from '@chronolog/transport-webrtc'
import { RTC_EARLY_SIGNAL_LIMIT, RTC_EARLY_SIGNAL_TTL_MS, RtcSignalInbox } from './rtc-signal-inbox.js'

const candidate = (i: number): RtcSignalMessage => ({ kind: 'candidate', candidate: { candidate: `candidate:${i}` } })
const ids = (messages: readonly RtcSignalMessage[]): string[] =>
  messages.map(m => m.kind === 'candidate' ? m.candidate?.candidate ?? 'end' : m.description.type)

beforeEach(() => { vi.useFakeTimers() })
afterEach(() => { vi.useRealTimers() })

describe('RtcSignalInbox', () => {
  it('holds signals that arrive before membership verification and delivers them in order on open', () => {
    const delivered: RtcSignalMessage[] = []
    const inbox = new RtcSignalInbox({ deliver: m => delivered.push(m), allowed: () => true })
    inbox.push({ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\n' } })
    inbox.push(candidate(1)); inbox.push(candidate(2))
    expect(delivered).toEqual([])
    expect(inbox.diagnostics.held).toBe(3)
    vi.advanceTimersByTime(RTC_EARLY_SIGNAL_TTL_MS - 1)
    inbox.open()
    expect(ids(delivered)).toEqual(['offer', 'candidate:1', 'candidate:2'])
    // Once open, signals pass straight through.
    inbox.push(candidate(3))
    expect(ids(delivered).at(-1)).toBe('candidate:3')
    expect(inbox.diagnostics).toEqual({ delivered: 4, held: 0, droppedExpired: 0, droppedOverflow: 0, droppedForbidden: 0 })
  })

  it('drops held signals past their TTL with a diagnostic, keeping fresher ones', () => {
    const delivered: RtcSignalMessage[] = []
    const inbox = new RtcSignalInbox({ deliver: m => delivered.push(m), allowed: () => true })
    inbox.push(candidate(1))
    vi.advanceTimersByTime(RTC_EARLY_SIGNAL_TTL_MS / 2)
    inbox.push(candidate(2))
    vi.advanceTimersByTime(RTC_EARLY_SIGNAL_TTL_MS / 2)
    // The timer expired the first one without waiting for open().
    expect(inbox.diagnostics).toMatchObject({ held: 1, droppedExpired: 1 })
    vi.advanceTimersByTime(RTC_EARLY_SIGNAL_TTL_MS)
    expect(inbox.diagnostics).toMatchObject({ held: 0, droppedExpired: 2 })
    inbox.open()
    expect(delivered).toEqual([])
    expect(vi.getTimerCount()).toBe(0)
  })

  it('is bounded: overflow drops the oldest held signals', () => {
    const delivered: RtcSignalMessage[] = []
    const inbox = new RtcSignalInbox({ deliver: m => delivered.push(m), allowed: () => true })
    for (let i = 0; i < RTC_EARLY_SIGNAL_LIMIT + 3; i++) inbox.push(candidate(i))
    expect(inbox.diagnostics).toMatchObject({ held: RTC_EARLY_SIGNAL_LIMIT, droppedOverflow: 3 })
    inbox.open()
    expect(ids(delivered)[0]).toBe('candidate:3')
    expect(delivered).toHaveLength(RTC_EARLY_SIGNAL_LIMIT)
  })

  it('never delivers to a peer that is not allowed, and drops everything on close', () => {
    const delivered: RtcSignalMessage[] = []
    let allowed = false
    const inbox = new RtcSignalInbox({ deliver: m => delivered.push(m), allowed: () => allowed })
    inbox.push(candidate(1))
    inbox.open()
    expect(delivered).toEqual([])
    allowed = true
    inbox.push(candidate(2))
    inbox.close()
    inbox.push(candidate(3))
    expect(ids(delivered)).toEqual(['candidate:2'])
    expect(inbox.diagnostics).toMatchObject({ delivered: 1, droppedForbidden: 2 })

    const holding = new RtcSignalInbox({ deliver: m => delivered.push(m), allowed: () => true })
    holding.push(candidate(4))
    holding.close()
    expect(holding.diagnostics).toMatchObject({ held: 0, droppedForbidden: 1 })
    expect(vi.getTimerCount()).toBe(0)
  })
})
