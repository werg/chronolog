import { describe, expect, it } from 'vitest'
import {
  cookedTermios, discipline, ECHO, ICANON, ISIG, NOFLSH, OPOST, postOutput, rawTermios, readTtyRecord,
  TTY_RECORD_BYTES, validTermios, writeTtyRecord, type Termios,
} from './wasi-tty.js'

const bytes = (s: string) => new TextEncoder().encode(s)
const text = (b: Uint8Array) => new TextDecoder().decode(b)
const run = (t: Termios, input: string, pending = '') => {
  const r = discipline(t, bytes(pending), bytes(input))
  return { ...r, readable: text(r.readable), line: text(r.line), echo: text(r.echo) }
}

describe('chronolog-tty/v1 line discipline', () => {
  const cooked = cookedTermios()

  it('collects canonical lines with erase, word erase, kill and CR to NL', () => {
    expect(run(cooked, 'ab\x7fc\r')).toMatchObject({ readable: 'ac\n', line: '', echo: 'ab\b \bc\r\n', signals: [] })
    expect(run(cooked, 'one two\x17three\n')).toMatchObject({ readable: 'one three\n' })
    expect(run(cooked, 'gone\x15kept')).toMatchObject({ readable: '', line: 'kept', echo: 'gone\b \b\b \b\b \b\b \bkept' })
    // A multi-byte character erases as one unit.
    expect(run(cooked, 'xé\x7f\n')).toMatchObject({ readable: 'x\n' })
    // The unfinished line carries over to the next arrival.
    expect(run(cooked, 'cd\n', 'ab')).toMatchObject({ readable: 'abcd\n' })
  })

  it('marks end of file on an empty line and a line break otherwise', () => {
    expect(discipline(cooked, new Uint8Array(0), bytes('\x04'))).toMatchObject({ eofs: [0], breaks: [] })
    const r = discipline(cooked, new Uint8Array(0), bytes('ab\x04cd'))
    expect({ readable: text(r.readable), breaks: r.breaks, eofs: r.eofs, line: text(r.line) })
      .toEqual({ readable: 'ab', breaks: [2], eofs: [], line: 'cd' })
  })

  it('turns ISIG characters into signals and flushes unread input unless NOFLSH', () => {
    expect(run(cooked, 'lost\nhalf\x03')).toMatchObject({ readable: '', line: '', signals: [2], flush: true, echo: 'lost\r\nhalf^C' })
    expect(run({ ...cooked, lflag: cooked.lflag | NOFLSH }, 'kept\n\x1c')).toMatchObject({ readable: 'kept\n', signals: [3], flush: false })
    // Without ISIG the same byte is data.
    expect(run({ ...cooked, lflag: cooked.lflag & ~ISIG }, '\x03\n')).toMatchObject({ readable: '\x03\n', signals: [] })
  })

  it('passes raw input through unedited and without echo', () => {
    const raw = rawTermios()
    expect(raw.lflag & (ICANON | ECHO | ISIG)).toBe(0)
    expect(raw.oflag & OPOST).toBe(0)
    expect(run(raw, 'a\x7f\r\x03')).toMatchObject({ readable: 'a\x7f\r\x03', echo: '', signals: [], line: '' })
  })

  it('maps output newlines only with OPOST and ONLCR', () => {
    expect(text(postOutput(cooked, bytes('a\nb')))).toBe('a\r\nb')
    expect(text(postOutput(rawTermios(), bytes('a\nb')))).toBe('a\nb')
  })

  it('round-trips the 52-byte record and rejects malformed stored modes', () => {
    const view = new DataView(new ArrayBuffer(TTY_RECORD_BYTES + 4))
    writeTtyRecord(view, 4, cooked, 132, 43)
    expect(readTtyRecord(view, 4)).toEqual(cooked)
    expect([view.getUint16(4 + 48, true), view.getUint16(4 + 50, true)]).toEqual([132, 43])
    expect(validTermios(cooked)).toBe(true)
    expect(validTermios({ ...cooked, cc: cooked.cc.slice(1) })).toBe(false)
    expect(validTermios({ ...cooked, lflag: -1 })).toBe(false)
  })
})
