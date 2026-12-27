import { describe, expect, it } from 'vitest'
import {
  cookedTermios, discipline, ECHO, ICANON, ISIG, NOFLSH, OPOST, rawTermios, Terminal, type StoredTerminal, type Termios,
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

})

describe('what a terminal keeps', () => {
  const terminal = (stored?: Partial<StoredTerminal>, held = '') => {
    let input = bytes(held)
    const t = new Terminal({
      get length() { return input.length }, chunks: () => [input.subarray(0, 1), input.subarray(1)], put: more => { input = bytes(text(input) + text(more)) },
      clear: () => { input = bytes('') }, changed: () => undefined,
    }, 80, 24, stored)
    /** One read: its text, null at the end of the file, undefined where it would wait. */
    const read = (most = 100): string | null | undefined => {
      const { count, eof } = t.readable(), size = Math.min(count, most), got = text(input.subarray(0, size))
      if (!eof && size === 0) return undefined
      input = input.subarray(size)
      t.took(eof ? null : size)
      return eof ? null : got
    }
    return { t, read, held: () => text(input), type: (chars: string) => t.arrive(bytes(chars)) }
  }

  it('reads line by line, a line in parts, and an end of file once, also from what a checkpoint kept', () => {
    const { t, type, read, held } = terminal()
    type('one\ntwo\x04\x04thr')
    expect(read(2)).toBe('on')
    const kept = terminal(t.snapshot(), held())
    for (const at of [{ read, type }, kept]) {
      expect([at.read(), at.read(), at.read(), at.read()]).toEqual(['e\n', 'two', null, undefined])
      at.type('ee\n')
      expect(at.read()).toBe('three\n')
    }
    expect(() => terminal({ termios: { ...cookedTermios(), cc: [] } })).toThrow('WASI_TERMINAL_INVALID')
  })

  it('has the unfinished line for a read once it leaves canonical mode, and nothing of it after a flush', () => {
    for (const [flush, first] of [[false, 'half'], [true, undefined]] as const) {
      const { t, type, read } = terminal()
      type('half')
      expect(read()).toBeUndefined()
      t.set(rawTermios(), flush)
      expect(read()).toBe(first)
      type('x')
      expect(read()).toBe('x')
    }
  })
})
