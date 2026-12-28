import { base64ToBytes, bytesToBase64 } from '@chronolog/canonical'

/**
 * Terminals: their mode and line discipline (`wasi_ext.tty_get` / `tty_set`, `chronolog-tty/v1`), and what a job's terminal and
 * every pseudo-terminal keeps (`Terminal`).
 *
 * The host owns a process's terminal: its size comes from the terminal (`proc-tree` `resize`, or a pseudo-terminal's master), its
 * mode from the guest. Input is processed when it arrives, with the mode in force at that time, like
 * a Unix tty: canonical mode collects editable lines, echo writes to the terminal's output, and ISIG
 * characters raise signals. Flag and control-character numbers are the Linux/musl values, so the
 * guest's `struct termios` maps onto the 52-byte wire record field by field.
 */

export interface Termios {
  readonly iflag: number
  readonly oflag: number
  readonly cflag: number
  readonly lflag: number
  /** NCCS = 32 control characters, indexed by `V*`. 0 disables a character (_POSIX_VDISABLE). */
  readonly cc: readonly number[]
}

/** iflag, oflag, cflag, lflag (u32 LE), cc[32], cols, rows (u16 LE). */
export const TTY_RECORD_BYTES = 52
export const NCCS = 32

export const ISTRIP = 0x20, INLCR = 0x40, IGNCR = 0x80, ICRNL = 0x100, IXON = 0x400
export const OPOST = 0x1, ONLCR = 0x4, OCRNL = 0x8
export const ISIG = 0x1, ICANON = 0x2, ECHO = 0x8, ECHOE = 0x10, ECHOK = 0x20, ECHONL = 0x40
export const NOFLSH = 0x80, TOSTOP = 0x100, ECHOCTL = 0x200, ECHOKE = 0x800, IEXTEN = 0x8000
export const VINTR = 0, VQUIT = 1, VERASE = 2, VKILL = 3, VEOF = 4, VTIME = 5, VMIN = 6
export const VSTART = 8, VSTOP = 9, VSUSP = 10, VEOL = 11, VREPRINT = 12, VDISCARD = 13, VWERASE = 14, VLNEXT = 15, VEOL2 = 16
const B38400 = 0xf, CS8 = 0x30, CREAD = 0x80
const SIGINT = 2, SIGQUIT = 3, SIGTSTP = 20
const MAX_CANON = 4095

/** The mode a fresh Linux tty starts in (`stty sane`). There `VDISCARD` does nothing, either. */
export function cookedTermios(): Termios {
  const cc = new Array<number>(NCCS).fill(0)
  Object.assign(cc, { [VINTR]: 3, [VQUIT]: 0x1c, [VERASE]: 0x7f, [VKILL]: 0x15, [VEOF]: 4, [VMIN]: 1,
    [VSTART]: 0x11, [VSTOP]: 0x13, [VSUSP]: 0x1a, [VREPRINT]: 0x12, [VDISCARD]: 0x0f, [VWERASE]: 0x17, [VLNEXT]: 0x16 })
  return { iflag: ICRNL | IXON, oflag: OPOST | ONLCR, cflag: B38400 | CS8 | CREAD,
    lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN, cc }
}

/** `cfmakeraw` applied to the cooked mode. */
export function rawTermios(): Termios {
  const t = cookedTermios()
  return { ...t, iflag: t.iflag & ~(ICRNL | IXON), oflag: t.oflag & ~OPOST,
    lflag: t.lflag & ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN) }
}

export function validTermios(value: unknown): value is Termios {
  const t = value as Termios
  return typeof t === 'object' && t !== null && [t.iflag, t.oflag, t.cflag, t.lflag].every(f => Number.isInteger(f) && f >= 0 && f <= 0xffff_ffff) &&
    Array.isArray(t.cc) && t.cc.length === NCCS && t.cc.every(c => Number.isInteger(c) && c >= 0 && c <= 255)
}

export function writeTtyRecord(view: DataView, ptr: number, t: Termios, cols: number, rows: number): void {
  const p = ptr >>> 0
  view.setUint32(p, t.iflag, true)
  view.setUint32(p + 4, t.oflag, true)
  view.setUint32(p + 8, t.cflag, true)
  view.setUint32(p + 12, t.lflag, true)
  for (let i = 0; i < NCCS; i++) view.setUint8(p + 16 + i, t.cc[i]!)
  view.setUint16(p + 48, cols, true)
  view.setUint16(p + 50, rows, true)
}

export function readTtyRecord(view: DataView, ptr: number): Termios {
  const p = ptr >>> 0
  const cc: number[] = []
  for (let i = 0; i < NCCS; i++) cc.push(view.getUint8(p + 16 + i))
  return { iflag: view.getUint32(p, true), oflag: view.getUint32(p + 4, true), cflag: view.getUint32(p + 8, true),
    lflag: view.getUint32(p + 12, true), cc }
}

/** Output processing (OPOST): ONLCR maps NL to CR NL, OCRNL maps CR to NL. */
export function postOutput(t: Termios, bytes: Uint8Array): Uint8Array {
  if (!(t.oflag & OPOST) || !(t.oflag & (ONLCR | OCRNL))) return bytes
  const out: number[] = []
  for (const c of bytes) {
    if (c === 10 && t.oflag & ONLCR) out.push(13, 10)
    else if (c === 13 && t.oflag & OCRNL) out.push(10)
    else out.push(c)
  }
  return Uint8Array.from(out)
}

/** What has been typed of a canonical line that is not whole. */
export interface PendingLine {
  readonly line: Uint8Array
  /** Offsets of the characters in it that would end a line, had they not been typed after VLNEXT. */
  readonly literals: readonly number[]
  /** VLNEXT came last: the next character stands for itself. */
  readonly next: boolean
}
export interface DisciplineResult {
  /** Bytes that become readable, in order. */
  readonly readable: Uint8Array
  /** Offsets into `readable` where an end-of-file mark (VEOF on an empty line) sits. */
  readonly eofs: readonly number[]
  /** Offsets into `readable` where VEOF ended a line without a newline. */
  readonly breaks: readonly number[]
  /** Offsets into `readable` of characters that would end a line, but stand for themselves. */
  readonly literals: readonly number[]
  readonly pending: PendingLine
  /** Terminal output produced by echo, after output processing. */
  readonly echo: Uint8Array
  readonly signals: readonly number[]
  /** An ISIG character without NOFLSH discards all earlier unread input. */
  readonly flush: boolean
}

const isControl = (c: number) => c < 32 || c === 127
const enabled = (t: Termios, index: number, c: number) => t.cc[index] !== 0 && t.cc[index] === c

const endsLine = (t: Termios, c: number): boolean => c === 10 || enabled(t, VEOL, c) || enabled(t, VEOL2, c)

/** Apply input processing, canonical editing, echo and ISIG to newly arrived terminal input. */
export function discipline(t: Termios, pending: PendingLine, input: Uint8Array): DisciplineResult {
  const readable: number[] = [], eofs: number[] = [], breaks: number[] = [], echo: number[] = [], signals: number[] = []
  const literals: number[] = []
  let line = [...pending.line], lineLiterals = [...pending.literals], { next } = pending
  let flush = false
  const canonical = (t.lflag & ICANON) !== 0
  const echoChar = (c: number, literal = false) => {
    if (!(t.lflag & ECHO)) return
    if (t.lflag & ECHOCTL && isControl(c) && c !== 9 && (literal || (c !== 10 && c !== 13))) echo.push(94, c === 127 ? 63 : c + 64)
    else echo.push(c)
  }
  // Erase one character (a UTF-8 sequence) from the line and from the screen.
  const eraseOne = (visual: boolean): boolean => {
    if (!line.length) return false
    let start = line.length - 1
    while (start > 0 && (line[start]! & 0xc0) === 0x80) start--
    const removed = line.splice(start)
    lineLiterals = lineLiterals.filter(at => at < start)
    if (visual && t.lflag & ECHO) {
      const width = t.lflag & ECHOCTL && removed.length === 1 && isControl(removed[0]!) && removed[0] !== 9 ? 2 : 1
      for (let i = 0; i < width; i++) echo.push(8, 32, 8)
    }
    return true
  }
  const take = (c: number, literal: boolean): void => {
    if (line.length === MAX_CANON) return
    if (literal && endsLine(t, c)) lineLiterals.push(line.length)
    line.push(c)
    echoChar(c, literal)
  }
  /** The line, and `end` if a character ended it, can be read. */
  const deliver = (...end: number[]): void => {
    literals.push(...lineLiterals.map(at => at + readable.length))
    readable.push(...line, ...end)
    line = []
    lineLiterals = []
  }
  for (let c of input) {
    if (t.iflag & ISTRIP) c &= 0x7f
    if (next) {
      next = false
      take(c, true)
      continue
    }
    if (c === 13) {
      if (t.iflag & IGNCR) continue
      if (t.iflag & ICRNL) c = 10
    } else if (c === 10 && t.iflag & INLCR) c = 13
    if (t.lflag & ISIG) {
      const signo = enabled(t, VINTR, c) ? SIGINT : enabled(t, VQUIT, c) ? SIGQUIT : enabled(t, VSUSP, c) ? SIGTSTP : 0
      if (signo) {
        signals.push(signo)
        if (!(t.lflag & NOFLSH)) {
          line = []
          lineLiterals = []
          for (const kept of [readable, literals, eofs, breaks]) kept.length = 0
          flush = true
        }
        echoChar(c)
        continue
      }
    }
    if (canonical) {
      if (enabled(t, VERASE, c)) {
        eraseOne(Boolean(t.lflag & ECHOE))
        if (!(t.lflag & ECHOE)) echoChar(c)
        continue
      }
      if (t.lflag & IEXTEN && enabled(t, VWERASE, c)) {
        while (line.length && (line.at(-1) === 32 || line.at(-1) === 9)) eraseOne(Boolean(t.lflag & ECHOE))
        while (line.length && line.at(-1) !== 32 && line.at(-1) !== 9) eraseOne(Boolean(t.lflag & ECHOE))
        continue
      }
      if (enabled(t, VKILL, c)) {
        if (t.lflag & ECHOKE) while (eraseOne(true));
        else {
          line = []
          lineLiterals = []
          echoChar(c)
          if (t.lflag & ECHOK) echo.push(10)
        }
        continue
      }
      if (t.lflag & IEXTEN && enabled(t, VLNEXT, c)) {
        next = true
        // The next character is shown over this one
        if (t.lflag & ECHO && t.lflag & ECHOCTL) echo.push(94, 8)
        continue
      }
      if (t.lflag & IEXTEN && t.lflag & ECHO && enabled(t, VREPRINT, c)) {
        echoChar(c)
        echo.push(10)
        for (const shown of line) echoChar(shown, true)
        continue
      }
      if (enabled(t, VEOF, c)) {
        if (!line.length) eofs.push(readable.length)
        else {
          deliver()
          breaks.push(readable.length)
        }
        continue
      }
      if (endsLine(t, c)) {
        deliver(c)
        if (t.lflag & ECHO || (c === 10 && t.lflag & ECHONL)) echo.push(c)
        continue
      }
      take(c, false)
      continue
    }
    readable.push(c)
    echoChar(c)
  }
  return { readable: Uint8Array.from(readable), eofs, breaks, literals, pending: { line: Uint8Array.from(line), literals: lineLiterals, next }, echo: postOutput(t, Uint8Array.from(echo)), signals, flush }
}

/** Where what has been typed at a terminal waits until it is read. */
export interface TerminalInput {
  readonly length: number
  readonly chunks: () => Iterable<Uint8Array>
  readonly put: (bytes: Uint8Array) => void
  readonly clear: () => void
  /** Who waits for input looks again: something else than its bytes has changed. */
  readonly changed: () => void
}

/** A terminal in a checkpoint, without its input. */
export interface StoredTerminal {
  readonly termios: Termios
  /** The unfinished canonical line. */
  readonly lineBase64: string
  readonly eofs: readonly number[]
  readonly breaks: readonly number[]
  /** Those of its input and of that line, and whether VLNEXT came last (`PendingLine`): where there are any. */
  readonly literals?: readonly number[]
  readonly lineLiterals?: readonly number[]
  readonly next?: true
  /** Where they are not 1. */
  readonly group?: number
  readonly session?: number
}

const NOTHING: PendingLine = { line: new Uint8Array(0), literals: [], next: false }

/** A terminal of a job: the one that the job itself is at, or a pseudo-terminal. */
export class Terminal {
  #termios: Termios
  #pending: PendingLine
  /** Where in the input an end of file lies, and where one ended a line, counted from the next byte that is read. */
  #eofs: number[]
  #breaks: number[]
  #literals: number[]
  /** The process group in its foreground, which takes its signals. 0: none. */
  group: number
  /** The session whose terminal it is, 0: of none. */
  session: number
  /** Its master is closed. */
  gone = false

  constructor(readonly input: TerminalInput, public cols: number, public rows: number, stored: Partial<StoredTerminal> = {}) {
    const { termios = cookedTermios(), lineBase64 = '', eofs = [], breaks = [], literals = [], lineLiterals = [], next = false, group = 1, session = 1 } = stored
    if (!validTermios(termios)) throw new Error('WASI_TERMINAL_INVALID')
    this.#termios = termios
    this.#pending = { line: base64ToBytes(lineBase64), literals: lineLiterals, next }
    this.#eofs = [...eofs]
    this.#breaks = [...breaks]
    this.#literals = [...literals]
    this.group = group
    this.session = session
  }

  snapshot(): StoredTerminal {
    const { line, literals, next } = this.#pending
    return { termios: this.#termios, lineBase64: bytesToBase64(line), eofs: [...this.#eofs], breaks: [...this.#breaks],
      ...(this.#literals.length === 0 ? {} : { literals: [...this.#literals] }), ...(literals.length === 0 ? {} : { lineLiterals: literals }), ...(next ? { next: true } : {}),
      ...(this.group === 1 ? {} : { group: this.group }), ...(this.session === 1 ? {} : { session: this.session }) }
  }

  get termios(): Termios { return this.#termios }
  has(lflag: number): boolean { return (this.#termios.lflag & lflag) !== 0 }
  /** Whether a read that finds nothing waits: not in raw mode with `VMIN` 0. */
  get waits(): boolean { return this.has(ICANON) || this.#termios.cc[VMIN] !== 0 }

  /** What was typed goes through the line discipline: into the input what can be read now. Answers what is echoed, and the signals for the foreground. */
  arrive(bytes: Uint8Array): Pick<DisciplineResult, 'echo' | 'signals'> {
    const { readable, eofs, breaks, literals, pending, echo, signals, flush } = discipline(this.#termios, this.#pending, bytes)
    if (flush) this.#clear()
    const { length } = this.input
    this.#pending = pending
    this.#eofs.push(...eofs.map(at => at + length))
    this.#breaks.push(...breaks.map(at => at + length))
    this.#literals.push(...literals.map(at => at + length))
    if (readable.length > 0) this.input.put(readable)
    if (eofs.length > 0) this.input.changed()
    return { echo, signals }
  }

  /** Whether there is a canonical line that nothing has ended yet. */
  get unfinished(): boolean { return this.#pending.line.length > 0 || this.#pending.next }

  /** Drop that line, as where another takes over the typing. Answers what is echoed. */
  discardLine(): Uint8Array {
    if (!this.unfinished) return new Uint8Array(0)
    this.#pending = NOTHING
    return this.has(ECHO) ? postOutput(this.#termios, Uint8Array.of(10)) : new Uint8Array(0)
  }

  /** How much a read may have now: one line in canonical mode, or the end of the file. */
  readable(): { readonly count: number; readonly eof: boolean } {
    const [end] = this.#eofs, limit = end ?? this.input.length
    if (end === 0) return { count: 0, eof: true }
    if (!this.has(ICANON)) return { count: limit, eof: false }
    const cut = this.#breaks.find(at => at <= limit), most = cut ?? limit
    const literals = new Set(this.#literals)
    let at = 0
    for (const chunk of this.input.chunks()) for (const c of chunk) {
      if (at >= most) break
      at++
      if (endsLine(this.#termios, c) && !literals.has(at - 1)) return { count: at, eof: false }
    }
    return { count: cut ?? end ?? 0, eof: false }
  }
  /** So many bytes were read, or for `null` the end of the file. */
  took(count: number | null): void {
    if (count === null) this.#eofs = this.#eofs.filter(at => at !== 0)
    else if (count > 0) {
      this.#eofs = this.#eofs.map(at => at - count)
      this.#breaks = this.#breaks.map(at => at - count).filter(at => at > 0)
      this.#literals = this.#literals.map(at => at - count).filter(at => at >= 0)
    }
  }

  /** Sets the mode. `flush` discards what was not read (TCSAFLUSH). */
  set(next: Termios, flush: boolean): void {
    // Leaving canonical mode makes the unfinished line readable, and nothing in it is told from the rest any more
    if (this.has(ICANON) && (next.lflag & ICANON) === 0) {
      if (this.#pending.line.length > 0) this.input.put(this.#pending.line)
      this.#pending = NOTHING
      this.#literals = []
    }
    this.#termios = next
    if (flush) { this.#clear(); this.#pending = NOTHING }
    this.input.changed()
  }

  /** Its size. Whether that is another than before. */
  resize(cols: number, rows: number): boolean {
    const changes = cols !== this.cols || rows !== this.rows
    this.cols = cols
    this.rows = rows
    return changes
  }

  /** The most bytes that one byte becomes on its way out (`postOutput`). */
  get grows(): number { return (this.#termios.oflag & (OPOST | ONLCR)) === (OPOST | ONLCR) ? 2 : 1 }

  /** It is the terminal of `session` from here on, with `group` in the foreground. */
  take(session: number, group: number): void { this.session = session; this.group = group }
  /** Its session is no more, or has left it. */
  leave(): void { this.session = this.group = 0 }
  /** Its master is closed: nothing comes from it any more. */
  hangUp(): void {
    this.gone = true
    this.#clear()
    this.#pending = NOTHING
    this.leave()
  }

  #clear(): void {
    this.input.clear()
    this.#eofs = []
    this.#breaks = []
    this.#literals = []
  }
}
