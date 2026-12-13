/**
 * Terminal mode and line discipline for `wasi_ext.tty_get` / `tty_set` (`chronolog-tty/v1`).
 *
 * The host owns a process's terminal: its size comes from the terminal (`proc-tree` `resize`), its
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
export const NOFLSH = 0x80, ECHOCTL = 0x200, ECHOKE = 0x800, IEXTEN = 0x8000
export const VINTR = 0, VQUIT = 1, VERASE = 2, VKILL = 3, VEOF = 4, VTIME = 5, VMIN = 6
export const VSTART = 8, VSTOP = 9, VSUSP = 10, VEOL = 11, VWERASE = 14, VEOL2 = 16
const B38400 = 0xf, CS8 = 0x30, CREAD = 0x80
const SIGINT = 2, SIGQUIT = 3, SIGTSTP = 20
const MAX_CANON = 4095

/** The mode a fresh Linux tty starts in (`stty sane`). */
export function cookedTermios(): Termios {
  const cc = new Array<number>(NCCS).fill(0)
  Object.assign(cc, { [VINTR]: 3, [VQUIT]: 0x1c, [VERASE]: 0x7f, [VKILL]: 0x15, [VEOF]: 4, [VMIN]: 1,
    [VSTART]: 0x11, [VSTOP]: 0x13, [VSUSP]: 0x1a, [VWERASE]: 0x17 })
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

export interface DisciplineResult {
  /** Bytes that become readable, in order. */
  readonly readable: Uint8Array
  /** Offsets into `readable` where an end-of-file mark (VEOF on an empty line) sits. */
  readonly eofs: readonly number[]
  /** Offsets into `readable` where VEOF ended a line without a newline. */
  readonly breaks: readonly number[]
  /** The unfinished canonical line. */
  readonly line: Uint8Array
  /** Terminal output produced by echo, after output processing. */
  readonly echo: Uint8Array
  readonly signals: readonly number[]
  /** An ISIG character without NOFLSH discards all earlier unread input. */
  readonly flush: boolean
}

const isControl = (c: number) => c < 32 || c === 127
const enabled = (t: Termios, index: number, c: number) => t.cc[index] !== 0 && t.cc[index] === c

/** Apply input processing, canonical editing, echo and ISIG to newly arrived terminal input. */
export function discipline(t: Termios, pending: Uint8Array, input: Uint8Array): DisciplineResult {
  const readable: number[] = [], eofs: number[] = [], breaks: number[] = [], echo: number[] = [], signals: number[] = []
  let line = [...pending]
  let flush = false
  const canonical = (t.lflag & ICANON) !== 0
  const echoChar = (c: number) => {
    if (!(t.lflag & ECHO)) return
    if (t.lflag & ECHOCTL && isControl(c) && c !== 9 && c !== 10 && c !== 13) echo.push(94, c === 127 ? 63 : c + 64)
    else echo.push(c)
  }
  // Erase one character (a UTF-8 sequence) from the line and from the screen.
  const eraseOne = (visual: boolean): boolean => {
    if (!line.length) return false
    let start = line.length - 1
    while (start > 0 && (line[start]! & 0xc0) === 0x80) start--
    const removed = line.splice(start)
    if (visual && t.lflag & ECHO) {
      const width = t.lflag & ECHOCTL && removed.length === 1 && isControl(removed[0]!) && removed[0] !== 9 ? 2 : 1
      for (let i = 0; i < width; i++) echo.push(8, 32, 8)
    }
    return true
  }
  for (let c of input) {
    if (t.iflag & ISTRIP) c &= 0x7f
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
          readable.length = 0
          eofs.length = 0
          breaks.length = 0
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
          echoChar(c)
          if (t.lflag & ECHOK) echo.push(10)
        }
        continue
      }
      if (enabled(t, VEOF, c)) {
        if (!line.length) eofs.push(readable.length)
        else {
          readable.push(...line)
          breaks.push(readable.length)
        }
        line = []
        continue
      }
      if (c === 10 || enabled(t, VEOL, c) || enabled(t, VEOL2, c)) {
        readable.push(...line, c)
        line = []
        if (t.lflag & ECHO || (c === 10 && t.lflag & ECHONL)) echo.push(c)
        continue
      }
      if (line.length < MAX_CANON) {
        line.push(c)
        echoChar(c)
      }
      continue
    }
    readable.push(c)
    echoChar(c)
  }
  return { readable: Uint8Array.from(readable), eofs, breaks, line: Uint8Array.from(line), echo: postOutput(t, Uint8Array.from(echo)), signals, flush }
}
