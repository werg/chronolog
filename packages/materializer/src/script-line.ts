import { decodeUtf8 } from '@chronolog/canonical'

/** The bytes at the beginning of a file that say how it starts. */
export const SCRIPT_HEAD = 256
/** So many scripts may stand before a program, each the interpreter of the one before. */
export const MAX_SCRIPTS = 5

const HASH = 0x23, BANG = 0x21, NEWLINE = 0x0a
const isBlank = (byte: number): boolean => byte === 0x20 || byte === 0x09

export interface ScriptLine {
  /** The interpreter as it is written. */
  readonly interpreter: string
  /** The rest of the line, if there is any. */
  readonly argument?: string
}

/** Whether a file that begins so is a script for the kernel. */
const isScript = (head: Uint8Array): boolean => head[0] === HASH && head[1] === BANG
/** Whether it is one of Linux's executables. */
const isElf = (head: Uint8Array): boolean => head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46
/** Whether a file that begins so has another program started in its place. */
export const startsAnother = (head: Uint8Array): boolean => isScript(head) || isElf(head)

/**
 * The first line of a script, of which `head` is the first `SCRIPT_HEAD` bytes: Linux's `load_script` (`fs/binfmt_script.c` of 6.8), of which
 * `proofs/system/core/src/script.rs` is the other copy. Null: it names no interpreter, or not within these bytes. Undefined: that is no UTF-8.
 */
export function scriptLine(head: Uint8Array): ScriptLine | null | undefined {
  if (!isScript(head)) return null
  const last = SCRIPT_HEAD - 1, bytes = new Uint8Array(SCRIPT_HEAD)
  bytes.set(head.subarray(0, SCRIPT_HEAD))
  /** Where from `at` to `to`, both looked at, `is` holds first; -1 for nowhere. */
  const first = (at: number, to: number, is: (byte: number) => boolean): number => {
    for (; at <= to; at++) if (is(bytes[at]!)) return at
    return -1
  }
  const written = (byte: number): boolean => !isBlank(byte), ends = (byte: number): boolean => isBlank(byte) || byte === 0
  // A zero ends the search for the line's end, too
  let end = first(0, last, byte => byte === NEWLINE || byte === 0)
  if (end < 0 || bytes[end] === 0) {
    const name = first(2, last, written)
    if (name < 0 || first(name, last, ends) < 0) return null
    end = last
  }
  while (isBlank(bytes[end - 1]!)) end--
  const name = first(2, end, written)
  if (name < 0 || name === end) return null
  const after = first(name, end, ends), argument = after < 0 || bytes[after] === 0 ? -1 : first(after, end, written)
  bytes[end] = 0
  if (argument >= 0) bytes[after] = 0
  const text = (at: number): string => decodeUtf8(bytes.subarray(at, first(at, last, byte => byte === 0)))
  try { return { interpreter: text(name), ...(argument < 0 ? {} : { argument: text(argument) }) } } catch { return undefined }
}

/** The arguments with which the interpreter of a script starts that was called as `path` with `args`. */
export const scriptArguments = ({ interpreter, argument }: ScriptLine, path: string, args: readonly string[]): string[] =>
  [interpreter, ...(argument === undefined ? [] : [argument]), path, ...args.slice(1)]

const ACCES = 2, INVAL = 28, LOOP = 32, NOENT = 44, NOEXEC = 45

/** The command that starts ELF files, with the arguments that glibc's takes. */
const ELF_LOADER = '/bin/ld.so'

/** Where a host looks for what a process starts. */
export interface ProgramFiles<Place, Program extends object> {
  /** What is at `named`, counted from the directory of the process, or an errno. `interpreter`: a script names it, and then it has to have the execute right whatever it is. */
  readonly find: (named: string, interpreter: boolean) => Place | number
  /** The program there, or the head of a file that may be run and `startsAnother`, or an errno. */
  readonly read: (place: Place) => { readonly program: Program } | { readonly head: Uint8Array; /** What it is called by. */ readonly path: string } | number
}

/**
 * The program that a process starts by `named` with `args`, and the arguments that it gets, or an errno: `#!` and ELF files are done here (docs/WASI_PROCESSES.md, "Scripts").
 * What is wrong with a script comes before what is wrong with its interpreter, and that before their number, as on Linux.
 */
export function programOf<Place, Program extends object>(named: string, args: readonly string[], { find, read }: ProgramFiles<Place, Program>): { readonly program: Program; readonly place: Place; readonly args: readonly string[] } | number {
  for (let scripts = 0, elf = false; ; scripts++) {
    // No name at all is the directory, as Linux finds the interpreter of a file that is `#!` and no more
    const place = scripts > 0 && named === '' ? ACCES : find(named, scripts > 0)
    // Without the command, an ELF file is one for another machine
    if (typeof place === 'number') return elf && place === NOENT ? NOEXEC : place
    if (scripts > MAX_SCRIPTS) return LOOP
    const found = read(place)
    if (typeof found === 'number') return found
    if ('program' in found) return { program: found.program, place, args }
    elf = isElf(found.head)
    if (elf) {
      args = [ELF_LOADER, '--argv0', args[0] ?? found.path, found.path, ...args.slice(1)]
      named = ELF_LOADER
      continue
    }
    const line = scriptLine(found.head)
    if (line === null) return NOEXEC
    if (line === undefined) return INVAL
    args = scriptArguments(line, found.path, args)
    named = line.interpreter
  }
}
