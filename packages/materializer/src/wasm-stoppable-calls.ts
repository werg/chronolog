/**
 * The calls of a program made by `compilePausing` in one instance: run from an entry or from the
 * frames of a stop until it returns or stops again (docs/OWN_PAUSING.md).
 */
import { compileWasm, instantiateWasm } from '@chronolog/canonical'
import { WASM_DEPTH_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import {
  PAUSE_CALLEES, PAUSE_FRAMES, PAUSE_FRAMES_BASE, PAUSE_FRAMES_END, PAUSE_FUNCTIONS, PAUSE_LIMIT, PAUSE_MODULE, PAUSE_STACK_DEPTH, PAUSE_TAG,
  pauseResume, pauseReturn, type PausingCode, type PausingFrame,
} from './wasm-pausing.js'

export type CallResults = number | bigint | (number | bigint)[] | undefined
type Exports = Readonly<Record<string, WebAssembly.ExportValue>>
/** One of the program's own exports. */
type Entry = (...args: (number | bigint)[]) => CallResults
/** How the host enters it. */
type Enter = (entry: Entry) => (...args: (number | bigint)[]) => CallResults | Promise<CallResults>

interface ResumeForm { readonly module: WebAssembly.Module; readonly callees: readonly number[] }

/** A program with the forms of its functions that begin at a frame, made when one is first needed and kept for all its instances. */
export class StoppableProgram {
  readonly #forms = new Map<number, Promise<ResumeForm>>()
  constructor(readonly code: PausingCode) {}
  form(number: number): Promise<ResumeForm> {
    let form = this.#forms.get(number)
    if (form === undefined) {
      const { bytes, callees } = this.code.resumeModule([number])
      form = compileWasm(bytes, 'wasm-continuation-resumed').then(module => ({ module, callees }))
      this.#forms.set(number, form)
      // One that this device could not compile now may be compiled later
      form.catch(() => { this.#forms.delete(number) })
    }
    return form
  }
}

/** What Typescript's own declarations of WebAssembly lack. */
const { Exception } = WebAssembly as unknown as { readonly Exception: new (tag: unknown, payload: readonly unknown[]) => { is(tag: unknown): boolean } }

/** The depth that code gets which the host calls while the program is in a host call: of a stack that has as much left. */
export const HOST_CALLED_DEPTH = PAUSE_STACK_DEPTH / 2

export interface StoppableInstance {
  readonly exports: Exports
  /** What the program was instantiated with: its resumed functions call the same. */
  readonly imports: WebAssembly.Imports
  readonly program: StoppableProgram
  /** The functions whose resumed form is in the instance. */
  readonly loaded: Set<number>
}

export class StoppableCalls {
  readonly #at: StoppableInstance
  readonly #stack: number
  /** The frames that are not on the engine's stack, outermost first. */
  readonly #aside: PausingFrame[] = []
  /** Their depth. */
  #below = 0
  /** Set by the host when it tells the program to stop. */
  stopping = false

  /** `hostCalls`: whether the host calls code of the program's from within its calls, which needs room above them. */
  constructor(at: StoppableInstance, hostCalls: boolean) {
    this.#at = at
    this.#stack = hostCalls ? PAUSE_STACK_DEPTH - HOST_CALLED_DEPTH : PAUSE_STACK_DEPTH
  }

  #setAside(frames: readonly PausingFrame[]): void { for (const frame of frames) { this.#aside.push(frame); this.#below += frame.weight } }

  #global(name: string): WebAssembly.Global { return this.#at.exports[name] as WebAssembly.Global }

  isStop(error: unknown): boolean { return error instanceof Exception && error.is(this.#at.exports[PAUSE_TAG]) }

  /** The frames the program has just written. */
  #written(): PausingFrame[] {
    const { buffer } = this.#at.exports[PAUSE_FRAMES] as WebAssembly.Memory
    return this.#at.program.code.frames(new Uint8Array(buffer).slice(PAUSE_FRAMES_BASE, this.#global(PAUSE_FRAMES_END).value as number))
  }

  /** Puts the resumed form of these functions into the instance. */
  async #load(numbers: ReadonlySet<number>): Promise<void> {
    const { exports, imports, program, loaded } = this.#at
    const forms = await Promise.all([...numbers].filter(n => !loaded.has(n)).map(async n => ({ n, form: await program.form(n) })))
    for (const { n, form } of forms) {
      const callees: Record<string, WebAssembly.ExportValue> = {}
      for (const c of form.callees) callees[c] = (exports[PAUSE_CALLEES] as WebAssembly.Table).get(c) as WebAssembly.ExportValue
      instantiateWasm(form.module, { ...imports, [PAUSE_MODULE]: exports, [PAUSE_FUNCTIONS]: callees })
      loaded.add(n)
    }
  }

  /** Goes on with the innermost frames: half a stack of them, so that a program that goes up and down moves few. */
  async #goOn(wrap: Enter): Promise<CallResults> {
    const { exports, program } = this.#at, on: PausingFrame[] = [], end = this.#global(PAUSE_FRAMES_END)
    let height = 0
    do { const frame = this.#aside.pop()!; on.push(frame); height += frame.weight } while (this.#aside.length > 0 && height + this.#aside.at(-1)!.weight <= this.#stack / 2)
    this.#below -= height
    const memory = new Uint8Array((exports[PAUSE_FRAMES] as WebAssembly.Memory).buffer)
    // The results of a call that has returned lie there already
    let at = end.value as number
    const top = program.code.frames(memory.slice(PAUSE_FRAMES_BASE, at))
    for (const { bytes } of on) { memory.set(bytes, at); at += bytes.length }
    end.value = at
    await this.#load(new Set([...top, ...on].map(f => f.number)))
    const { results } = on.at(-1)!
    this.#global(WASM_DEPTH_GLOBAL_EXPORT).value = this.#below
    this.#global(PAUSE_LIMIT).value = Math.min(this.#below + this.#stack, program.code.maxDepth)
    return wrap(exports[this.#aside.length === 0 ? pauseResume(results) : pauseReturn(results)] as Entry)()
  }

  /**
   * Runs `from`, an entry of the program or the frames it goes on from (`PausingCode.unpackFrames`), until the program returns
   * (`value`) or was told to stop (`frames`, packed). When the stack is full its frames are set aside and the innermost come
   * back, and the same when those have returned. `wrap`: how the host enters it.
   */
  async run(from: { readonly entry: Entry; readonly args: readonly (number | bigint)[] } | Uint8Array, wrap: Enter): Promise<{ readonly value: CallResults } | { readonly frames: Uint8Array }> {
    const { code } = this.#at.program
    this.#global(PAUSE_FRAMES_END).value = PAUSE_FRAMES_BASE
    this.#global(PAUSE_LIMIT).value = Math.min(this.#stack, code.maxDepth)
    let start = from instanceof Uint8Array ? null : from
    if (from instanceof Uint8Array) this.#setAside(code.frames(from))
    for (;;) {
      try {
        const value = await (start === null ? this.#goOn(wrap) : wrap(start.entry)(...start.args))
        if (this.#aside.length === 0) return { value }
      } catch (error) {
        if (!this.isStop(error)) throw error
        this.#setAside(this.#written())
        this.#global(PAUSE_FRAMES_END).value = PAUSE_FRAMES_BASE
        if (this.stopping) return { frames: code.packFrames(joined(this.#aside)) }
      }
      start = null
    }
  }

  /** Runs code of the program's that the host calls from within a call of the program's. It cannot be set aside: `tooDeep` ends one that nests deeper than there is room for. */
  within<T>(call: () => T, tooDeep: () => never): T {
    const depth = this.#global(WASM_DEPTH_GLOBAL_EXPORT), limit = this.#global(PAUSE_LIMIT), before = { depth: depth.value as number, limit: limit.value as number }
    depth.value = 0
    limit.value = HOST_CALLED_DEPTH
    let result: T
    try { result = call() } catch (error) { if (this.isStop(error)) return tooDeep(); throw error }
    depth.value = before.depth
    limit.value = before.limit
    return result
  }
}

/** Frames as they lie in memory, innermost first. */
function joined(frames: readonly PausingFrame[]): Uint8Array {
  const out = new Uint8Array(frames.reduce((n, f) => n + f.bytes.length, 0))
  let at = 0
  for (let i = frames.length - 1; i >= 0; i--) { out.set(frames[i]!.bytes, at); at += frames[i]!.bytes.length }
  return out
}
