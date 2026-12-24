/**
 * The call frames of a program that can be stopped (docs/WASM_CONTINUATIONS.md, "Calls nested
 * deeply"). Asyncify writes the frames on the engine's stack to a memory and brings them back. A
 * stop uses that to end a quantum; so does a call for which the stack has no room, which then goes on
 * with an empty one. Both work on whole chunks of the program's calls:
 *
 * - A function with whose frame its chunk would use more than `WASM_CONTINUATION_CHUNK_DEPTH` units
 *   does not run its body: it leaves its arguments in the frame memory and calls `nest`, which runs
 *   the call as the first of a new chunk (`WASM_CONTINUATION_CALL`).
 * - Two chunks fit on the engine's stack. When both are full they are saved here, and the call starts
 *   on an empty stack. Once it returns, the innermost saved chunk is restored and takes its result.
 * - A stop saves the chunks on the stack as they are, and a resume rebuilds exactly those. So which
 *   chunks are saved and when never depends on where quanta end.
 *
 * All depths are counted in the program, never read from an engine, so every device does the same.
 */
import { WASM_MAX_CALL_DEPTH } from './wasm-instrumentation.js'

/** `nest(fn, weight)`: function `fn` of the calling module (its number for `WASM_CONTINUATION_CALL`), of `weight` units, found its chunk full. */
export const WASM_CONTINUATION_NEST_NAME = 'nest'
/** `call(fn)`: calls a function with the arguments in the frame memory, where it leaves the results. */
export const WASM_CONTINUATION_CALL = '__chronolog_continuation_call'
/**
 * The units a function that calls none of the program's may weigh and still run without looking at
 * its chunk: 256 locals. The stack has room for one such frame beyond the chunks.
 */
export const WASM_CONTINUATION_LEAF_DEPTH = 16
/**
 * Depth units of a chunk: a third of what the engine's stack is sure to hold. Two thirds are the
 * program's. The last is for calls the host makes into it (a constructor in `dlopen`), whose frames
 * cannot be saved, since the host's own lie between them. A function that weighs more than a chunk
 * is one by itself.
 */
export const WASM_CONTINUATION_CHUNK_DEPTH = Math.floor((WASM_MAX_CALL_DEPTH - WASM_CONTINUATION_LEAF_DEPTH) / 3)
/**
 * The memory a module's code writes frames to, one chunk at a time. Before them lie the results of a
 * nested call and the arguments of the next, 8 bytes for each of the 1,000 a function may have: apart,
 * since a function that unwinds returns something too, while the arguments wait.
 */
export const WASM_CONTINUATION_FRAME_MEMORY_BYTES = 1 << 22
export const WASM_CONTINUATION_RESULTS = 0
export const WASM_CONTINUATION_ARGUMENTS = 8_000
/** Asyncify's two pointers: the end of the frames written, and of the room for them. */
const HEADER = 16_000
const FRAMES = HEADER + 8
/**
 * What saving a unit of depth and bringing it back costs. Charged when a chunk moves, so a program
 * that has frames moved with little work of its own pays for it. Stops and resumes cost nothing.
 */
export const WASM_CONTINUATION_MOVE_FUEL = 256

/** Chunks of the program's own on the engine's stack at a time. With two, going up and down across a chunk's edge moves nothing. */
const STACK_CHUNKS = 2

const NORMAL = 0, SAVING = 1, RESTORING = 2
/** The quantum's entry, called with its own arguments: the first call of the outermost chunk. */
const ENTRY = -1

interface OpenChunk {
  /** The module of its first call: -1 the main, else a loaded side module's number. */
  readonly module: number
  /** That call's function (`WASM_CONTINUATION_CALL`), or `ENTRY`. */
  readonly fn: number
  /** The units used in it when it last called out of it or stopped. */
  depth: number
}
interface SavedChunk extends OpenChunk {
  readonly frames: Uint8Array
}

/**
 * An image of frames: each chunk's, outermost first, followed by its module and function (each plus
 * one), depth, length and whether it was on the engine's stack. What comes later never moves what
 * is there, so a store shares the pages of the calls further out.
 */
const TRAILER = 20
const sizeOf = (chunk: SavedChunk): number => chunk.frames.length + TRAILER

function encodeFrames(saved: readonly SavedChunk[], live: readonly SavedChunk[]): Uint8Array {
  const chunks = [...saved, ...live]
  const image = new Uint8Array(chunks.reduce((n, chunk) => n + sizeOf(chunk), 0)), view = new DataView(image.buffer)
  let at = 0
  chunks.forEach((chunk, i) => {
    image.set(chunk.frames, at)
    at += chunk.frames.length
    for (const word of [chunk.module + 1, chunk.fn + 1, chunk.depth, chunk.frames.length, i >= saved.length ? 1 : 0]) {
      view.setUint32(at, word, true)
      at += 4
    }
  })
  return image
}

/** The chunks of an image, or null for bytes `encodeFrames` never writes. */
export function decodeFrames(image: Uint8Array): { readonly saved: readonly SavedChunk[]; readonly live: readonly SavedChunk[] } | null {
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength)
  const chunks: SavedChunk[] = []
  let live = 0
  for (let end = image.length; end > 0;) {
    if (end < TRAILER) return null
    const [module, fn, depth, length, open] = [0, 4, 8, 12, 16].map(at => view.getUint32(end - TRAILER + at, true)) as [number, number, number, number, number]
    const start = end - TRAILER - length
    if (start < 0 || length % 4 !== 0 || depth > WASM_MAX_CALL_DEPTH || open > 1) return null
    // The chunks on the stack are the innermost, and only the outermost of all began at the entry
    if (open === 1 && live++ !== chunks.length) return null
    if (start === 0 ? module !== 0 || fn !== 0 : fn === 0) return null
    chunks.push({ module: module - 1, fn: fn - 1, depth, frames: image.subarray(start, start + length) })
    end = start
  }
  if (live === 0 || live > STACK_CHUNKS) return null
  chunks.reverse()
  return { saved: chunks.slice(0, chunks.length - live), live: chunks.slice(chunks.length - live) }
}

type Results = number | bigint | (number | bigint)[] | undefined

interface AsyncifyExports {
  readonly asyncify_get_state: () => number
  readonly asyncify_start_unwind: (data: number) => void
  readonly asyncify_stop_unwind: () => void
  readonly asyncify_start_rewind: (data: number) => void
  readonly asyncify_stop_rewind: () => void
}

export interface FramesHost {
  readonly instance: WebAssembly.Instance
  /** The frame memory the main exports and its side modules import. */
  readonly memory: WebAssembly.Memory
  readonly depth: WebAssembly.Global
  readonly side: (module: number) => WebAssembly.Instance
  /** Calls the quantum's entry. */
  /** A program that may pause in a call (`pausable`) answers later. */
  readonly enter: () => Results | Promise<Results>
  /** The most bytes of frames kept off the engine's stack. */
  readonly maxBytes: number
  /** Pays for moving frames, or ends the run. */
  readonly charge: (fuel: number) => void
  /** Whether the program runs inside a host call, where it cannot stop and no frame moves. */
  readonly nested: () => boolean
  /** Ends the run: its calls nest deeper than there is memory for their frames. */
  readonly exhausted: () => never
  /** Ends the run: the frames are not those of a stop. */
  readonly invalid: () => never
}

/** The calls of one quantum: runs the program from its entry or from a stop's image, to its end or its next stop. */
export class ContinuationFrames {
  readonly #host: FramesHost
  /** Chunks off the engine's stack, and those on it, outermost first. */
  readonly #saved: SavedChunk[] = []
  readonly #live: OpenChunk[] = []
  #savedBytes = 0
  /** The chunks an unwinding stack has saved so far. */
  #unwound: SavedChunk[] = []
  /** After a resume: the chunks still to be rebuilt on the stack. */
  #resuming: readonly SavedChunk[] = []
  /** The call the stack is emptied for; without one it is emptied for a stop. */
  #next: { readonly module: number; readonly fn: number } | undefined

  readonly #asyncify: AsyncifyExports

  constructor(host: FramesHost) {
    this.#host = host
    this.#asyncify = host.instance.exports as unknown as AsyncifyExports
  }

  /** Whether frames are being written, which fails only for a chunk larger than the frame memory. */
  get saving(): boolean { return this.#asyncify.asyncify_get_state() === SAVING }

  /** From here on the program's functions write their frames and return. */
  #unwind(): void {
    const view = new DataView(this.#host.memory.buffer)
    view.setUint32(HEADER, FRAMES, true)
    view.setUint32(HEADER + 4, view.byteLength, true)
    this.#asyncify.asyncify_start_unwind(HEADER)
  }

  /** The innermost chunk on the stack has written all its frames. */
  #collect(): void {
    this.#asyncify.asyncify_stop_unwind()
    const memory = this.#host.memory.buffer
    this.#unwound.unshift({ ...this.#live.pop()!, frames: new Uint8Array(memory).slice(FRAMES, new DataView(memory).getUint32(HEADER, true)) })
  }

  /** Runs a chunk on the stack from its first call or from its frames. */
  #run(chunk: OpenChunk | SavedChunk): Results | Promise<Results> {
    this.#open(chunk)
    return chunk.fn === ENTRY ? this.#host.enter() : this.#call(chunk)
  }

  /** Puts a chunk on the stack, with its frames to be rebuilt when it has any. */
  #open(chunk: OpenChunk | SavedChunk): void {
    this.#live.push({ module: chunk.module, fn: chunk.fn, depth: chunk.depth })
    if ('frames' in chunk) {
      const { buffer } = this.#host.memory
      if (FRAMES + chunk.frames.length > buffer.byteLength) this.#host.invalid()
      new Uint8Array(buffer).set(chunk.frames, FRAMES)
      const view = new DataView(buffer)
      view.setUint32(HEADER, FRAMES + chunk.frames.length, true)
      view.setUint32(HEADER + 4, buffer.byteLength, true)
      this.#asyncify.asyncify_start_rewind(HEADER)
    }
  }

  /** Calls the function a chunk begins with, any but the entry. */
  #call(chunk: OpenChunk | SavedChunk): undefined {
    const { exports } = chunk.module < 0 ? this.#host.instance : this.#host.side(chunk.module)
    ;(exports[WASM_CONTINUATION_CALL] as (fn: number) => void)(chunk.fn)
    return undefined
  }

  /** Runs until the program returns (`value`) or stops (`image`). */
  async run(image?: Uint8Array): Promise<{ readonly value: Results } | { readonly image: Uint8Array }> {
    let value: Results
    if (image === undefined) value = await this.#run({ module: -1, fn: ENTRY, depth: 0 })
    else {
      const frames = decodeFrames(image) ?? this.#host.invalid()
      this.#saved.push(...frames.saved)
      this.#savedBytes = frames.saved.reduce((n, chunk) => n + sizeOf(chunk), 0)
      this.#resuming = frames.live.slice(1)
      value = await this.#run(frames.live[0]!)
    }
    for (;;) {
      if (this.#asyncify.asyncify_get_state() === SAVING) {
        this.#collect()
        const unwound = this.#unwound, next = this.#next
        this.#unwound = []
        this.#next = undefined
        if (next === undefined) return { image: encodeFrames(this.#saved, unwound) }
        this.#saved.push(...unwound)
        this.#savedBytes += unwound.reduce((n, chunk) => n + sizeOf(chunk), 0)
        if (this.#savedBytes > this.#host.maxBytes) this.#host.exhausted()
        this.#host.charge(WASM_CONTINUATION_MOVE_FUEL * unwound.reduce((n, chunk) => n + chunk.depth, 0))
        this.#host.depth.value = 0
        value = await this.#run({ ...next, depth: 0 })
        continue
      }
      // Frames that lead to no stop or call are not a stop's
      if (this.#asyncify.asyncify_get_state() === RESTORING) this.#host.invalid()
      this.#live.pop()
      const outer = this.#saved.pop()
      if (outer === undefined) return { value }
      this.#savedBytes -= sizeOf(outer)
      value = await this.#run(outer)
    }
  }

  /** The `nest` import of `module`. */
  nest(module: number, fn: number, weight: number): void {
    const { depth, nested, exhausted } = this.#host, chunk = this.#live.at(-1)!
    if (this.#asyncify.asyncify_get_state() === RESTORING) {
      // The frames of this chunk are back on the stack
      this.#asyncify.asyncify_stop_rewind()
      const [inner, ...rest] = this.#resuming
      if (inner === undefined) {
        // The call it waits for has returned
        depth.value = chunk.depth
        return
      }
      this.#resuming = rest
      this.#open(inner)
      this.#call(inner)
    } else {
      chunk.depth = depth.value as number
      const used = this.#live.reduce((n, open) => n + open.depth, 0)
      if (used + Math.max(weight, WASM_CONTINUATION_CHUNK_DEPTH) > (nested() ? STACK_CHUNKS + 1 : STACK_CHUNKS) * WASM_CONTINUATION_CHUNK_DEPTH) {
        if (nested()) exhausted()
        this.#next = { module, fn }
        this.#unwind()
        return
      }
      depth.value = 0
      const inner = { module, fn, depth: 0 }
      this.#open(inner)
      this.#call(inner)
    }
    if (this.#asyncify.asyncify_get_state() === NORMAL) {
      this.#live.pop()
      depth.value = chunk.depth
      return
    }
    // The inner chunk is saved; the frames of this one are next
    this.#collect()
    this.#unwind()
  }

  /** Stops the program where it is: `run` returns the image. */
  stop(): void {
    this.#live.at(-1)!.depth = this.#host.depth.value as number
    this.#unwind()
  }

  /** Whether nothing of the host's lies on the stack below the program's calls, so that it can pause where it is. */
  get direct(): boolean { return this.#live.length === 1 && this.#live[0]!.fn === ENTRY }

  /** At a poll: whether the program is back at the stop it resumed from. */
  resumed(): boolean {
    const state = this.#asyncify.asyncify_get_state()
    if (state === NORMAL) return false
    if (state !== RESTORING || this.#resuming.length > 0) this.#host.invalid()
    this.#asyncify.asyncify_stop_rewind()
    return true
  }
}
