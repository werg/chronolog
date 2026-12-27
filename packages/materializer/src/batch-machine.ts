/**
 * The instances of a batch program, each called with one message at a time under the meter.
 *
 * **Every call begins with the memory and the globals that the module was compiled with.** So a program keeps nothing from one call to the next, and nothing it could have
 * kept changes an answer or its price. An instance is used again if its memory has not grown, since that can't be taken back; a module that could keep something elsewhere
 * is refused when it is loaded (`WasmInstrumentationOptions.words`).
 *
 * What ends a call without an answer is told apart by who did it, since only what every device sees alike may lead to an outcome:
 * - the program (`Stopped`): its fuel ran out, it trapped, or it answered with something that is no message. The meter, the depth of
 *   calls (`WASM_MAX_CALL_DEPTH`) and the size of the memory are all counted in the module itself, so each engine stops it at one place.
 * - this device (`HostFaultError`): the engine had no room for memory that the program may have (the module's own flag says so, since the
 *   program only sees a trap), its stack was used up, or anything else that is no trap of the program.
 * - a word (batch-words.ts): what it threw is thrown on.
 */
import { instantiateWasm } from '@chronolog/canonical'
import { batchCounters } from './batch-counters.js'
import { BatchMessageError, MAX_BATCH_MESSAGE_BYTES, readAnswer, type BatchAnswer } from './batch-messages.js'
import { Stopped } from './batch-stopped.js'
import { importsOf, PRICE, type Speaker, type WordHost } from './batch-words.js'
import type { PinnedWasm } from './pinned-wasm.js'
import { HostFaultError } from './sandbox-errors.js'
import { isWasmStateGlobal } from './wasm-instrumentation.js'
import { WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT } from './wasm-reader.js'

type Export = (...args: number[]) => unknown
const NOTHING = new Uint8Array(0)

export class BatchMachine implements Speaker {
  host: WordHost | null = null
  said: Uint8Array = NOTHING
  readonly shown = new Set<string>()
  /** What a word threw: the engine hands it through the program's frames as it is. */
  #thrown: { readonly error: unknown } | null = null
  readonly #memory: WebAssembly.Memory
  /** All of its memory. Once that has grown this has no bytes any more. */
  #view: Uint8Array = NOTHING
  /** What is left to spend, while the program doesn't run: the meter in the module is a `bigint`, and slow to get at. */
  #left = 0
  readonly #fuel: WebAssembly.Global
  readonly #depth: WebAssembly.Global
  readonly #refused: WebAssembly.Global
  readonly #globals: readonly WebAssembly.Global[]
  readonly #alloc: Export
  readonly #call: Export

  constructor(program: PinnedWasm) {
    let x: WebAssembly.Exports
    try {
      x = instantiateWasm(program.module, importsOf(this, word => this.#guard(word))).exports
    } catch (error) {
      throw new HostFaultError(`batch program: no instance: ${String(error)}`, { cause: error })
    }
    batchCounters.instances++
    this.#memory = x['memory'] as WebAssembly.Memory
    this.#fuel = x[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
    this.#depth = x[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
    this.#refused = x[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global
    this.#globals = Object.keys(x).filter(isWasmStateGlobal).map(name => x[name] as WebAssembly.Global)
    this.#alloc = x['alloc'] as Export
    this.#call = x['call'] as Export
  }

  get #bytes(): Uint8Array { return this.#view.length === 0 ? this.#view = new Uint8Array(this.#memory.buffer) : this.#view }
  get memoryBytes(): number { return this.#bytes.length }
  /** What it holds now: for one that nobody has called, what each call is to begin with. */
  image(): Image { return { size: this.memoryBytes, parts: partsOf(this.#bytes), globals: this.#globals.map(global => global.value as unknown) } }
  begin({ parts, globals }: Image): void {
    const memory = this.#bytes
    memory.fill(0)
    for (const { at, bytes } of parts) memory.set(bytes, at)
    // Also before the first call: an engine may hand out another NaN than the module says
    this.#globals.forEach((global, i) => { global.value = globals[i] })
    this.#refused.value = 0
    this.said = NOTHING
    this.#thrown = null
  }

  // ---- as a word asks it ----

  #guard<T>(word: () => T): T {
    this.#left = Number(this.#fuel.value as bigint)
    try { return word() } catch (error) {
      this.#thrown = { error }
      throw error
    } finally { this.#fuel.value = BigInt(this.#left) }
  }
  bytes(at: number, size: number): Uint8Array {
    if ((at >>> 0) + (size >>> 0) > this.memoryBytes) throw new Stopped('trap', 'a word about bytes outside the memory')
    return this.#bytes.slice(at >>> 0, (at >>> 0) + (size >>> 0))
  }
  put(at: number, bytes: Uint8Array): void {
    if ((at >>> 0) + bytes.length > this.memoryBytes) throw new Stopped('trap', 'an answer that lies outside the memory')
    this.#bytes.set(bytes, at >>> 0)
  }
  pay(instructions: number): void {
    const price = Math.ceil(instructions), held = this.#left
    batchCounters.charged += Math.min(price, held)
    this.#left = price > held ? -1 : held - price
    if (price > held) throw new Stopped('work', 'its fuel ran out')
  }

  // ---- calls ----

  /** Send a message and read the answer, for at most so many instructions, those of its words and of the message itself among them. */
  call(message: Uint8Array, most: number, host: WordHost | null): { readonly answer: BatchAnswer; readonly instructions: number } {
    this.host = host
    this.shown.clear()
    try {
      const { said, instructions } = this.say(message, most, MAX_BATCH_MESSAGE_BYTES, PRICE.byte)
      // The decoder copies what it hands out, so nothing of the answer lies in the module's memory
      return { answer: readAnswer(said), instructions }
    } catch (error) {
      throw error instanceof BatchMessageError ? new Stopped('message', error.message) : error
    } finally {
      this.host = null
    }
  }

  /** The same for bytes that mean something only to whoever asks. They still lie in the module's memory. */
  say(message: Uint8Array, maxInstructions: number, maxBytes: number, byte = 0): { readonly said: Uint8Array; readonly instructions: number } {
    const most = Math.max(0, Math.floor(maxInstructions))
    this.#left = most
    batchCounters.calls++
    let raw: unknown
    try {
      this.pay(byte * message.length)
      this.#depth.value = 0
      const at = this.#run(() => this.#alloc(message.length))
      if (typeof at !== 'number' || (at >>> 0) + message.length > this.memoryBytes) throw new Stopped('message', 'alloc gave no room')
      this.#bytes.set(message, at >>> 0)
      this.#depth.value = 0
      raw = this.#run(() => this.#call(at, message.length))
      if (typeof raw !== 'bigint') throw new Stopped('message', 'call gave no place')
      const packed = BigInt.asUintN(64, raw), from = Number(packed >> 32n), length = Number(packed & 0xffff_ffffn)
      if (length > maxBytes) throw new Stopped('size', `an answer of ${length} bytes`)
      if (from + length > this.memoryBytes) throw new Stopped('message', 'an answer outside the memory')
      this.pay(byte * length)
      return { said: this.#bytes.subarray(from, from + length), instructions: most - this.#left }
    } finally {
      batchCounters.instructions += most - Math.max(0, this.#left)
      batchCounters.memoryBytes = Math.max(batchCounters.memoryBytes, this.memoryBytes)
    }
  }

  #run(call: () => unknown): unknown {
    this.#fuel.value = BigInt(this.#left)
    try {
      return call()
    } catch (error) {
      if (this.#thrown !== null) throw this.#thrown.error
      if ((this.#refused.value as number) !== 0) throw new HostFaultError('batch program: this device has no more memory', { cause: error })
      if (!(error instanceof WebAssembly.RuntimeError)) throw new HostFaultError(`batch program: ${String(error)}`, { cause: error })
      if ((this.#fuel.value as bigint) < 0n) throw new Stopped('work', 'its fuel ran out')
      throw new Stopped('trap', error.message)
    } finally { this.#left = Number(this.#fuel.value as bigint) }
  }
}

/** What a call begins with. */
interface Image {
  readonly size: number
  /** All of the memory that isn't zero. */
  readonly parts: readonly { readonly at: number; readonly bytes: Uint8Array }[]
  readonly globals: readonly unknown[]
}
/** So many zeros between two parts cost less as a part of one. */
const GAP = 256
function partsOf(memory: Uint8Array): Image['parts'] {
  const parts: { at: number; bytes: Uint8Array }[] = []
  for (let at = 0, from = -1, to = 0; at <= memory.length; at++) {
    if (at < memory.length && memory[at] !== 0) {
      if (from < 0) from = at
      to = at + 1
    } else if (from >= 0 && (at === memory.length || at - to >= GAP)) {
      parts.push({ at: from, bytes: memory.slice(from, to) })
      from = -1
    }
  }
  return parts
}

/** The instances of one module that wait for the next call. More than one there is only while a call makes another, such as a verdict of the same module. */
export class BatchMachines {
  readonly #program: PinnedWasm
  readonly #idle: BatchMachine[] = []
  #image: Image | null = null
  constructor(program: PinnedWasm) { this.#program = program }

  run<T>(call: (machine: BatchMachine) => T): T {
    const machine = this.#idle.pop() ?? new BatchMachine(this.#program)
    const image = this.#image ??= machine.image()
    machine.begin(image)
    try { return call(machine) } finally {
      if (machine.memoryBytes === image.size) this.#idle.push(machine)
    }
  }
  /** Gives them back, and any key in them. */
  forget(): void { this.#idle.length = 0 }
}
