// A call that reads content this device does not hold, or loads a library that is not compiled yet,
// pauses the program until it is there, and is then made again: nothing the step did before is repeated (docs/WASI_PROCESSES.md, "Loading packages
// and drive files"). The engine keeps the stack (`WebAssembly.Suspending`, `WebAssembly.promising`:
// Chrome 137, Firefox 153, Safari 27, Node 24); where it cannot, the step starts again instead.

import { compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import { HostFaultError, WasmContinuationPagesMissingError } from './sandbox-errors.js'
import { callsWithPlaces, placesOf, placesWithin } from './wasm-call-places.js'
import { offeredCalls } from './wasm-call-types.js'
import { PAUSE_MODULE } from './wasm-pausing.js'

/**
 * The calls that may pause for content. Made again, each must do what it would have done the first time: it changes
 * nothing of the host's before it has read all it reads. What it charged is given back here. Any other call that misses
 * content ends the attempt.
 */
const READING: Readonly<Record<string, readonly string[]>> = {
  wasi_snapshot_preview1: ['fd_pread', 'fd_read', 'fd_readdir', 'path_filestat_get', 'path_open', 'path_readlink'],
  wasi_ext: ['path_stat', 'posix_spawn', 'proc_exec'],
  // Loads a library: it changes nothing before all it needs is read and compiled
  env: ['dlopen'],
}
/** Of each place that a call touches, how much is brought here before it begins, and of how many buffers. For what it still lacks then, the attempt ends. */
const PLACE_BYTES = 1024 * 1024, PLACE_BUFFERS = 1024

interface PausingCall { readonly module: string; readonly name: string; readonly params: string; readonly reading: boolean }
/** Every call that may pause: those above, and before it begins each whose places in the memory are known. */
const pausingCalls = (): readonly PausingCall[] => {
  const params = new Map(offeredCalls('resident').map(({ module, name, params }) => [`${module}.${name}`, params]))
  const reading = Object.entries(READING).flatMap(([module, names]) => names.map(name => `${module}.${name}`))
  return [...new Set([...callsWithPlaces().map(call => call.join('.')), ...reading])].map(call => {
    const dot = call.indexOf('.')
    return { module: call.slice(0, dot), name: call.slice(dot + 1), params: call === 'env.dlopen' ? 'ii' : params.get(call)!, reading: reading.includes(call) }
  })
}
/** What the host answers for a call that has to be made again: no errno is negative. */
export const AGAIN = -(2 ** 31)

type Call = (...args: unknown[]) => unknown
type Entry = (...args: (number | bigint)[]) => number | bigint | (number | bigint)[] | undefined
interface StackSwitching {
  readonly Suspending?: new (call: () => Promise<void>) => WebAssembly.ImportValue
  readonly promising?: (entry: Entry) => (...args: Parameters<Entry>) => Promise<ReturnType<Entry>>
  readonly SuspendError?: new (message: string) => Error
}
const engine = WebAssembly as unknown as StackSwitching

/** Whether this engine can pause a program in a call. */
export const canPause = (): boolean => engine.Suspending !== undefined && engine.promising !== undefined

/** `entry`, which may pause while it runs. An engine that then does not keep the stack is the device's failure: a program cannot cause it. */
export const pausable: NonNullable<StackSwitching['promising']> = entry => {
  const run = engine.promising!(entry)
  return (...args) => run(...args).catch((error: unknown) => {
    if (engine.SuspendError === undefined || !(error instanceof engine.SuspendError)) throw error
    throw new HostFaultError('wasm continuation: the engine could not pause a program', { cause: error })
  })
}

export interface PausedReads {
  /** After a call failed with `error`: whether the program can wait here for what it lacks. The loading then has begun. */
  readonly pauses: (error: unknown) => boolean
  /** The memory of a program of which pages may be absent: a page that is not here fails what touches it. */
  readonly memory: () => { readonly view: DataView; readonly touch: (at: number, length: number) => void } | undefined
  /** Ends when the call can be made again, or fails with what then ends the attempt. */
  readonly loaded: () => Promise<void>
  /** What gives back all that a call charges from here on. */
  readonly mark: () => () => void
}

/** `imports` for a program entered through `pausable`, whose calls pause for what they lack. */
export function pausingImports(imports: WebAssembly.Imports, reads: PausedReads): WebAssembly.Imports {
  const calls = callsHere()
  // Only the engine's own calls may lie between the program and where it pauses, so what asks for
  // the pause is Wasm: a loop around the host's call, which is an ordinary one until it lacks something.
  const { exports } = instantiatePauses(signaturesOf(calls), {
    host: Object.fromEntries(calls.map(({ module, name, reading }, i) => {
      const call = imports[module]?.[name] as Call | undefined, places = placesOf(module, name)
      return [`${i}`, (...args: unknown[]) => {
        const memory = places === undefined ? undefined : reads.memory()
        // A page that is missing in the middle of the call would have it do twice what it did before
        if (memory !== undefined) {
          try {
            const { view, touch } = memory
            for (const [from, to] of placesWithin(places!(args.map(Number), view, PLACE_BUFFERS), view.byteLength)) touch(from, Math.min(to - from, PLACE_BYTES))
          } catch (error) {
            if (!reads.pauses(error)) throw error
            return AGAIN
          }
        }
        if (!reading) return call!(...args)
        const back = reads.mark()
        try { return call!(...args) } catch (error) {
          if (error instanceof WasmContinuationPagesMissingError || !reads.pauses(error)) throw error
          back()
          return AGAIN
        }
      }]
    })),
    pause: { loaded: new engine.Suspending!(reads.loaded) },
  })
  const out: Record<string, WebAssembly.ModuleImports> = { ...imports }
  calls.forEach(({ module, name }, i) => { if (imports[module]?.[name] !== undefined) out[module] = { ...out[module], [name]: exports[`${i}`]! } })
  return out
}
let callsThatPause: readonly PausingCall[] | undefined
const callsHere = (): PausingCall[] => [...(callsThatPause ??= pausingCalls()), { module: PAUSE_MODULE, name: 'miss', params: 'i', reading: false }]
const signaturesOf = (calls: readonly PausingCall[]): Signature[] => calls.map(({ module, params }) => ({ params, answers: module !== PAUSE_MODULE }))

let pauseModule: WebAssembly.Module | undefined
/** `answers`: the program takes what the host answers. A missing page has no answer. */
interface Signature { readonly params: string; readonly answers: boolean }

/** The module is ours and always the same, so what fails here is the device, never the program. */
function instantiatePauses(signatures: readonly Signature[], imports: WebAssembly.Imports): WebAssembly.Instance {
  try { return instantiateWasm(pauseModule ??= compileWasmSync(pauseModuleBytes(signatures), 'paused-reads'), imports) } catch (error) {
    throw new HostFaultError('wasm continuation: the engine could not instantiate the calls that pause', { cause: error })
  }
}

/** For each signature a function that makes `host.<i>` until it answers something else than `AGAIN`, with `pause.loaded` between. */
function pauseModuleBytes(signatures: readonly Signature[]): Uint8Array {
  const count = signatures.length
  const u32 = (n: number): number[] => n < 0x80 ? [n] : [(n & 0x7f) | 0x80, ...u32(n >>> 7)]
  const sized = (bytes: readonly number[]): number[] => [...u32(bytes.length), ...bytes]
  const list = (items: readonly (readonly number[])[]): number[] => [...u32(items.length), ...items.flat()]
  const name = (text: string): number[] => sized([...text].map(c => c.charCodeAt(0)))
  const section = (id: number, items: readonly (readonly number[])[]): number[] => [id, ...sized(list(items))]
  const I32 = 0x7f, I64 = 0x7e
  const type = (params: string, answers: boolean): number[] => [0x60, ...list([...params].map(c => [c === 'i' ? I32 : I64])), ...(answers ? [1, I32] : [0])]
  const body = ({ params, answers }: Signature, i: number): number[] => {
    const answer = params.length
    return sized([1, 1, I32, // one local: the answer
      0x03, 0x40, // loop
      ...[...params].flatMap((_, at) => [0x20, at]), 0x10, i, 0x22, answer, // answer = host.<i>(params)
      0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x47, 0x04, 0x40, ...(answers ? [0x20, answer] : []), 0x0f, 0x0b, // if (answer != AGAIN) return answer
      0x10, count, 0x0c, 0, 0x0b, // pause.loaded(); continue
      0x00, 0x0b])
  }
  return new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    // What the host is, for each what the program sees, and `loaded`
    ...section(1, [...signatures.map(({ params }) => type(params, true)), ...signatures.map(({ params, answers }) => type(params, answers)), [0x60, 0, 0]]),
    ...section(2, [...signatures.map((_, i) => [...name('host'), ...name(`${i}`), 0, i]), [...name('pause'), ...name('loaded'), 0, 2 * count]]),
    ...section(3, signatures.map((_, i) => [count + i])),
    ...section(7, signatures.map((_, i) => [...name(`${i}`), 0, count + 1 + i])),
    ...section(10, signatures.map(body))])
}
/** The module that calls pause with. */
export const pausingModule = (): Uint8Array => pauseModuleBytes(signaturesOf(callsHere()))
