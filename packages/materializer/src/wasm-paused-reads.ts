// A call that reads content this device does not hold, or loads a library that is not compiled yet,
// pauses the program until it is there, and is then made again: nothing the step did before is repeated (docs/WASI_PROCESSES.md, "Loading packages
// and drive files"). The engine keeps the stack (`WebAssembly.Suspending`, `WebAssembly.promising`:
// Chrome 137, Firefox 153, Safari 27, Node 24); where it cannot, the step starts again instead.

import { compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import { HostFaultError } from './sandbox-errors.js'

/**
 * The calls that may pause, with their parameters as in `wasm-call-types.ts`. Made again, each must do
 * what it would have done the first time: it changes nothing of the host's before it has read all it
 * reads. What it charged is given back here. Any other call that misses content ends the attempt.
 */
const PAUSING_CALLS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  wasi_snapshot_preview1: {
    fd_pread: 'iiiIi', fd_read: 'iiii', fd_readdir: 'iiiIi', path_filestat_get: 'iiiii', path_open: 'iiiiiIIii', path_readlink: 'iiiiii',
  },
  wasi_ext: { path_stat: 'iiiii' },
  // Loads a library: it changes nothing before all it needs is read and compiled
  env: { dlopen: 'ii' },
}
/** What the host answers for a call that has to be made again: no errno is negative. */
const AGAIN = -(2 ** 31)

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
  /** Ends when the call can be made again, or fails with what then ends the attempt. */
  readonly loaded: () => Promise<void>
  /** The program's counter. */
  readonly fuel: () => WebAssembly.Global
}

/** `imports` for a program entered through `pausable`, whose reading calls pause. */
export function pausingImports(imports: WebAssembly.Imports, reads: PausedReads): WebAssembly.Imports {
  const calls = Object.entries(PAUSING_CALLS).flatMap(([module, names]) =>
    Object.entries(names).map(([name, params]) => ({ module, name, params, call: imports[module]?.[name] as Call | undefined })))
  // Only the engine's own calls may lie between the program and where it pauses, so what asks for
  // the pause is Wasm: a loop around the host's call, which is an ordinary one until it lacks something.
  const { exports } = instantiatePauses(calls.map(({ params }) => params), {
    host: Object.fromEntries(calls.map(({ call }, i) => [`${i}`, (...args: unknown[]) => {
      const counter = reads.fuel(), before = counter.value as bigint
      try { return call!(...args) } catch (error) {
        if (!reads.pauses(error)) throw error
        counter.value = before
        return AGAIN
      }
    }])),
    pause: { loaded: new engine.Suspending!(reads.loaded) },
  })
  const out: Record<string, WebAssembly.ModuleImports> = { ...imports }
  calls.forEach(({ module, name, call }, i) => { if (call !== undefined) out[module] = { ...out[module], [name]: exports[`${i}`]! } })
  return out
}

let pauseModule: WebAssembly.Module | undefined

/** The module is ours and always the same, so what fails here is the device, never the program. */
function instantiatePauses(signatures: readonly string[], imports: WebAssembly.Imports): WebAssembly.Instance {
  try { return instantiateWasm(pauseModule ??= compilePauseModule(signatures), imports) } catch (error) {
    throw new HostFaultError('wasm continuation: the engine could not instantiate the calls that pause', { cause: error })
  }
}

/** For each signature a function that makes `host.<i>` until it answers something else than `AGAIN`, with `pause.loaded` between. */
function compilePauseModule(signatures: readonly string[]): WebAssembly.Module {
  const count = signatures.length
  const u32 = (n: number): number[] => n < 0x80 ? [n] : [(n & 0x7f) | 0x80, ...u32(n >>> 7)]
  const sized = (bytes: readonly number[]): number[] => [...u32(bytes.length), ...bytes]
  const list = (items: readonly (readonly number[])[]): number[] => [...u32(items.length), ...items.flat()]
  const name = (text: string): number[] => sized([...text].map(c => c.charCodeAt(0)))
  const section = (id: number, items: readonly (readonly number[])[]): number[] => [id, ...sized(list(items))]
  const I32 = 0x7f, I64 = 0x7e
  const body = (params: string, i: number): number[] => {
    const answer = params.length
    return sized([1, 1, I32, // one local: the answer
      0x03, 0x40, // loop
      ...[...params].flatMap((_, at) => [0x20, at]), 0x10, i, 0x22, answer, // answer = host.<i>(params)
      0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x47, 0x04, 0x40, 0x20, answer, 0x0f, 0x0b, // if (answer != AGAIN) return answer
      0x10, count, 0x0c, 0, 0x0b, // pause.loaded(); continue
      0x00, 0x0b])
  }
  return compileWasmSync(new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, [...signatures.map(params => [0x60, ...list([...params].map(c => [c === 'i' ? I32 : I64])), 1, I32]), [0x60, 0, 0]]),
    ...section(2, [...signatures.map((_, i) => [...name('host'), ...name(`${i}`), 0, i]), [...name('pause'), ...name('loaded'), 0, count]]),
    ...section(3, signatures.map((_, i) => [i])),
    ...section(7, signatures.map((_, i) => [...name(`${i}`), 0, count + 1 + i])),
    ...section(10, signatures.map(body))]), 'paused-reads')
}
