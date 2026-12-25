/**
 * Compares programs of `compilePausing` with the canonical ones: a few in the tests, as many as wanted with
 * `bench/pausing/search.ts`. Each function throws at the first difference.
 */
import { deepStrictEqual } from 'node:assert/strict'
import { instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import { compilePausing, PAUSE_MEMORY, type PausingProgram } from './wasm-pausing.js'
import { randomModule } from './wasm-pausing-programs.fixture.js'
import { tightenWasmModule } from './wasm-tight.js'
import { PausingRunner, type PausedState, type PausingOutcome } from './wasm-pausing-run.fixture.js'

export const OPTIONS = { memoryMaxBytes: 8 << 16, allowWasiImports: true, allowProcImports: true } as const
/** Fuel that most random programs do not use up. */
export const MOST = 20_000n
/** Room for hardly a call on the engine's stack, in units of depth: a program must not be able to tell. */
export const TINY = 3

export interface Seen { status: string; value: unknown; fuel: bigint | null; memory: string; calls: readonly number[] }
export const digest = (bytes: Uint8Array): string => { let h = 0x811c_9dc5; for (const b of bytes) h = Math.imul(h ^ b, 0x0100_0193); return `${bytes.length}:${h >>> 0}` }
const same = (_: string, v: unknown): unknown => typeof v === 'bigint' ? `${v}n` : typeof v === 'number' && (Object.is(v, -0) || !Number.isFinite(v)) ? Object.is(v, -0) ? '-0' : String(v) : v

/**
 * The host's one function: what it is asked and answers is part of what a program does. Where the program may have to wait,
 * `ready` false has the host answer each call only when it comes a second time.
 */
export class Host {
  calls: number[] = []
  #waited = false
  constructor(readonly ready = false) {}
  #answer(x: number): number { this.calls.push(x); return (Math.imul(x, 31) + this.calls.length) | 0 }
  readonly imports = {
    wasi_snapshot_preview1: { host: (x: number): number => this.#answer(x) },
    chronolog_proc: { await_input: (x: number): number => {
      this.#waited = !this.#waited && !this.ready
      return this.#waited ? 0 : this.#answer(x) | 1
    } },
  }
}

export function reference(bytes: Uint8Array, entry: string, args: readonly (number | bigint)[], fuel: bigint, instrument: typeof tightenWasmModule = instrumentWasmModule): Seen {
  const host = new Host(true)
  const e = new WebAssembly.Instance(new WebAssembly.Module(instrument(bytes, OPTIONS).bytes), host.imports).exports as Record<string, WebAssembly.ExportValue>
  const left = e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global, depth = e[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  left.value = fuel
  let status = 'returned', value: unknown
  try { value = (e[entry] as (...a: unknown[]) => unknown)(...args) } catch (error) {
    if (!(error instanceof WebAssembly.RuntimeError)) throw error
    status = (left.value as bigint) <= 0n ? 'fuel_exhausted' : (depth.value as number) > WASM_MAX_CALL_DEPTH ? 'stack_exhausted' : 'trapped'
  }
  return seen(status, value, fuel - (left.value as bigint), e['memory'] as WebAssembly.Memory, host)
}

/** What can be told of a run from outside. Of one whose fuel ran out: that, and what it asked the host before. */
function seen(status: string, value: unknown, fuel: bigint, memory: WebAssembly.Memory, host: Host): Seen {
  const out = status === 'fuel_exhausted'
  return { status, value: JSON.stringify(value, same) ?? 'none', fuel: out ? null : fuel, memory: out ? '' : digest(new Uint8Array(memory.buffer)), calls: host.calls }
}
export const ofRun = (outcome: PausingOutcome & { readonly exports: Record<string, WebAssembly.ExportValue> }, fuel: bigint, host: Host): Seen =>
  seen(outcome.status, outcome.status === 'returned' ? outcome.value : undefined, fuel - ((outcome.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint), outcome.exports[PAUSE_MEMORY] as WebAssembly.Memory, host)

/** Some of `n` places, evenly. */
function* some(n: number, most: number): Generator<number> { for (let i = 0; i < n; i += Math.max(1, Math.ceil(n / most))) yield i }

/**
 * Runs a program that is stopped wherever `stopAt` says, each time to go on in a fresh instance. `slice`: what a resumed
 * program's slice mark is; at -1 it is not asked again. `stack`: how much of the engine's it has. Returns how often it was asked, and the pages it asked for.
 */
function stopping(program: PausingProgram, entry: string, args: readonly (number | bigint)[], fuel: bigint, expected: Seen, stopAt: (poll: number) => boolean, label: string, slice = fuel, stack?: number): { readonly polls: number; readonly misses: number } {
  let polls = 0
  const host = new Host(), runner = new PausingRunner(program, host.imports, () => stopAt(polls++), [], stack)
  let outcome = runner.start(entry, args, fuel, fuel)
  while (outcome.status === 'stopped') outcome = runner.resume(outcome.state, slice)
  deepStrictEqual(ofRun(outcome, fuel, host), expected, label)
  return { polls, misses: runner.misses }
}

/** Runs one of a module's functions at limits from no fuel to `fuel`, and stopped at up to `most` of its stops. Returns how it ends with all of the fuel. */
export function compareCall(bytes: Uint8Array, entry: string, args: readonly (number | bigint)[], fuel: bigint, most = 12): string {
  const program = compilePausing(bytes, OPTIONS), expected = reference(bytes, entry, args, fuel), used = expected.fuel ?? fuel, label = `${entry}(${args.join()})`
  for (const limit of new Set([fuel, 0n, used - 1n, used, used / 2n, used / 7n])) {
    if (limit < 0n) continue
    const host = new Host()
    deepStrictEqual(ofRun(new PausingRunner(program, host.imports).start(entry, args, limit), limit, host), reference(bytes, entry, args, limit), `${label}, fuel ${limit}`)
  }
  const { polls } = stopping(program, entry, args, fuel, expected, () => false, label)
  for (const i of some(polls, most)) stopping(program, entry, args, fuel, expected, poll => poll === i, `${label}, stopped at ${i} of ${polls}`)
  stopping(program, entry, args, fuel, expected, () => false, `${label}, hardly any stack`, fuel, TINY)
  return expected.status
}

/** One random program at 20 fuel limits. Returns how it ended at each. */
export function compareFuels(seed: number): string[] {
  const { bytes, entry, args } = randomModule(seed)
  if (!WebAssembly.validate(bytes)) throw new Error(`the generator's own mistake: ${seed}`)
  const program = compilePausing(bytes, OPTIONS), used = reference(bytes, entry, args, MOST).fuel ?? MOST
  const fuels = new Set([MOST, 0n, 1n, used, used - 1n, used + 1n, used / 2n, used / 3n, ...Array.from({ length: 12 }, (_, i) => used * BigInt(i + 1) / 13n)])
  return [...fuels].filter(fuel => fuel >= 0n).map((fuel, i) => {
    const host = new Host(), expected = reference(bytes, entry, args, fuel), stack = i % 3 === 2 ? TINY : undefined
    deepStrictEqual(ofRun(new PausingRunner(program, host.imports, undefined, [], stack).start(entry, args, fuel), fuel, host), expected, `program ${seed}, fuel ${fuel}, stack ${stack}`)
    return expected.status
  })
}

/** One random program in the tight form of the canonical module, at 20 fuel limits. Returns how it ended at each. */
export function compareTight(seed: number): string[] {
  const { bytes, entry, args } = randomModule(seed), used = reference(bytes, entry, args, MOST).fuel ?? MOST
  const fuels = new Set([MOST, 0n, 1n, used, used - 1n, used + 1n, ...Array.from({ length: 14 }, (_, i) => used * BigInt(i + 1) / 15n)])
  return [...fuels].filter(fuel => fuel >= 0n).map(fuel => {
    const expected = reference(bytes, entry, args, fuel)
    deepStrictEqual(reference(bytes, entry, args, fuel, tightenWasmModule), expected, `program ${seed}, tight, fuel ${fuel}`)
    return expected.status
  })
}

/** One random program stopped at up to 12 places it passes, and at all of them. Returns how many runs were stopped. */
export function compareStops(seed: number): number {
  const { bytes, entry, args } = randomModule(seed), program = compilePausing(bytes, OPTIONS), expected = reference(bytes, entry, args, MOST)
  const run = (stopAt: (poll: number) => boolean, label: string, slice = MOST, stack?: number): number => stopping(program, entry, args, MOST, expected, stopAt, `program ${seed}, ${label}`, slice, stack).polls
  const polls = run(() => false, 'not stopped')
  let runs = 0
  if (run(() => false, 'hardly any stack', MOST, TINY) !== polls) throw new Error(`program ${seed} is asked more or less often with hardly any stack`)
  if (polls > 0 && polls <= 400) { run(() => true, 'stopped everywhere'); runs++ }
  for (const i of some(polls, 12)) {
    run(poll => poll === i, `stopped at ${i} of ${polls}`)
    run(poll => poll === i, `stopped at ${i} of ${polls}, hardly any stack`, MOST, TINY)
    run(poll => poll === i, `stopped at ${i} of ${polls} and not asked again`, -1n)
    runs += 3
  }
  return runs
}

/** One random program whose pages are absent until it asks for them. Returns how often it did, and the bytes of code that prove the checks left out. */
export function comparePages(seed: number): { readonly misses: number; readonly leftOut: number } {
  const { bytes, entry, args } = randomModule(seed), expected = reference(bytes, entry, args, MOST)
  let misses = 0
  const [checked, proved] = (['checked', 'proved'] as const).map(pages => {
    const program = compilePausing(bytes, { ...OPTIONS, pages })
    const run = (stopAt: (poll: number) => boolean, slice = MOST): number => {
      const of = stopping(program, entry, args, MOST, expected, stopAt, `program ${seed}, pages ${pages}`, slice)
      misses += of.misses
      return of.polls
    }
    const polls = run(() => false)
    for (const i of some(polls, 5)) { run(poll => poll === i); run(poll => poll === i, -1n) }
    if (polls > 0 && polls < 200) run(() => true)
    return program.bytes.length
  }) as [number, number]
  return { misses, leftOut: proved - checked }
}

/** The state of one random program at every fifth of its first stops: stopped at all before it, and at none and with hardly any stack. Returns how many were compared. */
export function compareFrames(seed: number): number {
  const { bytes, entry, args } = randomModule(seed), program = compilePausing(bytes, OPTIONS)
  const states = (stopAt: (poll: number) => boolean, stack?: number): PausedState[] => {
    let polls = 0
    const host = new Host(), runner = new PausingRunner(program, host.imports, () => stopAt(polls++), [], stack), out: PausedState[] = []
    for (let outcome = runner.start(entry, args, MOST, MOST); outcome.status === 'stopped'; outcome = runner.resume(outcome.state, MOST)) out.push(outcome.state)
    return out
  }
  const all = states(poll => poll < 40), few = all.map((state, i) => ({ state, i })).filter(({ i }) => i % 5 === 4)
  for (const { state, i } of few) {
    const [alone] = states(poll => poll === i, TINY)
    deepStrictEqual([digest(alone!.frames), alone!.globals, digest(alone!.memory)], [digest(state.frames), state.globals, digest(state.memory)], `program ${seed}, stop ${i}`)
  }
  return few.length
}
