/** The program of `compilePausing` against the canonical one: from start to end, at every fuel, and stopped anywhere. */
import { describe, expect, it } from 'vitest'
import { instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import { compilePausing, PAUSE_MEMORY } from './wasm-pausing.js'
import { assemble, PROGRAM, randomProgram } from './wasm-deep-calls-test-programs.js'
import { randomModule } from './wasm-pausing-programs.fixture.js'
import { PausingRunner, type PausedState, type PausingOutcome } from './wasm-pausing-run.fixture.js'

const OPTIONS = { memoryMaxBytes: 4 << 16, allowWasiImports: true } as const
const PROGRAMS = Number(process.env['PAUSING_PROGRAMS'] ?? 120), FIRST = Number(process.env['PAUSING_FIRST'] ?? 0)
const MOST = 20_000n

interface Seen { status: string; value: unknown; fuel: bigint | null; memory: string; globals: string; calls: readonly number[] }
const digest = (bytes: Uint8Array): string => { let h = 0x811c_9dc5; for (const b of bytes) h = Math.imul(h ^ b, 0x0100_0193); return `${bytes.length}:${h >>> 0}` }
const same = (_: string, v: unknown): unknown => typeof v === 'bigint' ? `${v}n` : typeof v === 'number' && (Object.is(v, -0) || !Number.isFinite(v)) ? Object.is(v, -0) ? '-0' : String(v) : v

/** The host's one function: what it is asked and answers is part of what a program does. */
class Host {
  calls: number[] = []
  readonly imports = { wasi_snapshot_preview1: { host: (x: number): number => { this.calls.push(x); return (Math.imul(x, 31) + this.calls.length) | 0 } } }
}

function reference(bytes: Uint8Array, entry: string, args: readonly (number | bigint)[], fuel: bigint): Seen {
  const host = new Host()
  const e = new WebAssembly.Instance(new WebAssembly.Module(instrumentWasmModule(bytes, OPTIONS).bytes), host.imports).exports as Record<string, WebAssembly.ExportValue>
  const left = e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global, depth = e[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  left.value = fuel
  let status = 'returned', value: unknown
  try { value = (e[entry] as (...a: unknown[]) => unknown)(...args) } catch (error) {
    if (!(error instanceof WebAssembly.RuntimeError)) throw error
    status = (left.value as bigint) <= 0n ? 'fuel_exhausted' : (depth.value as number) > WASM_MAX_CALL_DEPTH ? 'stack_exhausted' : 'trapped'
  }
  return seen(status, value, fuel - (left.value as bigint), e['memory'] as WebAssembly.Memory, null, host)
}

/** What can be told of a run from outside. Of one whose fuel ran out: that, and what it asked the host before. */
function seen(status: string, value: unknown, fuel: bigint, memory: WebAssembly.Memory, globals: string | null, host: Host): Seen {
  const out = status === 'fuel_exhausted'
  return { status, value: JSON.stringify(value, same) ?? 'none', fuel: out ? null : fuel, memory: out ? '' : digest(new Uint8Array(memory.buffer)), globals: globals ?? '', calls: host.calls }
}
const ofRun = (outcome: PausingOutcome & { readonly exports: Record<string, WebAssembly.ExportValue> }, fuel: bigint, host: Host): Seen =>
  seen(outcome.status, outcome.status === 'returned' ? outcome.value : undefined, fuel - ((outcome.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint), outcome.exports[PAUSE_MEMORY] as WebAssembly.Memory, null, host)

describe('the pausing pass', () => {
  it('runs random programs as the canonical module does, at any fuel', () => {
    const ends: Record<string, number> = {}
    for (let seed = FIRST; seed < FIRST + PROGRAMS; seed++) {
      const { bytes, entry, args } = randomModule(seed)
      if (!WebAssembly.validate(bytes)) throw new Error(`the generator's own mistake: ${seed}`)
      const program = compilePausing(bytes, OPTIONS)
      const full = reference(bytes, entry, args, MOST)
      const used = full.fuel ?? MOST
      const fuels = new Set([MOST, 0n, 1n, used, used - 1n, used + 1n, used / 2n, used / 3n, ...Array.from({ length: 12 }, (_, i) => used * BigInt(i + 1) / 13n)])
      for (const fuel of fuels) {
        if (fuel < 0n) continue
        const host = new Host(), runner = new PausingRunner(program, host.imports)
        const expected = reference(bytes, entry, args, fuel)
        ends[expected.status] = (ends[expected.status] ?? 0) + 1
        expect(ofRun(runner.start(entry, args, fuel), fuel, host), `program ${seed}, fuel ${fuel}`).toEqual(expected)
      }
    }
    if (PROGRAMS >= 100) for (const status of ['returned', 'trapped', 'fuel_exhausted']) expect(ends[status], status).toBeGreaterThan(0)
    console.log('ends', JSON.stringify(ends))
  }, 600_000)

  it('ends the same when it is stopped wherever it can be, each time in a fresh instance', () => {
    let stops = 0, deepest = 0, whole = 0
    for (let seed = FIRST; seed < FIRST + PROGRAMS; seed++) {
      const { bytes, entry, args } = randomModule(seed)
      const program = compilePausing(bytes, OPTIONS), expected = reference(bytes, entry, args, MOST)
      /** `slice`: what a resumed program's slice mark is; at -1 it is not asked again. */
      const run = (stopAt: (poll: number) => boolean, label: string, slice = MOST): number => {
        let polls = 0
        const host = new Host(), runner = new PausingRunner(program, host.imports, () => stopAt(polls++))
        let outcome = runner.start(entry, args, MOST, MOST)
        while (outcome.status === 'stopped') {
          stops++
          deepest = Math.max(deepest, outcome.state.frames.length)
          outcome = runner.resume(outcome.state, slice)
        }
        expect(ofRun(outcome, MOST, host), `program ${seed}, ${label}`).toEqual(expected)
        return polls
      }
      const polls = run(() => false, 'not stopped')
      if (polls === 0) continue
      whole++
      const few = polls <= 400
      if (few) run(() => true, 'stopped everywhere')
      for (let i = 0; i < polls; i += Math.max(1, Math.ceil(polls / 12))) {
        run(poll => poll === i, `stopped at ${i} of ${polls}`)
        run(poll => poll === i, `stopped at ${i} of ${polls} and not asked again`, -1n)
      }
    }
    expect(stops).toBeGreaterThan(PROGRAMS)
    console.log('stops', stops, 'programs that stop', whole, 'largest frames', deepest)
  }, 600_000)

  it('writes the same frames at a stop whether it was stopped before or not', () => {
    let compared = 0
    for (let seed = FIRST; seed < FIRST + PROGRAMS / 4; seed++) {
      const { bytes, entry, args } = randomModule(seed), program = compilePausing(bytes, OPTIONS)
      const states = (stopAt: (poll: number) => boolean): PausedState[] => {
        let polls = 0
        const host = new Host(), runner = new PausingRunner(program, host.imports, () => stopAt(polls++)), out: PausedState[] = []
        for (let outcome = runner.start(entry, args, MOST, MOST); outcome.status === 'stopped'; outcome = runner.resume(outcome.state, MOST)) out.push(outcome.state)
        return out
      }
      const all = states(poll => poll < 40)
      all.forEach((state, i) => {
        if (i % 5 !== 4) return
        const [alone] = states(poll => poll === i)
        expect(digest(alone!.frames), `program ${seed}, stop ${i}`).toBe(digest(state.frames))
        expect(alone!.globals).toEqual(state.globals)
        expect(digest(alone!.memory)).toBe(digest(state.memory))
        compared++
      })
    }
    expect(compared).toBeGreaterThan(PROGRAMS / 4)
  }, 300_000)

  it('refuses frames that are none of its own', () => {
    for (let seed = 0, seen = 0; seen < 5; seed++) {
      const { bytes, entry, args } = randomModule(seed), program = compilePausing(bytes, OPTIONS)
      let polls = 0
      const runner = new PausingRunner(program, new Host().imports, () => polls++ >= 4)
      const outcome = runner.start(entry, args, MOST, MOST)
      if (outcome.status !== 'stopped') continue
      seen++
      const { state } = outcome, { frames } = state
      const changed = (at: number, value: number): Uint8Array => { const copy = frames.slice(); new DataView(copy.buffer).setUint32(copy.length - at, value, true); return copy }
      const words = new Uint8Array(12)
      for (const [name, bad] of Object.entries({
        'no such function': changed(4, 1000), 'no such place': changed(8, 100_000), 'a frame too many': new Uint8Array([...words, ...frames]),
        'cut off': frames.slice(4), 'nothing': new Uint8Array(0), 'of another function': changed(4, (new DataView(frames.buffer).getUint32(frames.length - 4, true) + 1) % program.functions),
      })) expect(() => runner.resume({ ...state, frames: bad }, MOST), `program ${seed}: ${name}`).toThrow('PAUSING_FRAMES_INVALID')
      expect(runner.resume(state, MOST).status).toBe('stopped')
    }
  })

  /** Every way `call` can go: at `fuels`, and stopped at up to `most` of its stops. Returns the outcome with all the fuel. */
  const both = (bytes: Uint8Array, entry: string, args: readonly (number | bigint)[], fuel: bigint, most = 12): string => {
    const program = compilePausing(bytes, OPTIONS), expected = reference(bytes, entry, args, fuel)
    const used = expected.fuel ?? fuel
    for (const limit of [fuel, 0n, used - 1n, used, used / 2n, used / 7n]) {
      const host = new Host()
      if (limit >= 0n) expect(ofRun(new PausingRunner(program, host.imports).start(entry, args, limit), limit, host), `${entry}(${args.join()}), fuel ${limit}`).toEqual(reference(bytes, entry, args, limit))
    }
    const run = (stopAt: (poll: number) => boolean): number => {
      let polls = 0
      const host = new Host(), runner = new PausingRunner(program, host.imports, () => stopAt(polls++))
      let outcome = runner.start(entry, args, fuel, fuel)
      while (outcome.status === 'stopped') outcome = runner.resume(outcome.state, fuel)
      expect(ofRun(outcome, fuel, host), `${entry}(${args.join()}), stopped`).toEqual(expected)
      return polls
    }
    const polls = run(() => false)
    for (let i = 0; i < polls; i += Math.max(1, Math.ceil(polls / most))) run(poll => poll === i)
    return expected.status
  }

  it('counts the depth of calls as the canonical module does, also where the program is resumed', () => {
    const bytes = assemble(PROGRAM)
    for (const [entry, args, end] of [
      ['sum', [1000], 'returned'], ['sum', [1023], 'returned'], ['sum', [1024], 'stack_exhausted'], ['sum', [100_000], 'stack_exhausted'], ['fib', [12], 'returned'],
      ['even', [901n], 'returned'], ['even', [5000n], 'stack_exhausted'], ['table', [2], 'returned'], ['table', [3], 'trapped'], ['ping', [300, 1.5, 0.25], 'returned'],
      ['edge', [40, 9], 'returned'], ['mark', [500], 'returned'], ['crash', [700], 'trapped'], ['size', [], 'returned'], ['grow', [], 'returned'],
    ] as const) expect(both(bytes, entry, args, 200_000n, 8), `${entry}(${args.join()})`).toBe(end)
  }, 60_000)

  it('runs programs that nest calls at random as the canonical module does', () => {
    for (let seed = 1; seed <= 25; seed++) {
      const { text, call } = randomProgram(seed), bytes = assemble(text)
      for (const depth of [3, 40]) { const { name, args } = call(depth); both(bytes, name, args, 30_000n, 6) }
    }
  }, 60_000)
})
