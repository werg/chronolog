/**
 * How a run may be done, and who can read its input then (docs/PRIVATE_COMPUTE.md §3.2, §12.7). Every answer comes from the crate `rust/private/runs`, whose laws are
 * proved about the Rust itself; this turns values into canonical JSON and back.
 *
 *   const runs = readRuns(request.runs)                            // or a RunsFormError
 *   const seal = sealFor(floor, runs, runDraftId(draft))           // null: below what this person allows for this data
 *   mayFollow(asked, next)                                         // a redo, a replacement, a resharing, a child
 */
import { compileWasmSync, hostFaultIn, HostFaultError, instantiateWasm, throwHostFault, unpack, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { RUNS_WASM } from './runs-wasm.js'

/** 64 small hex digits. */
export type Id = string
/** The keyholders of an epoch: `3f + 1` of them, of which `f + 1` can read. */
export interface Keepers { readonly epoch: Id; readonly f: number }
export interface TrustedRuns { readonly mode: 'trusted'; readonly executor: Id }
/** In a task: who steps in, in this order. They can read as well. */
export interface StandingRuns extends TrustedRuns { readonly standby: readonly Id[] }
export interface DrawnGroup { readonly n: number; readonly c: number; readonly d: number; readonly class: 'short' | 'steady'; readonly when: 'now' | 'next' }
interface Split {
  readonly mode: 'split'
  readonly redos: number
  /** Whose data it is. */
  readonly owners: readonly Id[]
  /** Which outputs come out, and to whom: `reply`, `log`, or an id. */
  readonly opens: readonly { readonly name: string; readonly to: Id }[]
}
export interface NamedRuns extends Split { readonly scheme: 'rep3-v1'; readonly group: { readonly named: readonly Id[] } }
export interface DrawnRuns extends Split { readonly scheme: 'gr32-v1'; readonly group: { readonly drawn: DrawnGroup } }
export interface KeyedRuns { readonly mode: 'keyed'; readonly scheme: 'bgv-b12'; readonly key: 'own' | { readonly task: Keepers } }
export interface StrictRuns extends Keepers { readonly mode: 'strict' }
/** What a request may say. */
export type Runs = TrustedRuns | NamedRuns | DrawnRuns | KeyedRuns | StrictRuns
/** What a task may say. */
export type TaskRuns = StandingRuns | Exclude<Runs, TrustedRuns>
export type AnyRuns = Runs | TaskRuns
export type Mode = Runs['mode']

/** Who can read, beside those whose data it is: nobody; any `k` of `who`; or any `k` of the `n` seats of a draw, in any one of `redos + 1` draws. */
export type Readers =
  | null
  | { readonly k: number; readonly who: readonly Id[] }
  | { readonly k: number; readonly n: number; readonly of: 'short' | 'steady' | { readonly epoch: Id }; readonly redos: number }

/** `n` seats, `k` of them can read, `2c + 1` compute. `cap`: most seats of one declared provider. `providers`: how many there are at least then; null if no group fills. */
export interface Shape { readonly n: number; readonly c: number; readonly d: number; readonly k: number; readonly cap: number; readonly providers: number | null }

/** One tolerance that a domain offers for drawn groups, with so many tries more (docs/PRIVATE_COMPUTE.md §12.8). */
export interface Offer { readonly colluders: number; readonly dropouts: number; readonly redos: number }

/** What a domain asks at least. `risk5` is the greatest chance at 5% dishonest, in parts of 2^95 as the crate `draw` gives it. `c` says nothing of `trusted`. */
export interface Minimum {
  readonly modes: readonly Mode[]
  readonly c: number
  readonly risk5: bigint
  readonly named: boolean
  readonly providers: number
}
/** Of the pool and the group that a split request would get. */
export interface Seen { readonly risk5: bigint; readonly providers: number }

/** Not one of the forms, or one that can't be. */
export class RunsFormError extends Error {
  readonly code = 'RUNS_FORM' as const
  constructor(what: string, options?: ErrorOptions) {
    super(`RUNS_FORM: ${what}`, options)
    this.name = 'RunsFormError'
  }
}

const OPS = { read_request: 1, read_task: 2, readers: 3, under: 4, may_follow: 5, seal_for: 6, shape: 7, meets: 8, counts: 9, offered: 10 } as const
interface RunsExports {
  readonly memory: WebAssembly.Memory
  runs_alloc(length: number): number
  runs_free(pointer: number, length: number): void
  runs_call(op: number, pointer: number, length: number): number
  runs_out_ptr(): number
  runs_out_len(): number
}
let compiled: WebAssembly.Module | null = null
let loaded: RunsExports | null = null
/** For a runtime that compiles nothing while it runs (workerd): the module that it imported from `@chronolog/derivations/runs.wasm`. */
export function useRunsModule(module: WebAssembly.Module): void {
  compiled = module
  loaded = null
}

function ask(op: keyof typeof OPS, input: unknown): unknown {
  let text: Uint8Array
  try { text = utf8(canonicalJson(input as JsonValue)) } catch (error) {
    throwHostFault(error)
    throw new RunsFormError(`${op}: no JSON within the limits`, { cause: error })
  }
  let answer: string | null
  try {
    const m = loaded ??= instantiateWasm(compiled ??= compileWasmSync(unpack(RUNS_WASM), 'runs')).exports as unknown as RunsExports
    const at = m.runs_alloc(text.length)
    new Uint8Array(m.memory.buffer, at >>> 0, text.length).set(text)
    const code = m.runs_call(OPS[op], at, text.length)
    m.runs_free(at, text.length)
    answer = code === 0 ? new TextDecoder().decode(new Uint8Array(m.memory.buffer, m.runs_out_ptr() >>> 0, m.runs_out_len() >>> 0).slice()) : null
  } catch (cause) {
    // Whatever stopped halfway isn't used again. The module refuses what it can't read, so a trap is no answer about the input
    loaded = null
    throw hostFaultIn(cause) ?? new HostFaultError(`runs.wasm: ${op}: ${String(cause)}`, { cause })
  }
  if (answer === null) throw new RunsFormError(`${op}: not in the form`)
  return JSON.parse(answer) as unknown
}

/** `value` as the `runs` of a request, or a `RunsFormError`. */
export function readRuns(value: unknown): Runs {
  ask('read_request', value)
  return structuredClone(value) as Runs
}
/** `value` as the `runs` of a standing task: a trusted one says who stands by. */
export function readTaskRuns(value: unknown): TaskRuns {
  ask('read_task', value)
  return structuredClone(value) as TaskRuns
}
export const readersOf = (runs: AnyRuns): Readers => ask('readers', runs) as Readers
/** Whether nobody can read under `a`, alone or with others, who couldn't under `b`. Of two ways it may be no both times. */
export const noWeaker = (a: AnyRuns, b: AnyRuns): boolean => ask('under', [a, b]) as boolean
/** Whether what was asked for as `from` may go on as `to`: nobody new can read, and as many may be away. */
export const mayFollow = (from: AnyRuns, to: AnyRuns): boolean => ask('may_follow', [from, to]) as boolean
/** A claim counts only in the mode that was asked for. */
export const claimCounts = (runs: AnyRuns, mode: Mode): boolean => ask('counts', { mode, runs }) as boolean
/** The seats of a group that `colluders` can't read and that works without `dropouts`; null if there is none. */
export const shapeOf = (withstand: { readonly colluders: number; readonly dropouts: number }): Shape | null =>
  ask('shape', { colluders: withstand.colluders, dropouts: withstand.dropouts }) as Shape | null

/** The first of `offers`, which are four at most, that withstands what is wanted. Null: none does. Two people whose wishes no offer tells apart get the same. */
export function offerFor(offers: readonly Offer[], wanted: { readonly colluders: number; readonly dropouts: number }): Offer | null {
  const at = ask('offered', { offers: offers.map(o => [o.colluders, o.dropouts, o.redos]), wanted: { colluders: wanted.colluders, dropouts: wanted.dropouts } }) as number | null
  return at === null ? null : offers[at]!
}

const SEAL = Symbol('only sealFor')
/** What an input is sealed under. Only `sealFor` makes one, so whoever takes it knows that the floor was asked. */
export class SealContext {
  /** The draft id, which the box is bound to. */
  readonly draft: Id
  constructor(made: typeof SEAL, draft: Id) {
    if (made !== SEAL) throw new TypeError('A SealContext comes from sealFor')
    this.draft = draft
  }
}
/** `floor`: the ways that this person allows for this kind of data. Null where `runs` lets somebody read who couldn't under any of them; then the person is asked. */
export function sealFor(floor: readonly AnyRuns[], runs: AnyRuns, draft: Id): SealContext | null {
  const given = ask('seal_for', { asked: runs, draft, floor }) as Id | null
  return given === null ? null : new SealContext(SEAL, given)
}

/** Whether a request is at or above what a domain asks. */
export function meetsMinimum({ modes, c, risk5, named, providers }: Minimum, runs: AnyRuns, seen: Seen): boolean {
  const allows = (mode: Mode): boolean => modes.includes(mode)
  return ask('meets', {
    min: { c, keyed: allows('keyed'), named, providers, risk5: risk5.toString(), split: allows('split'), strict: allows('strict'), trusted: allows('trusted') },
    runs,
    seen: { providers: seen.providers, risk5: seen.risk5.toString() },
  }) as boolean
}
