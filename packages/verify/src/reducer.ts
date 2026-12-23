import * as fc from 'fast-check'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
export {
  CHRONOLOG_PROP_QJS_SOURCE,
  putPropQjsEngine,
  verifyReducerPackage,
  type EnsurePropQjsEngineResult,
  type VerifyReducerDerivationOptions,
  type VerifyReducerDerivationResult,
} from '@chronolog/materializer'

// ---------------------------------------------------------------------------
// Host-side fast-check stateful verification helpers (rich shrinking in Vitest)
// ---------------------------------------------------------------------------

export interface PureReducerLike<S extends JsonValue, I extends JsonValue> {
  reduce(state: S, input: I): { readonly ok: true; readonly state: S } | { readonly ok: false; readonly code: string }
}

export interface ReducerInvariantSpec<S extends JsonValue, I extends JsonValue> {
  readonly initialState: S
  readonly inputArbitrary: fc.Arbitrary<I>
  readonly invariants: Readonly<Record<string, (before: S, after: S, input: I, accepted: boolean) => boolean>>
  readonly numRuns?: number
  readonly maxCommands?: number
  readonly seed?: number
}

// A reducer may reuse a result object or mutate a rejected input. Capture each
// transition before the next invocation and keep the generator's inputs intact.
function copy<T extends JsonValue>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

function checkBounds({ numRuns, maxCommands }: { readonly numRuns?: number; readonly maxCommands?: number }): void {
  for (const [name, n] of Object.entries({ numRuns, maxCommands })) {
    if (n !== undefined && (!Number.isSafeInteger(n) || n < 1)) throw new RangeError(`${name} must be a positive integer`)
  }
}

/** Run fast-check stateful property tests with shrinking over a pure reducer function. */
export async function verifyReducerInvariants<S extends JsonValue, I extends JsonValue>(
  reducer: PureReducerLike<S, I>,
  spec: ReducerInvariantSpec<S, I>,
): Promise<void> {
  checkBounds(spec)
  const invEntries = Object.entries(spec.invariants)
  await fc.assert(
    fc.asyncProperty(
      fc.array(spec.inputArbitrary, { minLength: 1, maxLength: spec.maxCommands ?? 25 }),
      async inputs => {
        let state = copy(spec.initialState)
        for (const input of inputs) {
          const r1 = copy(reducer.reduce(copy(state), copy(input)))
          const r2 = reducer.reduce(copy(state), copy(input))
          if (canonicalJson(r1) !== canonicalJson(r2)) {
            throw new Error(`Reducer nondeterminism on input ${canonicalJson(input)}`)
          }
          const next = r1.ok ? r1.state : state
          for (const [name, fn] of invEntries) {
            if (fn(copy(state), copy(next), copy(input), r1.ok) !== true) {
              throw new Error(`Invariant ${name} violated on input ${canonicalJson(input)}`)
            }
          }
          state = next
        }
      },
    ),
    { numRuns: spec.numRuns ?? 100, ...(spec.seed === undefined ? {} : { seed: spec.seed }) },
  )
}

/** Verify two reducer implementations agree bit-for-bit on every generated transition sequence. */
export async function verifyReducerEquivalence<S extends JsonValue, I extends JsonValue>(
  left: PureReducerLike<S, I>,
  right: PureReducerLike<S, I>,
  options: {
    readonly initialState: S
    readonly inputArbitrary: fc.Arbitrary<I>
    readonly numRuns?: number
    readonly maxCommands?: number
    readonly seed?: number
  },
): Promise<void> {
  checkBounds(options)
  await fc.assert(
    fc.asyncProperty(
      fc.array(options.inputArbitrary, { minLength: 1, maxLength: options.maxCommands ?? 25 }),
      async inputs => {
        let stateL = copy(options.initialState)
        let stateR = copy(options.initialState)
        for (const input of inputs) {
          const rL = copy(left.reduce(copy(stateL), copy(input)))
          const rR = right.reduce(copy(stateR), copy(input))
          if (canonicalJson(rL) !== canonicalJson(rR)) {
            throw new Error(`Reducer divergence on input ${canonicalJson(input)}:\nL=${canonicalJson(rL)}\nR=${canonicalJson(rR)}`)
          }
          if (rL.ok && rR.ok) {
            stateL = rL.state
            stateR = copy(rR.state)
          }
        }
      },
    ),
    { numRuns: options.numRuns ?? 100, ...(options.seed === undefined ? {} : { seed: options.seed }) },
  )
}

/** Verify an upgraded reducer accepts and preserves invariants on states produced by the old reducer. */
export async function verifyUpgradeCompatibility<S extends JsonValue, I extends JsonValue>(
  oldReducer: PureReducerLike<S, I>,
  newReducer: PureReducerLike<S, I>,
  options: {
    readonly initialState: S
    readonly inputArbitrary: fc.Arbitrary<I>
    readonly invariants: Readonly<Record<string, (before: S, after: S, input: I, accepted: boolean) => boolean>>
    readonly numRuns?: number
    readonly seed?: number
  },
): Promise<void> {
  checkBounds(options)
  const invEntries = Object.entries(options.invariants)
  if (!invEntries.length) throw new RangeError('An upgrade requires at least one post-upgrade invariant')
  await fc.assert(
    fc.asyncProperty(
      fc.array(options.inputArbitrary, { minLength: 1, maxLength: 12 }),
      fc.array(options.inputArbitrary, { minLength: 1, maxLength: 12 }),
      async (prefix, suffix) => {
        let state = copy(options.initialState)
        for (const input of prefix) {
          const r = oldReducer.reduce(copy(state), copy(input))
          if (r.ok) state = copy(r.state)
        }
        for (const input of suffix) {
          const r = newReducer.reduce(copy(state), copy(input))
          const next = r.ok ? copy(r.state) : state
          for (const [name, fn] of invEntries) {
            if (fn(copy(state), copy(next), copy(input), r.ok) !== true) {
              throw new Error(`Post-upgrade invariant ${name} violated on input ${canonicalJson(input)}`)
            }
          }
          state = next
        }
      },
    ),
    { numRuns: options.numRuns ?? 75, ...(options.seed === undefined ? {} : { seed: options.seed }) },
  )
}
