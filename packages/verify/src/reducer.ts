import * as fc from 'fast-check'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
export {
  CHRONOLOG_PROP_QJS_SOURCE,
  propQjsSourceDigest,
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

/** Run fast-check stateful property tests with shrinking over a pure reducer function. */
export function verifyReducerInvariants<S extends JsonValue, I extends JsonValue>(
  reducer: PureReducerLike<S, I>,
  spec: ReducerInvariantSpec<S, I>,
): void {
  const invEntries = Object.entries(spec.invariants)
  fc.assert(
    fc.property(
      fc.array(spec.inputArbitrary, { minLength: 1, maxLength: spec.maxCommands ?? 25 }),
      inputs => {
        let state = JSON.parse(JSON.stringify(spec.initialState)) as S
        for (const input of inputs) {
          const r1 = reducer.reduce(JSON.parse(JSON.stringify(state)) as S, input)
          const r2 = reducer.reduce(JSON.parse(JSON.stringify(state)) as S, input)
          if (canonicalJson(r1) !== canonicalJson(r2)) {
            throw new Error(`Reducer nondeterminism on input ${canonicalJson(input)}`)
          }
          const next = r1.ok ? r1.state : state
          for (const [name, fn] of invEntries) {
            if (!fn(state, next, input, r1.ok)) {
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
export function verifyReducerEquivalence<S extends JsonValue, I extends JsonValue>(
  left: PureReducerLike<S, I>,
  right: PureReducerLike<S, I>,
  options: {
    readonly initialState: S
    readonly inputArbitrary: fc.Arbitrary<I>
    readonly numRuns?: number
    readonly maxCommands?: number
    readonly seed?: number
  },
): void {
  fc.assert(
    fc.property(
      fc.array(options.inputArbitrary, { minLength: 1, maxLength: options.maxCommands ?? 25 }),
      inputs => {
        let stateL = JSON.parse(JSON.stringify(options.initialState)) as S
        let stateR = JSON.parse(JSON.stringify(options.initialState)) as S
        for (const input of inputs) {
          const rL = left.reduce(stateL, input)
          const rR = right.reduce(stateR, input)
          if (canonicalJson(rL) !== canonicalJson(rR)) {
            throw new Error(`Reducer divergence on input ${canonicalJson(input)}:\nL=${canonicalJson(rL)}\nR=${canonicalJson(rR)}`)
          }
          if (rL.ok && rR.ok) {
            stateL = rL.state
            stateR = rR.state
          }
        }
      },
    ),
    { numRuns: options.numRuns ?? 100, ...(options.seed === undefined ? {} : { seed: options.seed }) },
  )
}

/** Verify an upgraded reducer accepts and preserves invariants on states produced by the old reducer. */
export function verifyUpgradeCompatibility<S extends JsonValue, I extends JsonValue>(
  oldReducer: PureReducerLike<S, I>,
  newReducer: PureReducerLike<S, I>,
  options: {
    readonly initialState: S
    readonly inputArbitrary: fc.Arbitrary<I>
    readonly invariants: Readonly<Record<string, (before: S, after: S, input: I, accepted: boolean) => boolean>>
    readonly numRuns?: number
    readonly seed?: number
  },
): void {
  const invEntries = Object.entries(options.invariants)
  fc.assert(
    fc.property(
      fc.array(options.inputArbitrary, { minLength: 1, maxLength: 12 }),
      fc.array(options.inputArbitrary, { minLength: 1, maxLength: 12 }),
      (prefix, suffix) => {
        let state = JSON.parse(JSON.stringify(options.initialState)) as S
        for (const input of prefix) {
          const r = oldReducer.reduce(state, input)
          if (r.ok) state = r.state
        }
        for (const input of suffix) {
          const r = newReducer.reduce(state, input)
          const next = r.ok ? r.state : state
          for (const [name, fn] of invEntries) {
            if (!fn(state, next, input, r.ok)) {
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
