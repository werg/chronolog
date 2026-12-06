import { UNMETERED_FUEL } from './wasm-sandbox.js'
import type { FuelPolicy, ReducersConfig, TopicBinding } from '@chronolog/protocol'
import { CONTROL_INHERITED_MAX_FUEL, isControlTopic } from '@chronolog/protocol'

/**
 * Fuel policy resolution (`$reducers` fuel-policy schema v1).
 *
 * Every invocation of a binding (`reduce`, `query`, `authorize`, `verify`, `admit`, `onConflict`,
 * `describe`) runs under ONE budget for the whole top-level invocation: its nested `ctx.query()`
 * calls (whatever their own bindings say), host bridges, SQLite and WASM all charge the same meter.
 * There is no per-call or per-query cap.
 *
 * - `'inherit'` (or no `fuel`): metered at genesis `limits.maxFuel`; on a control topic (`$*`), at
 *   `min(limits.maxFuel, CONTROL_INHERITED_MAX_FUEL)`.
 * - `{ mode: 'metered', max }`: metered at `max`.
 * - `{ mode: 'unmetered' }`: unmetered, when the binding's resolved module hash is explicitly
 *   listed on `$reducers.unmetered`; otherwise metered as `'inherit'`.
 *
 * The policy is part of `$reducers` state, so it changes at its canonical log position, like a
 * reducer upgrade, and `$seals` can freeze it (`paths: { $reducers: { unmetered: 'frozen' } }`).
 */
export type ResolvedFuel =
  | { readonly mode: 'metered'; readonly max: number }
  | { readonly mode: 'unmetered' }

/** The CAS reference a binding's module resolves to (`$reducers.imports` alias or a direct ref). */
export function resolvedModuleRef(config: ReducersConfig, binding: Pick<TopicBinding, 'module'>): string {
  return Object.hasOwn(config.imports, binding.module) ? config.imports[binding.module]! : binding.module
}

const allowlists = new WeakMap<ReducersConfig, ReadonlySet<string>>()

/** True when `ref` may run unmetered under `config` (explicitly on `$reducers.unmetered`). */
export function mayRunUnmetered(config: ReducersConfig, ref: string): boolean {
  const list = config.unmetered
  if (list === undefined || list.length === 0) return false
  let set = allowlists.get(config)
  if (set === undefined) { set = new Set(list); allowlists.set(config, set) }
  return set.has(ref)
}

/** The budget an invocation of `binding` runs under (see the module comment). */
export function resolveFuel(config: ReducersConfig, binding: TopicBinding, genesisMaxFuel: number, topic: string): ResolvedFuel {
  const policy: FuelPolicy = binding.fuel ?? 'inherit'
  const inherited: ResolvedFuel = { mode: 'metered', max: isControlTopic(topic) ? Math.min(genesisMaxFuel, CONTROL_INHERITED_MAX_FUEL) : genesisMaxFuel }
  if (policy === 'inherit') return inherited
  if (policy.mode === 'metered') return { mode: 'metered', max: policy.max }
  return mayRunUnmetered(config, resolvedModuleRef(config, binding)) ? { mode: 'unmetered' } : inherited
}

/** Shared top-level invocation policy for reducers and the pinned interpretation program. */
export function invocationFuel(config: ReducersConfig, binding: TopicBinding, genesisMaxFuel: number,
  topic: string, verificationMaxFuel?: number): { readonly maxFuel: number; readonly unmetered?: true; readonly perfLabel: string } {
  const fuel = resolveFuel(config, binding, genesisMaxFuel, topic)
  if (verificationMaxFuel !== undefined && (fuel.mode === 'unmetered' || fuel.max > verificationMaxFuel))
    throw new Error('OBSERVATION_KERNEL_UNBOUNDED_FUEL')
  const ref = resolvedModuleRef(config, binding)
  const perfLabel = `${ref.startsWith('cas:sha256-') ? ref.slice(11, 19) : ref}:${binding.export ?? 'default'}`
  return fuel.mode === 'metered' ? { maxFuel: fuel.max, perfLabel } : { maxFuel: UNMETERED_FUEL, unmetered: true, perfLabel }
}
