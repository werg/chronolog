import type { FuelPolicy, ReducersConfig, TopicBinding } from '@chronolog/protocol'
import { CONTROL_INHERITED_MAX_FUEL, isControlTopic } from '@chronolog/protocol'
import { STANDARD_MODULE_IMPORTS } from './std-modules.js'
import { STD_MODULE_HASH_HISTORY } from './std/hash-history.js'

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
 * - `{ mode: 'unmetered' }`: unmetered, when the binding's resolved module hash is a standard
 *   module or listed on `$reducers.unmetered`; otherwise metered as `'inherit'`.
 *
 * The policy is part of `$reducers` state, so it changes at its canonical log position, like a
 * reducer upgrade, and `$seals` can freeze it (`paths: { $reducers: { unmetered: 'frozen' } }`).
 */
export type ResolvedFuel =
  | { readonly mode: 'metered'; readonly max: number }
  | { readonly mode: 'unmetered' }

/**
 * Standard-module hashes that may run unmetered without being listed: every `chronolog/*` source
 * this release ships plus every earlier release's (append-only history), so a log's policy
 * resolves identically on every Chronolog version that can replay it.
 */
export const IMPLICITLY_UNMETERED: ReadonlySet<string> = new Set([
  ...STD_MODULE_HASH_HISTORY,
  ...Object.values(STANDARD_MODULE_IMPORTS),
])

/** The CAS reference a binding's module resolves to (`$reducers.imports` alias or a direct ref). */
export function resolvedModuleRef(config: ReducersConfig, binding: Pick<TopicBinding, 'module'>): string {
  return Object.hasOwn(config.imports, binding.module) ? config.imports[binding.module]! : binding.module
}

const allowlists = new WeakMap<ReducersConfig, ReadonlySet<string>>()

/** True when `ref` may run unmetered under `config` (standard module or on `$reducers.unmetered`). */
export function mayRunUnmetered(config: ReducersConfig, ref: string): boolean {
  if (IMPLICITLY_UNMETERED.has(ref)) return true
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
