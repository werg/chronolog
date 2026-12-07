/**
 * Redesign authority, Prolly proof, and kernel codec/fuel barrel for Tendriller Workers
 * and constrained edge runtimes (REDESIGN.md §3, §5, §6.5, §12.1, §12.3).
 *
 * Keeps heavy client-only third-party WASM packages out of the Worker bundle while
 * exposing pure-JS Prolly proof verification, Datalog authority presets/evaluator,
 * canonical fact/statement codecs, sovereign fuel metering, and statically bundled
 * 2027-PQ cryptographic jets.
 */

export * from '@chronolog/prolly'
export * from '@chronolog/datalog'
export * from '@chronolog/kernel'

// Explicitly disambiguate the 4 shared fuel symbols (preferring @chronolog/kernel's
// sovereign CostSchedule/UsageVector while also exposing Datalog's fuel symbols under
// explicit Datalog* aliases).
export { DEFAULT_COST_SCHEDULE, computeTotalFuel } from '@chronolog/kernel'
export type { CostSchedule, UsageVector } from '@chronolog/kernel'
export {
  DEFAULT_COST_SCHEDULE as DATALOG_DEFAULT_COST_SCHEDULE,
  computeTotalFuel as computeDatalogFuel,
} from '@chronolog/datalog'
export type {
  CostSchedule as DatalogCostSchedule,
  UsageVector as DatalogUsageVector,
} from '@chronolog/datalog'

import { CryptoSuiteRegistry } from '@chronolog/kernel'

/**
 * Create a Cloudflare Worker execution-tier crypto suite registry that bundles only
 * static PQ jets (ML-DSA-65 + TreeKEM) and fails loudly with `UnsupportedSuiteOnWorkerError`
 * on unrecognized or dynamic WASM suites.
 */
export function createWorkerCryptoSuiteRegistry(): CryptoSuiteRegistry {
  return new CryptoSuiteRegistry('worker')
}
