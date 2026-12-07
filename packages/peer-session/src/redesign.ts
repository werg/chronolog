/**
 * Unified Redesign barrel exporting `RedesignHostService`, `RedesignSession`,
 * Prolly trees & pure-JS proofs, Datalog authority, core kernel, and derivations.
 */

export * from './redesign-session.js'
export * from './redesign-authority.js'
export * from '@chronolog/prolly'
export * from '@chronolog/datalog'
export * from '@chronolog/kernel'
export * from '@chronolog/derivations'

// Disambiguate the 4 shared fuel symbols (preferring @chronolog/kernel's sovereign
// CostSchedule/UsageVector while exposing Datalog's fuel symbols under Datalog* aliases).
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
