import { bytesToHex } from '@chronolog/canonical'
import type { LogGenesis } from '@chronolog/protocol'
import type { KernelOperationInput } from './kernel.js'
/** Version-one bounded verification profile. Limits are protocol values, not producer hints. */
export const OBSERVATION_LIMITS = Object.freeze({
  maxOperations: 1024,
  maxHistoryBytes: 16 * 1024 * 1024,
  maxProofFuel: 8_000_000,
  replayFuelMultiplier: 16384,
})
export function observationVerificationBudget(maxFuel: number): number {
  return Math.min(Number.MAX_SAFE_INTEGER, maxFuel * OBSERVATION_LIMITS.replayFuelMultiplier)
}

/** Conservative bound for replay, contributor-prefix checks and the final projection query. */
export function assertObservationReplayBudget(genesis:LogGenesis, history:readonly KernelOperationInput[], fuelBudget:number, maxMemoryBytes:number):void {
  const calls=16+2*history.reduce((n,op)=>n+op.core.updates.length+8,0)+(history.length+1)*new Set(history.map(op=>bytesToHex(op.core.author))).size
  if(history.length>OBSERVATION_LIMITS.maxOperations || genesis.limits.maxMemoryBytes>maxMemoryBytes || genesis.limits.maxFuel*calls>fuelBudget) throw new Error('OBSERVATION_KERNEL_BUDGET_EXCEEDED')
}
