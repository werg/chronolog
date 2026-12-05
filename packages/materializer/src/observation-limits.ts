import type { LogGenesis } from '@chronolog/protocol'
import type { KernelOperationInput } from './kernel.js'
/** Version-one bounded verification profile. Limits are protocol values, not producer hints. */
export const OBSERVATION_LIMITS = Object.freeze({
  maxProofFuel: 8_000_000,
  replayFuelMultiplier: 16384,
})
export function observationVerificationBudget(maxFuel: number): number {
  return Math.min(Number.MAX_SAFE_INTEGER, maxFuel * OBSERVATION_LIMITS.replayFuelMultiplier)
}

/** One scheduled reducer work unit, independent of source lifetime history size. */
export function assertObservationReplayStepBudget(genesis:LogGenesis, operation:KernelOperationInput, fuelBudget:number, maxMemoryBytes:number):number {
  const calls=32+2*operation.core.updates.length
  const fuel=genesis.limits.maxFuel*calls
  if(genesis.limits.maxMemoryBytes>maxMemoryBytes || fuel>fuelBudget)throw new Error('OBSERVATION_KERNEL_BUDGET_EXCEEDED')
  return fuel
}
