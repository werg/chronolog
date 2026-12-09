/** Experimental source-only API; not a public package export or execution profile. */
export const CONTINUATION_WORK_FORMAT: 'chronolog-continuation-work-prototype/v1'
export type ContinuationWorkKind = 'kernel' | 'user' | 'host' | 'restore' | 'snapshot'
export interface ContinuationWorkPolicy {
  readonly fuelPolicy: 'lifetime' | 'per-transition'
  readonly maxFuel: number
  readonly taskSliceFuel: number
  readonly maxCounterBytes?: number
  readonly maxTasks?: number
}
export interface ContinuationWorkSnapshot {
  readonly format: typeof CONTINUATION_WORK_FORMAT
  readonly policy: Required<ContinuationWorkPolicy>
  readonly transitions: string
  readonly cumulativeFuelUsed: string
  readonly byKind: Readonly<Record<ContinuationWorkKind, string>>
  readonly tasks: readonly {
    readonly id: number
    readonly userFuelUsed: string
    readonly sliceFuelUsed: string
    readonly completedSlices: string
  }[]
}
export interface ContinuationWorkMeter {
  beginTransition(options: { readonly quantumFuel: number }): void
  debit(options: { readonly kind: ContinuationWorkKind; readonly units: number; readonly taskId?: number }): {
    readonly yieldRequested: boolean
    readonly taskPreemptionRequested: boolean
  }
  shouldYield(): boolean
  task(taskId: number): {
    readonly id: number
    readonly userFuelUsed: bigint
    readonly sliceFuelUsed: bigint
    readonly completedSlices: bigint
    readonly preemptionRequested: boolean
  }
  acknowledgeTaskSlice(taskId: number): void
  finishTransition(): {
    readonly transitionIndex: bigint
    readonly fuelUsed: number
    readonly quantumFuelUsed: number
    readonly cumulativeFuelUsed: bigint
    readonly byKind: Readonly<Record<ContinuationWorkKind, number>>
  }
  snapshot(): ContinuationWorkSnapshot
}
export function createContinuationWorkMeter(
  policy: ContinuationWorkPolicy, snapshot?: ContinuationWorkSnapshot,
): ContinuationWorkMeter
