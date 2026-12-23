/**
 * A step by its place in the one chain of steps a log has: how many there were, and the hash over the last one and all before it.
 * What is signed under a step names both. Two steps after the same list can both keep whoever orders, who then makes a batch of
 * the same height under each: by the number alone the two would prove a lie.
 * The number only orders steps of one chain. A device that goes over to a stronger step may come from a longer chain, so a lower
 * number is no sign of an earlier step.
 */
export interface StepName {
  readonly number: number
  readonly hash: string
}

/** Before a log's first step. */
export const NO_STEP: StepName = Object.freeze({ number: 0, hash: '0'.repeat(64) })

export const sameStep = (a: StepName, b: StepName): boolean => a.number === b.number && a.hash === b.hash
