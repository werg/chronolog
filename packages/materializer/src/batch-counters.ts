/** Process-wide counts, for tests and measurements. `memoryBytes` is the most that one instance took. `instructions` holds what was `charged` for words and bytes, so the rest is what programs did themselves. `bounds`: calls that only asked for a bound. `ahead`: facts that ran only to find out what they lack. */
export const batchCounters = { instances: 0, calls: 0, bounds: 0, words: 0, instructions: 0, charged: 0, ahead: 0, workLimits: 0, memoryBytes: 0 }
export function resetBatchCounters(): void {
  for (const key of Object.keys(batchCounters) as (keyof typeof batchCounters)[]) batchCounters[key] = 0
}
