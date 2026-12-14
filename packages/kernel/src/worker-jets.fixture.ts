/**
 * Jet builders for `worker-jets.test.ts`, loaded the way a pool worker loads a jet's
 * `JetWorkerEntry.module` (by URL, with its export and arguments).
 */
import type { ChronologJet, JetRegistry } from './contracts.js'

/** Register a jet `jetId` for `programHash` (under `profileId` when given) answering `answer`. */
export function registerAnswerJet(registry: JetRegistry, jetId: string, programHash: string, profileId: string | null, answer: unknown): void {
  registry.register({
    jetId, version: '1', programHash,
    ...(profileId === null ? {} : { profileId }),
    invoke: () => ({ value: answer, usage: { fuel: 0 }, maxCallDepth: 0 }),
  } as unknown as ChronologJet)
}

let flakyCalls = 0
/** As `registerAnswerJet`, but the first call throws (a module that failed to load once). */
export function registerFlakyJet(registry: JetRegistry, jetId: string, programHash: string): void {
  if (flakyCalls++ === 0) throw new Error('JET_LOAD_FAILED_ONCE')
  registerAnswerJet(registry, jetId, programHash, null, 'flaky')
}
