import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import type { LogSessionOptions } from './log-session.js'

type Options = NonNullable<LogSessionOptions['modules']>['derive']
type ProcessProofs = NonNullable<NonNullable<Options>['processProofs']>
const PROCESS_PROOF_OPTIONS = optionKeys<ProcessProofs>()(['verifierWasm', 'precompiledModules', 'trustedJetImages', 'fuel'])

/** Refuse `derive.processProofs` with a key it does not know (`OPTION_UNKNOWN:<key>`): the capture below copies known keys only. */
export function assertProcessProofOptions(proofs: ProcessProofs | undefined, where: string): void {
  assertKnownOptions(proofs, PROCESS_PROOF_OPTIONS, where)
}

/** Capture local policy before open() awaits any imports or a later log binding creates its table. */
export function captureLogDeriveOptions(options: Options): Options {
  if (options === undefined) return undefined
  const { policy, continuationRunners, maxContinuationReplaySteps, attest, processProofs } = options
  const captured = policy.mode === 'execute' ? { mode: 'execute' as const } :
    { ...policy, trustedSigners: policy.trustedSigners === '*' ? '*' as const : new Set(policy.trustedSigners) }
  // Preserve own data slots without invoking accessors. The table validates exact keys.
  const runners = continuationRunners === undefined ? undefined :
    Object.freeze(Object.create(null, Object.getOwnPropertyDescriptors(continuationRunners))) as typeof continuationRunners
  // Copy the verifier bytes and trusted images: a later change by the caller cannot alter them.
  const proofs = processProofs === undefined ? undefined : {
    ...(processProofs.verifierWasm === undefined ? {} : { verifierWasm: processProofs.verifierWasm.slice() }),
    ...(processProofs.precompiledModules === undefined ? {} : { precompiledModules: { ...processProofs.precompiledModules } }),
    ...(processProofs.trustedJetImages === undefined ? {} : { trustedJetImages: new Set(processProofs.trustedJetImages) }),
  }
  return { policy: captured, ...(attest === undefined ? {} : { attest }),
    ...(proofs === undefined ? {} : { processProofs: proofs }),
    ...(maxContinuationReplaySteps === undefined ? {} : { maxContinuationReplaySteps }),
    ...(runners === undefined ? {} : { continuationRunners: runners }) }
}
