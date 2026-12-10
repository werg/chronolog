import type { LogSessionOptions } from './log-session.js'

type Options = NonNullable<LogSessionOptions['modules']>['derive']

/** Capture local policy before open() awaits any imports or a later log binding creates its table. */
export function captureLogDeriveOptions(options: Options): Options {
  if (options === undefined) return undefined
  const { policy, continuationRunners, maxContinuationReplaySteps, linuxStepRunners, attest } = options
  const captured = policy.mode === 'execute' ? { mode: 'execute' as const } :
    { ...policy, trustedSigners: policy.trustedSigners === '*' ? '*' as const : new Set(policy.trustedSigners) }
  // Preserve own data slots without invoking accessors. The table validates exact keys.
  const runners = continuationRunners === undefined ? undefined :
    Object.freeze(Object.create(null, Object.getOwnPropertyDescriptors(continuationRunners))) as typeof continuationRunners
  return { policy: captured, ...(attest === undefined ? {} : { attest }),
    ...(maxContinuationReplaySteps === undefined ? {} : { maxContinuationReplaySteps }),
    ...(linuxStepRunners === undefined ? {} : { linuxStepRunners: Object.freeze({ ...linuxStepRunners }) }),
    ...(runners === undefined ? {} : { continuationRunners: runners }) }
}
