import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import type { LogSessionOptions, VerificationPolicy, VerifySetting } from './log-session.js'

type Options = NonNullable<LogSessionOptions['modules']>['derive']
type ProcessProofs = NonNullable<NonNullable<Options>['processProofs']>
const PROCESS_PROOF_OPTIONS = optionKeys<ProcessProofs>()(['verifierWasm', 'loadVerifier', 'precompiledModules', 'trustedJetImages', 'fuel'])

/** Refuse `derive.processProofs` with a key it does not know (`OPTION_UNKNOWN:<key>`): the capture below copies known keys only. */
export function assertProcessProofOptions(proofs: ProcessProofs | undefined, where: string): void {
  assertKnownOptions(proofs, PROCESS_PROOF_OPTIONS, where)
}

/** An entry names its author by id. A policy with a whole key in it would trust nobody, and nobody would hear why. */
function signersById(signers: Iterable<string>): ReadonlySet<string> {
  const ids = new Set(signers)
  for (const id of ids) if (!/^[0-9a-f]{64}$/u.test(id)) throw new Error(`DERIVE_SIGNER_INVALID: name trustedSigners by their ids (64 hex characters), not ${id.slice(0, 16)}…`)
  return ids
}

/** Capture local policy before open() awaits any imports or a later log binding creates its table. */
export function captureLogDeriveOptions(options: Options): Options {
  if (options === undefined) return undefined
  const { policy, continuationRunners, maxContinuationReplaySteps, attest, processProofs, verify, deferUnclaimedMs, runLane } = options
  if (deferUnclaimedMs !== undefined && !(typeof deferUnclaimedMs === 'number' && deferUnclaimedMs >= 0)) throw new Error('DERIVE_DEFER_INVALID')
  const captured = policy.mode === 'execute' ? { mode: 'execute' as const } :
    { ...policy, trustedSigners: policy.trustedSigners === '*' ? '*' as const : signersById(policy.trustedSigners) }
  // Preserve own data slots without invoking accessors. The table validates exact keys.
  const runners = continuationRunners === undefined ? undefined :
    Object.freeze(Object.create(null, Object.getOwnPropertyDescriptors(continuationRunners))) as typeof continuationRunners
  // Copy the verifier bytes and trusted images: a later change by the caller cannot alter them.
  const proofs = processProofs === undefined ? undefined : {
    ...(processProofs.verifierWasm === undefined ? {} : { verifierWasm: processProofs.verifierWasm.slice() }),
    ...(processProofs.loadVerifier === undefined ? {} : { loadVerifier: processProofs.loadVerifier }),
    ...(processProofs.precompiledModules === undefined ? {} : { precompiledModules: { ...processProofs.precompiledModules } }),
    ...(processProofs.trustedJetImages === undefined ? {} : { trustedJetImages: new Set(processProofs.trustedJetImages) }),
  }
  return { policy: captured, ...(attest === undefined ? {} : { attest }),
    ...(verify === undefined ? {} : { verify: captureVerify(verify) }),
    ...(deferUnclaimedMs === undefined ? {} : { deferUnclaimedMs }),
    ...(proofs === undefined ? {} : { processProofs: proofs }),
    ...(maxContinuationReplaySteps === undefined ? {} : { maxContinuationReplaySteps }),
    ...(runners === undefined ? {} : { continuationRunners: runners }),
    ...(runLane === undefined ? {} : { runLane }) }
}

/** A copy of one verification policy, or DERIVE_VERIFY_INVALID. */
function capturePolicy(p: unknown): VerificationPolicy {
  if (p === 'never' || p === 'always') return p
  if (typeof p !== 'object' || p === null || Array.isArray(p)) throw new Error('DERIVE_VERIFY_INVALID')
  const { sample, seed, ...rest } = p as { sample?: unknown; seed?: unknown }
  if (Object.keys(rest).length > 0 || typeof sample !== 'number' || !Number.isSafeInteger(sample) || sample < 1) throw new Error('DERIVE_VERIFY_INVALID')
  if (seed !== undefined && typeof seed !== 'string') throw new Error('DERIVE_VERIFY_INVALID')
  return seed === undefined ? { sample } : { sample, seed }
}

/** A copy of `modules.derive.verify`: one policy, or one per topic and per domain. */
function captureVerify(v: unknown): VerifySetting {
  if (typeof v !== 'object' || v === null || Array.isArray(v) || 'sample' in v) return capturePolicy(v)
  const { default: fallback, domains, topics, ...rest } = v as { default?: unknown; domains?: unknown; topics?: unknown }
  if (Object.keys(rest).length > 0) throw new Error('DERIVE_VERIFY_INVALID')
  const map = (m: unknown): Record<string, VerificationPolicy> => {
    if (typeof m !== 'object' || m === null || Array.isArray(m)) throw new Error('DERIVE_VERIFY_INVALID')
    return Object.fromEntries(Object.entries(m).map(([k, p]) => [k, capturePolicy(p)]))
  }
  return {
    ...(fallback === undefined ? {} : { default: capturePolicy(fallback) }),
    ...(domains === undefined ? {} : { domains: map(domains) }),
    ...(topics === undefined ? {} : { topics: map(topics) }),
  }
}
