import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import type { LogSessionOptions, VerificationPolicy, VerifySetting } from './log-session.js'

type Options = NonNullable<LogSessionOptions['modules']>['derive']
type ProcessProofs = NonNullable<NonNullable<Options>['processProofs']>
type Sp1Prover = NonNullable<NonNullable<Options>['sp1Prover']>
export const DERIVE_OPTIONS = optionKeys<NonNullable<Options>>()(['policy', 'attest', 'processProofs', 'verify', 'deferUnclaimedMs', 'claimAnySize', 'runLane', 'sp1Prover'])
export const PROCESS_PROOF_OPTIONS = optionKeys<ProcessProofs>()(['trustedJetImages', 'vkAttestations', 'trustedVkSigners', 'vkThreshold', 'compileProofs', 'trustedVkBindings'])
export const SP1_PROVER_OPTIONS = optionKeys<Sp1Prover>()(['url', 'bearerToken', 'allowSp1HostImports', 'onProved', 'onError'])

/** Refuses a key it does not know (`OPTION_UNKNOWN:<key>`), at each level. */
export function assertDeriveOptions(options: Options, where: string): void {
  assertKnownOptions(options, DERIVE_OPTIONS, where)
  assertKnownOptions(options?.processProofs, PROCESS_PROOF_OPTIONS, `${where}.processProofs`)
  assertKnownOptions(options?.sp1Prover, SP1_PROVER_OPTIONS, `${where}.sp1Prover`)
}

/** An entry names its author by id. A policy with a whole key in it would trust nobody, and nobody would hear why. */
function signersById(signers: Iterable<string>): ReadonlySet<string> {
  const ids = new Set(signers)
  for (const id of ids) if (!/^[0-9a-f]{64}$/u.test(id)) throw new Error(`DERIVE_SIGNER_INVALID: name trustedSigners by their ids (64 hex characters), not ${id.slice(0, 16)}…`)
  return ids
}

/**
 * The options as they are now: what the caller changes in them later, while `open` still waits for imports, says nothing. Everything is copied, so that no new
 * option gets lost here; only what holds an object of its own that could change is named.
 */
export function captureLogDeriveOptions(options: Options): Options {
  if (options === undefined) return undefined
  const { policy, processProofs, verify, deferUnclaimedMs, sp1Prover } = options, images = processProofs?.trustedJetImages, vkSigners = processProofs?.trustedVkSigners, vkAttestations = processProofs?.vkAttestations, compileProofs = processProofs?.compileProofs, trustedVkBindings = processProofs?.trustedVkBindings
  if (deferUnclaimedMs !== undefined && !(typeof deferUnclaimedMs === 'number' && deferUnclaimedMs >= 0)) throw new Error('DERIVE_DEFER_INVALID')
  return {
    ...options,
    policy: policy.mode === 'execute' ? { ...policy } : { ...policy, trustedSigners: policy.trustedSigners === '*' ? '*' : signersById(policy.trustedSigners) },
    ...(verify === undefined ? {} : { verify: captureVerify(verify) }),
    ...(sp1Prover === undefined ? {} : { sp1Prover: { ...sp1Prover } }),
    ...(processProofs === undefined ? {} : {
      processProofs: {
        ...processProofs,
        ...(images === undefined ? {} : { trustedJetImages: new Set(images) }),
        ...(vkSigners === undefined ? {} : { trustedVkSigners: vkSigners === '*' ? '*' : signersById(vkSigners) }),
        ...(vkAttestations === undefined ? {} : { vkAttestations: vkAttestations.map(c => structuredClone(c)) }),
        ...(compileProofs === undefined ? {} : { compileProofs: compileProofs.map(c => structuredClone(c)) }),
        ...(trustedVkBindings === undefined ? {} : { trustedVkBindings: new Map(trustedVkBindings) }),
      },
    }),
  }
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
