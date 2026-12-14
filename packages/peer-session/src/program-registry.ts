/**
 * The program registries a log declares (docs/SOVEREIGN_DOMAINS.md §4): `name -> { registry, ref,
 * profile }`, in the authority domain. The standard entries below hold in every log from its
 * genesis; a `registry_entry` fact names a new entry or rotates one from its position on. A lookup
 * is always at a position, so evidence decided under an entry keeps resolving to the ref that held
 * there after a rotation.
 *
 * - `finality`: finality verifier programs (a `VerifierBinding` names one);
 * - `proof`: pinned proof verifiers (the sequence verifier, the Lean kernel checker);
 * - `interpreter`, `rules`, `hook`: program runtimes, authority rule sets and their hooks.
 *
 * A domain lists the names it uses (`DomainRecord.uses`, rotated by `domain_uses`): a replica loads
 * only those programs, and a binding may name only a listed one.
 */
import { SEQUENCE_VERIFIER_CAS_REF } from '../../materializer/src/sequence-proof-artifact.js'
import { ANCHOR_QUORUM_PROGRAM_REF } from './finality-programs.generated.js'

export type RegistryKind = 'interpreter' | 'proof' | 'finality' | 'rules' | 'hook'

/** One registry entry from `from` on. */
export interface RegistrySegment {
  readonly from: number
  readonly registry: RegistryKind
  readonly ref: string
  readonly profile: string
}

/** A registry entry's name (`registry_entry`, `uses`, a binding's verifier). */
export const REGISTRY_NAME = /^[a-z0-9][a-z0-9._/-]{0,127}$/u

/** The byte ABI of a finality verifier program run through `verify_finality` with anchor-quorum's codec. */
export const ANCHOR_QUORUM_PROFILE = 'finality-verifier-v1/anchor-quorum'

/**
 * The CAS ref of the Lean 4 kernel checker (`nanoda-lean4.wasm` behind its engine descriptor),
 * `NANODA_VERIFIER_REF` in `@chronolog/verify` (lean-cert.test.ts checks the two agree).
 */
export const LEAN_KERNEL_VERIFIER_REF = 'cas:sha256-bd8900dfc7fb74dd94b8ad12dc5bd4aafdc538da05aabfc8a509a9faee897976'

/** The entries every log holds from its genesis (until a `registry_entry` fact rotates one). */
export const STANDARD_REGISTRY: ReadonlyMap<string, Omit<RegistrySegment, 'from'>> = new Map([
  ['anchor-quorum', { registry: 'finality', ref: ANCHOR_QUORUM_PROGRAM_REF, profile: ANCHOR_QUORUM_PROFILE }],
  ['risc0-sequence', { registry: 'proof', ref: SEQUENCE_VERIFIER_CAS_REF, profile: 'risc0/v1' }],
  ['lean-kernel', { registry: 'proof', ref: LEAN_KERNEL_VERIFIER_REF, profile: 'lean4-kernel/v1' }],
] as const)

/**
 * The entry `name` has at `position`: the log's own segment starting at or before it, else the
 * standard entry, else undefined.
 */
export function registryEntryAt(registry: ReadonlyMap<string, readonly RegistrySegment[]> | undefined, name: string, position: number): Omit<RegistrySegment, 'from'> | undefined {
  let found: RegistrySegment | undefined
  for (const s of registry?.get(name) ?? []) {
    if (s.from > position) break
    found = s
  }
  return found ?? STANDARD_REGISTRY.get(name)
}
