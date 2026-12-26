/**
 * The program registries a log declares (docs/SOVEREIGN_DOMAINS.md §4): `name -> { registry, ref,
 * profile }`, in the authority domain. The genesis seeds the standard entries below into every
 * log's registry; a `registry_entry` fact names a new entry or rotates one from its position on. A
 * lookup is always at a position, so evidence decided under an entry keeps resolving to the ref that
 * held there after a rotation.
 *
 * - `finality`: finality verifier programs (a `VerifierBinding` names one);
 * - `proof`: pinned proof verifiers (the sequence verifier, the Lean kernel checker);
 * - `interpreter`, `rules`, `hook`: program runtimes, authority rule sets and their hooks.
 *
 * A domain lists the names it uses (`DomainRecord.uses`, rotated by `domain_uses`; default every
 * standard name): a replica loads only those programs, and a binding may name only a listed one.
 */
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { RECEIPT_VERIFIER_CAS_REF } from '../../materializer/src/receipt-verifier-artifact.js'
import { ANCHOR_QUORUM_PROGRAM_REF, SEQUENCE_PROGRAM_REF } from './finality-programs.generated.js'
import { programRef } from './program-bodies.js'
import { SEQUENCE_KINDS, type SequenceKind } from './settled-sequence.js'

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

/** The byte ABI of a reducer program the deterministic QuickJS sandbox runs (`createModuleProgram`). */
export const REDUCER_SANDBOX_PROFILE = 'reducer-sandbox/v1'

/** The interpreter a binding runs under when it names none. */
export const DEFAULT_INTERPRETER = 'quickjs'

/**
 * The CAS ref of the reducer runtime this client embeds: its exact build name
 * (`DEFAULT_RUNTIME_MANIFEST.js`, which versions the host bridge and kernel semantics too). A binding
 * whose interpreter resolves to another ref does not run here (`vm:module_rejected`).
 */
export const QUICKJS_INTERPRETER_REF = programRef(utf8(DEFAULT_RUNTIME_MANIFEST.js))

/** The interpreter of batch programs (docs/BATCH_PROGRAMS.md), which every client embeds: its name in a binding, and its exact build. */
export const BATCH_INTERPRETER = 'batch'
export const BATCH_INTERPRETER_REF = programRef(utf8('chronolog/batch-program/v1'))

/** The CAS ref of the Plonky3 BLAKE3 STARK verifier (`zk-seat.wasm`, docs/CROSS_DOMAIN.md §4). */
export const ZK_SHOWN_VERIFIER_NAME = 'zk-shown'
export const ZK_SHOWN_VERIFIER_REF = 'cas:sha256-532913680c226968714d637e1ef538dc65b03929c327b2f46f252ab4dc92a9c7'
export const ZK_SHOWN_PROFILE = 'zk-shown/v1'

/** The entries the genesis seeds into every log's registry (until a `registry_entry` fact rotates one). */
export const STANDARD_REGISTRY: ReadonlyMap<string, Omit<RegistrySegment, 'from'>> = new Map([
  ['anchor-quorum', { registry: 'finality', ref: ANCHOR_QUORUM_PROGRAM_REF, profile: ANCHOR_QUORUM_PROFILE }],
  ['risc0', { registry: 'proof', ref: RECEIPT_VERIFIER_CAS_REF, profile: 'risc0/v1' }],
  ['lean-kernel', { registry: 'proof', ref: LEAN_KERNEL_VERIFIER_REF, profile: 'lean4-kernel/v1' }],
  [ZK_SHOWN_VERIFIER_NAME, { registry: 'proof', ref: ZK_SHOWN_VERIFIER_REF, profile: ZK_SHOWN_PROFILE }],
  [DEFAULT_INTERPRETER, { registry: 'interpreter', ref: QUICKJS_INTERPRETER_REF, profile: REDUCER_SANDBOX_PROFILE }],
  [BATCH_INTERPRETER, { registry: 'interpreter', ref: BATCH_INTERPRETER_REF, profile: 'batch-program/v1' }],
] as const)

/** The byte ABI of a `settled-sequence` verifier program for certificates of `kind`. */
export const sequenceProfile = (kind: SequenceKind): string => `finality-verifier-v1/sequence/${kind}`

/**
 * The `settled-sequence` verifiers this client embeds, by registry name (one program judges every
 * kind). A genesis seeds an entry only when one of its domains binds it, so a log in authored order
 * has the registry it always had; a log that rotates a domain to one names it first (`registry_entry`).
 */
export const SEQUENCE_REGISTRY: ReadonlyMap<string, Omit<RegistrySegment, 'from'>> = new Map(
  SEQUENCE_KINDS.map(kind => [kind, { registry: 'finality' as const, ref: SEQUENCE_PROGRAM_REF, profile: sequenceProfile(kind) }]),
)

/** The names a domain uses when it lists none: every standard entry, ascending. */
export const STANDARD_USES: readonly string[] = Object.freeze([...STANDARD_REGISTRY.keys()].sort())

/** The entry `name` has at `position`: the log's segment starting at or before it, else undefined. */
export function registryEntryAt(registry: ReadonlyMap<string, readonly RegistrySegment[]>, name: string, position: number): Omit<RegistrySegment, 'from'> | undefined {
  let found: RegistrySegment | undefined
  for (const s of registry.get(name) ?? []) {
    if (s.from > position) break
    found = s
  }
  return found
}
