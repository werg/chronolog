/**
 * The program registries a log declares (docs/SOVEREIGN_DOMAINS.md §4): `name -> { registry, ref,
 * profile }`, in the authority domain. A `registry_entry` fact names a new entry or rotates one from
 * its position on. The standard names below are known in every log from its start, as the programs of
 * whatever build reads it: they are not in the log's registers, and no root has them (`registryAt`). A
 * lookup is always at a position, so evidence decided under an entry keeps resolving to the ref that
 * held there after a rotation.
 *
 * - `finality`: finality verifier programs (a `VerifierBinding` names one);
 * - `proof`: pinned proof verifiers (the sequence verifier, the Lean kernel checker);
 * - `interpreter`: program runtimes.
 *
 * A domain lists the names it uses (`DomainRecord.uses`, what its topics allow; default every
 * standard name): a replica loads only those programs, and a binding may name only a listed one.
 */
import { utf8 } from '@chronolog/canonical'
import { QUICKJS_INTERPRETER_REF } from '../../materializer/src/quickjs-interpreter-artifact.js'
import { SQLITE_BUILTIN_REF } from '../../materializer/src/sqlite-builtin-artifact.js'
import { WASM_NATIVE_CHECKER_CAS_REF } from '../../materializer/src/wasm-native-checker-artifact.js'
import { ANCHOR_QUORUM_PROGRAM_REF, SEQUENCE_PROGRAM_REF } from './finality-programs.generated.js'
import { programRef } from './program-bodies.js'
import { SEQUENCE_KINDS, type SequenceKind } from './settled-sequence.js'

export type RegistryKind = 'interpreter' | 'proof' | 'finality' | 'builtin'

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

/** The interpreter this client was built with, by the hash of its body. Another one is fetched like any program a registry names. */
export { QUICKJS_INTERPRETER_REF }

/** The default `chronolog:sqlite` builtin entry name in a log's registry. */
export const DEFAULT_SQLITE_BUILTIN = 'sqlite'
/** The byte ABI of a log-carried `chronolog:sqlite` builtin module (`sqlite-cas.wasm` + `chronolog.builtin` shim section). */
export const SQLITE_BUILTIN_PROFILE = 'sqlite-cas/v1'
/** The `chronolog:sqlite` builtin this client was built with, by the hash of its body. Another one is fetched like any program a registry names. */
export { SQLITE_BUILTIN_REF }

/** The interpreter of batch programs (docs/BATCH_PROGRAMS.md): its name in a binding. */
export const BATCH_INTERPRETER = 'batch'
/** It stands for the WebAssembly engine of whatever device runs them, which no log can carry: so the hash of a name, not of a body, is right here. */
export const BATCH_INTERPRETER_REF = programRef(utf8('chronolog/batch-program/v1'))

/** The CAS ref of the Plonky3 BLAKE3 STARK verifier (`zk-seat.wasm`, docs/CROSS_DOMAIN.md §4). */
export const ZK_SHOWN_VERIFIER_NAME = 'zk-shown'
export const ZK_SHOWN_VERIFIER_REF = 'cas:sha256-6015016f904ed0e94f0ce9da391595f7e525f7d4864981c8df94c4bc519a8c24'
export const ZK_SHOWN_PROFILE = 'zk-shown/v1'

/** The programs every log knows by name from its start, besides the interpreter and builtins that its genesis names (until a `registry_entry` fact rotates one). */
export const STANDARD_REGISTRY: ReadonlyMap<string, Omit<RegistrySegment, 'from'>> = new Map([
  ['anchor-quorum', { registry: 'finality', ref: ANCHOR_QUORUM_PROGRAM_REF, profile: ANCHOR_QUORUM_PROFILE }],
  ['wasm-native', { registry: 'proof', ref: WASM_NATIVE_CHECKER_CAS_REF, profile: 'wasm-native/v1' }],
  ['lean-kernel', { registry: 'proof', ref: LEAN_KERNEL_VERIFIER_REF, profile: 'lean4-kernel/v1' }],
  [ZK_SHOWN_VERIFIER_NAME, { registry: 'proof', ref: ZK_SHOWN_VERIFIER_REF, profile: ZK_SHOWN_PROFILE }],
  [BATCH_INTERPRETER, { registry: 'interpreter', ref: BATCH_INTERPRETER_REF, profile: 'batch-program/v1' }],
] as const)

/**
 * The standard programs of releases 0.21.1 to 0.22.4, which were under the root of a log's authority then. They only tell what was signed by then
 * (`AuthorityRoots.signedAs`) and never change: this build's own are above.
 */
export const REGISTRY_0_22_4: ReadonlyMap<string, Omit<RegistrySegment, 'from'>> = new Map([
  ['anchor-quorum', { registry: 'finality', ref: 'cas:sha256-ee300263b677e81be7fb7267c1523302c7f828705208f73d2fa100c134b604d3', profile: 'finality-verifier-v1/anchor-quorum' }],
  ['wasm-native', { registry: 'proof', ref: 'cas:sha256-cfe7b6d370379c29e6c5807f04bd3adfb89bc788b2055370f3e6b9ce6cd78be8', profile: 'wasm-native/v1' }],
  ['lean-kernel', { registry: 'proof', ref: 'cas:sha256-bd8900dfc7fb74dd94b8ad12dc5bd4aafdc538da05aabfc8a509a9faee897976', profile: 'lean4-kernel/v1' }],
  ['zk-shown', { registry: 'proof', ref: 'cas:sha256-e5bae1d533efebc288527fbf744a6393203ea211ccf7947de7d160eb011c1966', profile: 'zk-shown/v1' }],
  ['batch', { registry: 'interpreter', ref: BATCH_INTERPRETER_REF, profile: 'batch-program/v1' }],
] as const)
/** The sequence verifier of then (`SEQUENCE_REGISTRY`), which a log had that began under it. */
export const SEQUENCE_REF_0_22_4 = 'cas:sha256-7cc16971a4548f5d6ed58392c9220e315202e20f80850d177163de6eed00f91a'

/** The byte ABI of a `settled-sequence` verifier program for certificates of `kind`. */
export const sequenceProfile = (kind: SequenceKind): string => `finality-verifier-v1/sequence/${kind}`

/**
 * The `settled-sequence` verifiers this client embeds, by registry name (one program judges every
 * kind). A log knows one from its start only where a domain of it begins under it (`beginsUnder`); a
 * log that rotates a domain to one names it first (`registry_entry`).
 */
export const SEQUENCE_REGISTRY: ReadonlyMap<string, Omit<RegistrySegment, 'from'>> = new Map(
  SEQUENCE_KINDS.map(kind => [kind, { registry: 'finality' as const, ref: SEQUENCE_PROGRAM_REF, profile: sequenceProfile(kind) }]),
)

/** The names a domain uses when it lists none: every entry a log starts with, ascending. */
export const STANDARD_USES: readonly string[] = Object.freeze([...STANDARD_REGISTRY.keys(), DEFAULT_INTERPRETER, DEFAULT_SQLITE_BUILTIN].sort())

/** The entry `name` has at `position`: the log's segment starting at or before it, else undefined. */
export function registryEntryAt(registry: ReadonlyMap<string, readonly RegistrySegment[]>, name: string, position: number): Omit<RegistrySegment, 'from'> | undefined {
  let found: RegistrySegment | undefined
  for (const s of registry.get(name) ?? []) {
    if (s.from > position) break
    found = s
  }
  return found
}
