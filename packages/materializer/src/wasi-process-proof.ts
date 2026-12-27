import { assertKnownOptions, bytesToBase64, bytesToHex, concatBytes, decodeUtf8, handOverRun, hexToBytes, optionKeys, PUBLIC_RUN, runJournal, runKey, PROCESS_RULES, RUN_FIELDS, sha256Sync, stateRun, takeRun, utf8, type HandedRun, type OpenField, type RunField } from '@chronolog/canonical'
import { claimNote, type SaidClaim } from '@chronolog/derivations'
import type { EntryStatement } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, deflateRawDeterministic, putBlobDag, readBlobDag, type CasPartition, type ChronologProgramLimits, type ContentAddressedStore } from '@chronolog/records'
import { readProofBlob } from './proof-blobs.js'
import { type ModuleRoots, moduleRoots, type RunModule } from './module-roots.js'
import { wasiProcessReceiptVerifier, WASI_PROCESS_MAX_RECEIPT_BYTES, WASI_PROCESS_VERIFIER_MEMORY, WASM_NATIVE_MAX_MODULE_BYTES, type WasiProcessProofProfile } from './wasi-process-verifier.js'
import { WASI_PROCESS_JET_TRANSLATOR, WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { RECEIPT_VERIFIER_CAS_REF } from './receipt-verifier-artifact.js'
import { SP1_RECEIPT_VERIFIER_CAS_REF } from './sp1-receipt-verifier-artifact.js'
import { WASM_NATIVE_CHECKER_CAS_REF } from './wasm-native-checker-artifact.js'
import { WASI_SP1_AGGREGATOR_VK, WASI_SP1_BASE_ELF_SHA256, WASI_SP1_COMPILER_VK, WASI_SP1_QUANTUM_VK, WASI_SP1_REFERENCE_VK } from './sp1-guest-artifacts.js'
import { fitsWasiProcV3Output, resolveExecutableIdentity, wasiProcV3Packages, wasiProcV3Stdin, wasiRunCommand, type WasiProcV3Descriptor, type WasiProcV3Reads } from './wasi-proc-v3.js'
import { WASM_ENGINE_LIMITS } from './wasm-engine-limits.js'
import { FuelExhaustedError, FuelMeter } from './wasm-sandbox.js'
import {
  CAS_REF_RE, HEX64, isRecord, limitsDoc, normalizeWasiProcessInvocation, stableJson, wasiProcessOutput, wasiProcessQuestion, wasiProcessReads, wasiProcessStreams, type OpenFields, type WasiProcessExecutable, type WasiProcessStreams,
} from './wasi-process-statement.js'
import { wasiProcessProofModule, type WasiProcessRun } from './wasi-process-run.js'

export * from './wasi-process-run.js'
export {
  normalizeWasiProcessInvocation, stableJson, wasiProcessEnvList, wasiProcessContent, wasiProcessFields, wasiProcessFuel, wasiProcessOutput, wasiProcessQuestion, wasiProcessReads,
  type GivenProof, type OpenFields, type WasiProcessExecutable, type WasiProcessInvocation, type WasiProcessOutcome,
} from './wasi-process-statement.js'

// --- Certificates -------------------------------------------------------------------------

/**
 * A process proof certificate, of a public run and of a hidden one alike. The receipt shows the run's name and nothing else, so the certificate has the run beside it: its
 * leaves, and the fields that are open (`handOverRun`). Both are public blob DAGs named by reference; a packet carries the nodes.
 */
export const WASI_PROCESS_PROOF_FORMAT = 'chronolog-wasi-process-proof/v3' as const

export interface WasiProcessJetBuild {
  readonly format: 'chronolog-wasi-jet-build/v2'
  /** Every module the jet runs (root and children), as blob DAG roots, sorted. */
  readonly modules: readonly string[]
  readonly maxMemoryBytes: number
  /** `sha256:` digest of the translator inputs (wasm2c, clang, runtime, flags). */
  readonly translator: string
  readonly imageId: string
}

export interface WasiProcessSp1Build {
  readonly format: 'chronolog-wasi-sp1-build/v1'
  /** Every module stamped into the Mode B RV64IM ELF (root and children), as blob DAG roots, sorted. */
  readonly modules: readonly string[]
  readonly maxMemoryBytes: number
  /** Identifier of the `#![no_std]` single-pass compiler (`chronolog-wasm-compiler/...`). */
  readonly compiler: string
  /** `sha256:` digest of the pinned `wasi-sp1-base` host ELF. */
  readonly baseHost: string
  /** 64-hex KoalaBear verifying key hash (`bincode::serialize(&vk.hash_koalabear())`). */
  readonly vkHash: string
  /** Optional 64-hex SHA-256 of the stamped Mode B RV64IM ELF (binds a `WasiSp1CompileProof` to `vkHash`). */
  readonly stampedElfSha256?: string
}

export const WASI_SP1_VK_FORMAT = 'chronolog-wasi-sp1-vk/v1' as const

/** Somebody's word that a build has the verifying key that it names. `signerHex`: who wrote the entry that says so (`wasiSp1VkWord`). Anybody can check it by stamping the program again, in about 1 ms. */
export interface WasiSp1VkWord {
  readonly signerHex: string
  readonly sp1: WasiProcessSp1Build
}

/** Canonical build derivation ref for a Mode B SP1 build record (binds baseHost, compiler, modules, maxMemoryBytes). */
export function wasiSp1BuildDrvRef(sp1: Omit<WasiProcessSp1Build, 'vkHash'>): string {
  const doc = canonicalJson({
    format: sp1.format,
    baseHost: sp1.baseHost,
    compiler: sp1.compiler,
    maxMemoryBytes: sp1.maxMemoryBytes,
    modules: [...sp1.modules],
  })
  return casRef(bytesToHex(sha256Sync(utf8(`chronolog-wasi-sp1-build-drv/v1:${doc}`))))
}

function isValidSp1Build(sp1: unknown): sp1 is WasiProcessSp1Build {
  return isRecord(sp1) &&
    sp1.format === 'chronolog-wasi-sp1-build/v1' &&
    typeof sp1.compiler === 'string' && sp1.compiler.length > 0 &&
    typeof sp1.baseHost === 'string' && sp1.baseHost.startsWith('sha256:') &&
    Number.isSafeInteger(sp1.maxMemoryBytes) && (sp1.maxMemoryBytes as number) > 0 &&
    typeof sp1.vkHash === 'string' && HEX64.test(sp1.vkHash) &&
    (sp1.stampedElfSha256 === undefined || (typeof sp1.stampedElfSha256 === 'string' && HEX64.test(sp1.stampedElfSha256))) &&
    Array.isArray(sp1.modules) && sp1.modules.length > 0 &&
    sp1.modules.every(m => typeof m === 'string' && CAS_REF_RE.test(m))
}

function sp1BuildsEqual(a: WasiProcessSp1Build, b: WasiProcessSp1Build): boolean {
  return a.format === b.format &&
    a.compiler === b.compiler &&
    a.baseHost === b.baseHost &&
    a.maxMemoryBytes === b.maxMemoryBytes &&
    a.vkHash === b.vkHash &&
    a.stampedElfSha256 === b.stampedElfSha256 &&
    a.modules.length === b.modules.length &&
    a.modules.every((m, i) => m === b.modules[i])
}

/** The word on an SP1 build that a claim gives (`wasiSp1VkNote`), null if it is about something else. */
export function wasiSp1VkWord(claim: Pick<SaidClaim, 'kind' | 'derivationHash' | 'outputRoot' | 'runtime' | 'context' | 'signerHex'>): WasiSp1VkWord | null {
  if (claim.kind !== 'build' || claim.runtime !== WASI_SP1_VK_FORMAT || !isRecord(claim.context) || !isValidSp1Build(claim.context.sp1)) return null
  const sp1 = claim.context.sp1
  return claim.derivationHash === wasiSp1BuildDrvRef(sp1) && claim.outputRoot === casRef(sp1.vkHash) ? { signerHex: claim.signerHex, sp1 } : null
}

/** Whether enough of `trustedVkSigners` said something that `says` accepts. Several words of one signer count as one. */
function vouched(options: Pick<WasiProcessProofOptions, 'vkWords' | 'trustedVkSigners' | 'vkThreshold'>, says: (sp1: WasiProcessSp1Build) => boolean): boolean {
  const { vkWords = [], trustedVkSigners: trusted, vkThreshold = 1 } = options
  if (trusted === undefined || !Number.isSafeInteger(vkThreshold) || vkThreshold < 1) return false
  return new Set(vkWords.filter(w => (trusted === '*' || trusted.has(w.signerHex)) && isValidSp1Build(w.sp1) && says(w.sp1)).map(w => w.signerHex)).size >= vkThreshold
}

/** Whether an SP1 build is trusted: this replica names its key itself (`trustedJetImages`), or enough of those it trusts gave their word (`vkWords`). */
export const isTrustedSp1Build = (sp1: WasiProcessSp1Build, options: Pick<WasiProcessProofOptions, 'trustedJetImages' | 'vkWords' | 'trustedVkSigners' | 'vkThreshold'>): boolean =>
  options.trustedJetImages?.has(sp1.vkHash) === true || vouched(options, said => sp1BuildsEqual(said, sp1))

/** What made a proof. The image is a claim: verifiers check it against what they trust. */
export type WasiProcessEngine =
  /** RISC Zero's reference guest or SP1's, which run any program. `image`: RISC Zero's image id, or the hash of SP1's verifying key. */
  | { readonly profile: Exclude<WasiProcessProofProfile, 'wasm-native/v1'>; readonly engine: 'reference'; readonly image: string }
  /** A translated program. Its image names the program and its memory, so the run has to open both. */
  | { readonly profile: 'risc0-wasi/v1'; readonly engine: 'jet'; readonly image: string; readonly jet: WasiProcessJetBuild }
  | { readonly profile: 'sp1-rv64-wasi/v1'; readonly engine: 'aot'; readonly image: string; readonly sp1: WasiProcessSp1Build }
  /**
   * Our own proof of a program that all may know. `image`: its hash, which the run has to open. The checker goes by the program's root, which it makes itself or has from a list (`moduleRoots`).
   * `modules`: of a run with files or other programs, those that it knows beside the program, in the order of their places in the proof. One too many changes nothing, and with one missing there is no proof.
   * A folded proof is for just this list.
   */
  | { readonly profile: 'wasm-native/v1'; readonly engine: 'program'; readonly image: string; readonly modules?: readonly RunModule[] }
  /**
   * The same of a program that stays hidden. `image`: what it is known by. That this is of a real module, and of the one that the run names, is another proof (`verify_translation`), so whoever checks the
   * run has to have it already (`trustedJetImages`).
   */
  | { readonly profile: 'wasm-native/v1'; readonly engine: 'hidden-program'; readonly image: string }

export interface WasiProcessProof {
  readonly format: typeof WASI_PROCESS_PROOF_FORMAT
  readonly proof: WasiProcessEngine & {
    /** The pinned verifier (a receiver uses its own copy; packets never carry it). */
    readonly verifierRef: string
    readonly receiptRef: string
  }
  /** The run with the fields that are open (`takeRun`). */
  readonly runRef: string
  /** The image by which the run could take other proofs, if its journal names one. */
  readonly by?: string
}

const VERIFIERS: Readonly<Record<WasiProcessProofProfile, string>> = { 'risc0-wasi/v1': RECEIPT_VERIFIER_CAS_REF, 'sp1-rv64-wasi/v1': SP1_RECEIPT_VERIFIER_CAS_REF, 'wasm-native/v1': WASM_NATIVE_CHECKER_CAS_REF }
const MAX_RUN_BYTES = 16 * 1024 * 1024

/** A run as one shows it: with `open`, or all fields but `input`, which whoever asked has themselves and which may be large. `place` and `rules` are open always: without them a proof is of no use. */
export function showWasiProcessRun(run: Pick<WasiProcessRun, 'fields' | 'stated' | 'invocation'>, open: readonly RunField[] = RUN_FIELDS.filter(f => f !== 'input')): Uint8Array {
  const shown: Partial<Record<RunField, OpenField>> = {}
  for (const field of new Set<RunField>(['place', 'rules', ...open])) shown[field] = { key: runKey(run.invocation.salt, field), bytes: run.fields[field] }
  return handOverRun(run.stated.leaves, shown)
}
/**
 * What a device spends on one certificate at most, some 20 seconds. The check itself takes under a million. The rest is for the roots of modules that the device sees for the first time: up to 10 million for the largest that
 * it makes itself, one million for 100 KB. Those on its list cost nothing.
 */
const CHECK_FUEL = 40_000_000

/** The run that a certificate shows. */
async function shownRun(cas: ContentAddressedStore, runRef: string, fuel: FuelMeter): Promise<{ readonly run: HandedRun; readonly open: OpenFields }> {
  const run = takeRun(await readProofBlob(cas, runRef, MAX_RUN_BYTES, fuel))
  if (run === null) throw new Error('WASI_PROCESS_RUN_INVALID')
  return { run, open: Object.fromEntries(Object.entries(run.open).map(([field, { bytes }]) => [field, bytes])) }
}
/** Whether a run has these bytes in these fields: in the open, or as a public run has them. */
function has(run: HandedRun, expected: OpenFields): boolean {
  const leaves = stateRun(PUBLIC_RUN, expected).leaves
  return RUN_FIELDS.every((field, i) => {
    const bytes = expected[field], open = run.open[field]?.bytes
    return bytes === undefined || equal(run.leaves[i]!, leaves[i]!) || (open !== undefined && equal(open, bytes))
  })
}
const equal = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, i) => byte === b[i])

const PROOF_BLOB_BYTES = 16 * 1024 * 1024
async function bundled(cas: ContentAddressedStore, refs: Iterable<string>): Promise<Record<string, string>> {
  const blobs: Record<string, string> = {}
  for (const ref of new Set(refs)) blobs[ref] = bytesToBase64(await readProofBlob(cas, ref, PROOF_BLOB_BYTES, new FuelMeter(1_000_000_000)))
  return blobs
}
/** A certificate with the blobs it names (base64), for `zk verify`, which checks every blob against its reference. */
export async function wasiProcessProofBundle(cas: ContentAddressedStore, certificate: WasiProcessProof): Promise<{ readonly certificate: WasiProcessProof; readonly blobs: Readonly<Record<string, string>> }> {
  return { certificate, blobs: await bundled(cas, [certificate.proof.receiptRef, certificate.runRef, ...(certificate.proof.engine === 'program' ? [casRef(certificate.proof.image), ...(certificate.proof.modules ?? []).map(m => m.module)] : [])]) }
}

/** Put a proof's blobs and build its certificate. `open`: see `showWasiProcessRun`; the owner of a hidden run says which. */
export async function putWasiProcessProof(cas: ContentAddressedStore, input: WasiProcessEngine & {
  readonly receipt: Uint8Array
  readonly run: Pick<WasiProcessRun, 'fields' | 'stated' | 'invocation' | 'journal'>
  readonly open?: readonly RunField[]
}): Promise<WasiProcessProof> {
  const { receipt, run, open, ...engine } = input
  if (open === undefined && run.invocation.salt.some(byte => byte !== 0)) throw new Error('WASI_PROCESS_OPEN_FIELDS_MISSING')
  // A run's journal names the RISC Zero guest by which it could take other proofs. A Wasm-native proof takes none, and says the run's name alone
  return putShownWasiProcessProof(cas, { ...engine, receipt, shown: showWasiProcessRun(run, open), journal: engine.profile === 'wasm-native/v1' ? run.stated.run : run.journal })
}
/** The same for a run that somebody has shown (`showWasiProcessRun`), with the journal of its proof. */
export async function putShownWasiProcessProof(cas: ContentAddressedStore, input: WasiProcessEngine & {
  readonly receipt: Uint8Array
  readonly shown: Uint8Array
  readonly journal: Uint8Array
}): Promise<WasiProcessProof> {
  const { receipt, shown, journal, ...engine } = input, run = takeRun(shown), by = journal.length === 64 ? journal.subarray(32) : undefined
  if (run === null || !equal(journal, runJournal(run.run, by)) || (engine.profile === 'wasm-native/v1' && by !== undefined)) throw new Error('WASI_PROCESS_RUN_INVALID')
  // Everybody has the keys of a public run. Another key belongs to one that has something to hide
  if (engine.profile === 'sp1-rv64-wasi/v1' && Object.entries(run.open).some(([field, { key }]) => !equal(key, runKey(PUBLIC_RUN, field as RunField)))) throw new Error('WASI_PROCESS_PROOF_DOES_NOT_HIDE')
  if (engine.engine === 'program') isOf(engine.image, run)
  else if (engine.engine === 'jet' || engine.engine === 'aot') fitsBuild(engine.engine === 'jet' ? engine.jet : engine.sp1, run)
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  return {
    format: WASI_PROCESS_PROOF_FORMAT,
    proof: { ...engine, verifierRef: VERIFIERS[engine.profile], receiptRef: await blob(receipt) },
    runRef: await blob(shown),
    ...(by === undefined ? {} : { by: bytesToHex(by) }),
  }
}

/** Refuses a run that doesn't itself say what the image of a translated program says of it. */
function fitsBuild(build: { readonly modules: readonly string[]; readonly maxMemoryBytes: number }, run: HandedRun): void {
  const program = run.open.program?.bytes, limits = run.open.limits?.bytes
  if (program === undefined || limits === undefined || !Array.isArray(build.modules) || !build.modules.includes(casRef(bytesToHex(program))) ||
    Number(new DataView(limits.buffer, limits.byteOffset, limits.length).getBigUint64(8, true)) !== build.maxMemoryBytes) throw new Error('WASI_PROCESS_JET_MISMATCH')
}
/** Refuses a run that doesn't itself say that it is of this program. */
function isOf(image: string, run: HandedRun): void {
  const program = run.open.program?.bytes
  if (program === undefined || !HEX64.test(image) || bytesToHex(program) !== image) throw new Error('WASI_PROCESS_IMAGE_MISMATCH')
}
/** So many modules a run can know (`MOST_MODULES` in proofs/wasm-native). */
const MOST_RUN_MODULES = 510
/** What a proof of a program that all may know is checked against: roots, or the program itself for one that is folded. Which it is stands behind the form's name (`With` in proofs/wasm-native/checker/src/wire.rs). */
async function byModules(cas: ContentAddressedStore, receipt: Uint8Array, modules: readonly RunModule[], roots: ModuleRoots | undefined, fuel: FuelMeter): Promise<{ readonly module: Uint8Array } | { readonly roots: Uint8Array }> {
  const [first, ...others] = modules, beside = ({ 0: 1, 1: 2, 7: 4 } as const)[receipt[15]!]
  // Only beside the system there are others
  if ((beside === undefined || beside === 1) && others.length > 0) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  if (beside === undefined) return { module: await readProofBlob(cas, first!.module, WASM_NATIVE_MAX_MODULE_BYTES, fuel) }
  return { roots: await moduleRoots(cas, modules, beside, { ...(roots === undefined ? {} : { roots }), fuel }) }
}
/** What a receipt is checked against, once the caller trusts it for this run. Nothing: the verifier's own image. */
async function trustedImage(cas: ContentAddressedStore, by: WasiProcessEngine, run: HandedRun, options: Omit<WasiProcessProofOptions, 'verifiedBatches'>, fuel: FuelMeter): Promise<{ readonly image?: Uint8Array; readonly modules?: readonly RunModule[] }> {
  if (by.profile === 'wasm-native/v1') {
    if (by.engine === 'program') {
      isOf(by.image, run)
      const others: unknown = by.modules ?? []
      if (!Array.isArray(others) || others.length >= MOST_RUN_MODULES || !others.every(m => isRecord(m) && typeof m.module === 'string' && CAS_REF_RE.test(m.module) && ['undefined', 'boolean'].includes(typeof m.exceptions))) throw new Error('WASI_PROCESS_PROOF_FORMAT')
      return { modules: [{ module: casRef(by.image) }, ...others as readonly RunModule[]] }
    }
    if (by.engine !== 'hidden-program') throw new Error('WASI_PROCESS_PROOF_FORMAT')
    if (options.trustedJetImages?.has(by.image) !== true || !HEX64.test(by.image)) throw new Error('WASI_PROCESS_JET_UNTRUSTED')
    return { image: hexToBytes(by.image) }
  }
  if (by.engine === 'reference') {
    const pinned = by.profile === 'risc0-wasi/v1' ? WASI_PROCESS_REFERENCE_IMAGE_ID : WASI_SP1_REFERENCE_VK
    if (by.image !== pinned || !HEX64.test(pinned)) throw new Error('WASI_PROCESS_IMAGE_MISMATCH')
    return by.profile === 'risc0-wasi/v1' ? {} : { image: hexToBytes(pinned) }
  }
  if (by.engine === 'jet' && by.profile === 'risc0-wasi/v1') {
    const jet: WasiProcessJetBuild | undefined = by.jet
    if (jet === undefined || options.trustedJetImages?.has(by.image) !== true) throw new Error('WASI_PROCESS_JET_UNTRUSTED')
    if (jet.format !== 'chronolog-wasi-jet-build/v2' || jet.translator !== WASI_PROCESS_JET_TRANSLATOR || jet.imageId !== by.image || !HEX64.test(jet.imageId)) throw new Error('WASI_PROCESS_JET_MISMATCH')
    fitsBuild(jet, run)
    return { image: hexToBytes(jet.imageId) }
  }
  if (by.engine !== 'aot' || by.profile !== 'sp1-rv64-wasi/v1') throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const sp1: WasiProcessSp1Build | undefined = by.sp1
  if (sp1 === undefined || sp1.vkHash !== by.image) throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  const trusted = isTrustedSp1Build(sp1, options)
  if (!isValidSp1Build(sp1)) throw new Error(trusted ? 'WASI_PROCESS_JET_MISMATCH' : 'WASI_PROCESS_JET_UNTRUSTED')
  fitsBuild(sp1, run)
  if (!trusted && !(await verifySp1BuildViaCompileProof(cas, sp1, options, fuel))) throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  return { image: hexToBytes(sp1.vkHash) }
}

export interface VerifyWasiProcessReceiptOptions {
  readonly fuel?: FuelMeter
  readonly profile?: WasiProcessProofProfile
}
export interface VerifyWasiProcessProofOptions extends Omit<WasiProcessProofOptions, 'verifiedBatches'> {
  /** What the checker takes the proof for, in the bytes of `place`. Default: nothing. A proof for anything else is refused. */
  readonly place?: Uint8Array
  /** Fields as the checker expects them. A public run has to have them, also where the certificate keeps them closed; a hidden one has to open them. */
  readonly expect?: OpenFields
}
const VERIFY_WASI_PROCESS_RECEIPT_OPTIONS = optionKeys<VerifyWasiProcessReceiptOptions>()(['fuel', 'profile'])
const VERIFY_WASI_PROCESS_PROOF_OPTIONS = optionKeys<VerifyWasiProcessProofOptions>()([
  'fuel', 'trustedJetImages', 'vkWords', 'trustedVkSigners', 'vkThreshold', 'compileProofs', 'trustedVkBindings', 'moduleRoots', 'expect', 'place',
])

/**
 * How far a proof system keeps what a proof is about to itself. `upstream-claim`: RISC Zero puts random rows into the last proof
 * and says that it hides, without a written proof of it. `none`: a compressed SP1 receipt has no random rows, so its openings are
 * values of the run. `own-claim`: the construction is ours, we say why it hides (docs/WASM_NATIVE_PROOFS.md), and nobody outside has reviewed it yet. No profile is `proven` yet, and none may be named
 * so without an argument that others have checked.
 */
export const WASI_PROCESS_PROOF_HIDING = {
  'risc0-wasi/v1': 'upstream-claim',
  'sp1-rv64-wasi/v1': 'none',
  'wasm-native/v1': 'own-claim',
} as const satisfies Readonly<Record<WasiProcessProofProfile, WasiProcessVerdict['hiding']>>

export interface WasiProcessVerdict {
  /** The run that was proved, by its names. */
  readonly run: HandedRun
  /** What the certificate opens, checked. A field that is missing here is hidden: a checker that needs it refuses. */
  readonly open: OpenFields
  readonly hiding: 'proven' | 'upstream-claim' | 'own-claim' | 'none'
}

/**
 * Check a process proof: that the certificate's fields are those of its run, that the run is for `place`, went by this device's rules and has what the caller expects, that the image is trusted for it
 * (the pinned reference guest, or a translated program that the caller trusts), and at last the receipt, with the pinned verifier (Wasm, metered by `fuel`).
 */
export async function verifyWasiProcessProof(cas: ContentAddressedStore, proof: WasiProcessProof, options: VerifyWasiProcessProofOptions = {}): Promise<WasiProcessVerdict> {
  assertKnownOptions(options, VERIFY_WASI_PROCESS_PROOF_OPTIONS, 'verifyWasiProcessProof')
  if (proof.format !== WASI_PROCESS_PROOF_FORMAT || !isRecord(proof.proof) || !Object.hasOwn(VERIFIERS, proof.proof.profile) || proof.proof.verifierRef !== VERIFIERS[proof.proof.profile]) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const { profile } = proof.proof, fuel = options.fuel ?? new FuelMeter(CHECK_FUEL)
  const { run, open } = await shownRun(cas, proof.runRef, fuel)
  if (open.place === undefined || !equal(open.place, options.place ?? new Uint8Array())) throw new Error('WASI_PROCESS_PLACE_MISMATCH')
  // By other rules the same program does something else, and a prover of those has pinned guests, too
  if (!has(run, { rules: utf8(PROCESS_RULES) })) throw new Error('WASI_PROCESS_RULES_MISMATCH')
  // A name that no run has, or one without its bytes, would compare nothing
  if (options.expect !== undefined && !Object.entries(options.expect).every(([field, bytes]) => (RUN_FIELDS as readonly string[]).includes(field) && bytes instanceof Uint8Array)) throw new Error('WASI_PROCESS_EXPECT_INVALID')
  if (options.expect !== undefined && !has(run, options.expect)) throw new Error('WASI_PROCESS_RUN_MISMATCH')
  if (proof.by !== undefined && (profile !== 'risc0-wasi/v1' || proof.by !== WASI_PROCESS_REFERENCE_IMAGE_ID)) throw new Error('WASI_PROCESS_REFERENCE_MISMATCH')
  const { modules, ...image } = await trustedImage(cas, proof.proof, run, options, fuel)
  // Bindings first (cheap); the metered receipt check last
  const receipt = await readProofBlob(cas, proof.proof.receiptRef, WASI_PROCESS_MAX_RECEIPT_BYTES[profile], fuel)
  const journal = runJournal(run.run, proof.by === undefined ? undefined : hexToBytes(proof.by))
  const against = modules === undefined ? image : await byModules(cas, receipt, modules, options.moduleRoots, fuel)
  await verifyWasiProcessReceipt({ receipt, journal, ...against }, { profile, fuel })
  return { run, open, hiding: WASI_PROCESS_PROOF_HIDING[profile] }
}

/**
 * Check a receipt with the pinned verifier for `options.profile` (default `'risc0-wasi/v1'`),
 * metered by `fuel`: against the compiled-in reference image (RISC Zero), or against an explicit
 * (already trusted) jet / SP1 Mode B verifying key image.
 */
export async function verifyWasiProcessReceipt(
  input: { readonly receipt: Uint8Array; readonly journal: Uint8Array; readonly image?: Uint8Array; readonly module?: Uint8Array; readonly roots?: Uint8Array },
  options: VerifyWasiProcessReceiptOptions = {},
): Promise<void> {
  assertKnownOptions(options, VERIFY_WASI_PROCESS_RECEIPT_OPTIONS, 'verifyWasiProcessReceipt')
  const profile = options.profile ?? 'risc0-wasi/v1'
  const verifier = await wasiProcessReceiptVerifier(profile)
  verifier.verify(input, {
    ...(options.fuel === undefined ? {} : { fuel: options.fuel }),
    maxMemoryBytes: WASI_PROCESS_VERIFIER_MEMORY,
    maxReceiptBytes: WASI_PROCESS_MAX_RECEIPT_BYTES[profile],
  })
}

/** Magic prefix (`CGZ1`) for deterministic RFC 1951 deflate-compressed SP1 receipts (`~1.21 MiB -> ~803 KiB`). */
export const SP1_COMPRESSED_RECEIPT_MAGIC = new Uint8Array([0x43, 0x47, 0x5a, 0x31])

function adler32(bytes: Uint8Array): number {
  let s1 = 1, s2 = 0
  for (let i = 0; i < bytes.length; ) {
    const end = Math.min(i + 5552, bytes.length)
    for (; i < end; i++) {
      s1 += bytes[i]!
      s2 += s1
    }
    s1 %= 65521
    s2 %= 65521
  }
  return ((s2 << 16) | s1) >>> 0
}

/**
 * Wrap a raw SP1 compressed receipt (`[1, 0, 0, 0]...`) in deterministic
 * `CGZ1 || u32_le(rawLen) || raw_deflate || u32_le(adler32)` framing accepted directly by
 * `sp1-receipt-verifier.wasm` and in-OS `chronolog_proc.zk_verify`.
 */
export function compressSp1Receipt(raw: Uint8Array): Uint8Array {
  if (raw.length < 4 || raw.length > WASI_PROCESS_MAX_RECEIPT_BYTES['sp1-rv64-wasi/v1']) {
    throw new Error('WASI_PROCESS_PROOF_BYTES_INVALID')
  }
  if (raw[0] === 0x43 && raw[1] === 0x47 && raw[2] === 0x5a && raw[3] === 0x31) return Uint8Array.from(raw)
  const deflated = deflateRawDeterministic(raw)
  const header = new Uint8Array(8)
  header.set(SP1_COMPRESSED_RECEIPT_MAGIC, 0)
  new DataView(header.buffer).setUint32(4, raw.length, true)
  const trailer = new Uint8Array(4)
  new DataView(trailer.buffer).setUint32(0, adler32(raw), true)
  return concatBytes(header, deflated, trailer)
}

export const WASI_PROCESS_BATCH_JOURNAL_FORMAT = 'chronolog-wasi-process-batch/v1' as const

export interface WasiProcessBatchRun {
  readonly vk: string
  readonly journalSha256: string
}

export interface WasiProcessBatchStatement {
  readonly format: typeof WASI_PROCESS_BATCH_JOURNAL_FORMAT
  readonly runs: readonly WasiProcessBatchRun[]
}

/** Parse and canonically validate a recursive SP1 batch aggregator journal (`chronolog-wasi-process-batch/v1`). */
export function parseWasiProcessBatchJournal(bytes: Uint8Array): WasiProcessBatchStatement {
  if (bytes.length === 0 || bytes.length > 32768) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  let text: string, parsed: unknown
  try { text = decodeUtf8(bytes); parsed = JSON.parse(text) } catch { throw new Error('WASI_PROCESS_JOURNAL_INVALID') }
  if (!isRecord(parsed) || parsed.format !== WASI_PROCESS_BATCH_JOURNAL_FORMAT || !Array.isArray(parsed.runs) ||
    parsed.runs.length === 0 || parsed.runs.length > 64) {
    throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  }
  const runs: WasiProcessBatchRun[] = []
  for (const item of parsed.runs) {
    if (!isRecord(item) || typeof item.vk !== 'string' || !HEX64.test(item.vk) ||
      typeof item.journalSha256 !== 'string' || !HEX64.test(item.journalSha256)) {
      throw new Error('WASI_PROCESS_JOURNAL_INVALID')
    }
    runs.push({ vk: item.vk, journalSha256: item.journalSha256 })
  }
  const canonical = `{"format":"${WASI_PROCESS_BATCH_JOURNAL_FORMAT}","runs":[${runs.map(r => `{"journalSha256":"${r.journalSha256}","vk":"${r.vk}"}`).join(',')}]}`
  if (text !== canonical) throw new Error('WASI_PROCESS_JOURNAL_NON_CANONICAL')
  return { format: WASI_PROCESS_BATCH_JOURNAL_FORMAT, runs }
}

/**
 * Verify ONE recursive SP1 batch proof (`wasi-sp1-aggregator`) that folds `N` individual SP1
 * process proofs into a single constant-size receipt (`~803 KiB` compressed, `~222k` verifier fuel).
 * If `input.runs` is provided, every supplied `(vk, journal)` pair must match the batch journal in order.
 */
export async function verifyWasiProcessBatchProof(
  input: {
    readonly receipt: Uint8Array
    readonly journal: Uint8Array
    readonly aggregatorVk: string
    readonly runs?: readonly { readonly vk: string; readonly journal: Uint8Array | string }[]
  },
  options: { readonly fuel?: FuelMeter } = {},
): Promise<WasiProcessBatchStatement> {
  if (!HEX64.test(input.aggregatorVk)) throw new Error('WASI_PROCESS_PROOF_IMAGE_INVALID')
  const statement = parseWasiProcessBatchJournal(input.journal)
  if (input.runs !== undefined) {
    if (input.runs.length !== statement.runs.length) throw new Error('WASI_PROCESS_BATCH_MISMATCH')
    for (let i = 0; i < input.runs.length; i++) {
      const expected = input.runs[i]!
      const actual = statement.runs[i]!
      const jBytes = typeof expected.journal === 'string' ? utf8(expected.journal) : expected.journal
      if (expected.vk !== actual.vk || bytesToHex(sha256Sync(jBytes)) !== actual.journalSha256) {
        throw new Error('WASI_PROCESS_BATCH_MISMATCH')
      }
    }
  }
  await verifyWasiProcessReceipt(
    { receipt: input.receipt, journal: input.journal, image: hexToBytes(input.aggregatorVk) },
    { profile: 'sp1-rv64-wasi/v1', ...(options.fuel === undefined ? {} : { fuel: options.fuel }) },
  )
  return statement
}

export const WASI_PROCESS_BATCH_PROOF_FORMAT = 'chronolog-wasi-process-batch-proof/v2' as const

/** One run of a batch: what proved it, and the run (`WasiProcessProof.runRef`). */
export type WasiProcessBatchEntry = Extract<WasiProcessEngine, { readonly profile: 'sp1-rv64-wasi/v1' | WasiProcessProofProfile }> & { readonly profile: 'sp1-rv64-wasi/v1'; readonly runRef: string }

/**
 * A single recursive SP1 batch proof settling `N` (`1..=64`) WASI process derivations with one
 * `~795 KiB` compressed receipt (`wasi-sp1-aggregator`) and one `~222k` fuel verifier invocation.
 */
export interface WasiProcessBatchProof {
  readonly format: typeof WASI_PROCESS_BATCH_PROOF_FORMAT
  readonly profile: 'sp1-rv64-wasi/v1'
  readonly verifierRef: string
  /** Pinned `wasi-sp1-aggregator` VK (`WASI_SP1_AGGREGATOR_VK` by default). */
  readonly aggregatorVk: string
  readonly receiptRef: string
  readonly batchJournalRef: string
  readonly entries: readonly WasiProcessBatchEntry[]
}

export type WasiProcessProofOrBatch = WasiProcessProof | WasiProcessBatchProof

export const isWasiProcessBatchProof = (proof: WasiProcessProofOrBatch): proof is WasiProcessBatchProof =>
  proof.format === WASI_PROCESS_BATCH_PROOF_FORMAT

/** Put a recursive batch proof's blobs and build its certificate. */
export async function putWasiProcessBatchProof(
  cas: ContentAddressedStore,
  input: {
    readonly receipt: Uint8Array
    readonly batchJournal: string
    readonly aggregatorVk?: string
    readonly entries: readonly (WasiProcessEngine & { readonly profile: 'sp1-rv64-wasi/v1'; readonly run: Pick<WasiProcessRun, 'fields' | 'stated' | 'invocation'> })[]
  },
): Promise<WasiProcessBatchProof> {
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const receiptRef = await blob(input.receipt)
  const batchJournalRef = await blob(utf8(input.batchJournal))
  const entries: WasiProcessBatchEntry[] = []
  if (input.entries.some(({ run }) => run.invocation.salt.some(byte => byte !== 0))) throw new Error('WASI_PROCESS_PROOF_DOES_NOT_HIDE')
  for (const { run, ...engine } of input.entries) entries.push({ ...engine, runRef: await blob(showWasiProcessRun(run)) })
  return {
    format: WASI_PROCESS_BATCH_PROOF_FORMAT,
    profile: 'sp1-rv64-wasi/v1',
    verifierRef: SP1_RECEIPT_VERIFIER_CAS_REF,
    aggregatorVk: input.aggregatorVk ?? WASI_SP1_AGGREGATOR_VK,
    receiptRef,
    batchJournalRef,
    entries,
  }
}

/** Self-contained bundle of a recursive batch proof for in-OS `zk verify`. */
export async function wasiProcessBatchProofBundle(
  cas: ContentAddressedStore,
  certificate: WasiProcessBatchProof,
): Promise<{ readonly certificate: WasiProcessBatchProof; readonly blobs: Readonly<Record<string, string>> }> {
  return { certificate, blobs: await bundled(cas, [certificate.receiptRef, certificate.batchJournalRef, ...certificate.entries.map(e => e.runRef)]) }
}

export interface WasiProcessProofOptions {
  /** Jet images / SP1 VKs this replica reproduced or otherwise trusts (data, never a callback). */
  readonly trustedJetImages?: ReadonlySet<string>
  /** What members said of SP1 builds, in entries that a log took (`wasiSp1VkWord`). */
  readonly vkWords?: readonly WasiSp1VkWord[]
  /** Whose word on an SP1 build counts, by id (or `'*'`). */
  readonly trustedVkSigners?: ReadonlySet<string> | '*'
  /** Distinct trusted VK signers required per Mode B build (default `1`). */
  readonly vkThreshold?: number
  /** Proof-carrying Mode B compilation certificates (`wasi-sp1-compiler`), used with `trustedVkBindings`. */
  readonly compileProofs?: readonly WasiSp1CompileProof[]
  /** Trusted `stampedElfSha256 -> vkHash` bindings (e.g., from local `wasi-sp1-prover vk` or verified VK setup). */
  readonly trustedVkBindings?: ReadonlyMap<string, string>
  /** Roots of modules, for our own proofs (`parseModuleRoots`): of those that the checker has no room to lower itself. Trusted like the checker. */
  readonly moduleRoots?: ModuleRoots
  readonly fuel?: FuelMeter
  /** Optional per-table cache of already-verified recursive batch STARK receipts (`receiptRef:batchJournalRef:aggregatorVk -> statement`). */
  readonly verifiedBatches?: Map<string, WasiProcessBatchStatement>
}

/**
 * Adopt one derivation from a recursive `WasiProcessBatchProof`. Verifies the shared `~795 KiB`
 * SP1 recursive receipt ONCE per `(receiptRef, batchJournalRef, aggregatorVk)` (when `verifiedBatches`
 * is provided) so settling `N` derivations in `DerivationTable` pays only 1 STARK verification.
 */
export async function adoptWasiProcessBatchProof(
  cas: ContentAddressedStore,
  partition: CasPartition | 'any',
  descriptor: WasiProcV3Descriptor,
  inputs: JsonValue,
  batch: WasiProcessBatchProof,
  options: WasiProcessProofOptions = {},
): Promise<AdoptedWasiProcess> {
  if (descriptor.processes !== undefined && descriptor.processes !== 'posix-processes-v1') throw new Error('WASI_PROCESS_NOT_PROVABLE:processes')
  if (batch.format !== WASI_PROCESS_BATCH_PROOF_FORMAT || batch.profile !== 'sp1-rv64-wasi/v1' ||
    batch.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF || !Array.isArray(batch.entries) ||
    batch.entries.length === 0 || batch.entries.length > 64) {
    throw new Error('WASI_PROCESS_PROOF_FORMAT')
  }
  if (batch.aggregatorVk !== WASI_SP1_AGGREGATOR_VK && options.trustedJetImages?.has(batch.aggregatorVk) !== true) {
    throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  }
  const fuel = options.fuel ?? new FuelMeter(8_000_000)
  // The entry that answers this question (cheap local checks before STARK verification)
  let matched: { readonly at: number; readonly entry: WasiProcessBatchEntry; readonly run: HandedRun; readonly open: OpenFields; readonly programs: readonly WasiProcessExecutable[] } | undefined
  const ask = await question(cas, partition, descriptor, inputs), entries: readonly WasiProcessBatchEntry[] = batch.entries
  for (let at = 0; at < entries.length && matched === undefined; at++) {
    const entry = entries[at]!, { run, open } = await shownRun(cas, entry.runRef, fuel), programs = ask(run, open)
    if (programs !== undefined) matched = { at, entry, run, open, programs }
  }
  if (matched === undefined) throw new Error('WASI_PROCESS_INVOCATION_MISMATCH')
  if (matched.entry.profile !== 'sp1-rv64-wasi/v1') throw new Error('WASI_PROCESS_PROOF_FORMAT')
  await trustedImage(cas, matched.entry, matched.run, options, fuel)
  const adopted = adoptedRun(matched.open)

  // Verify (or reuse cached verified) recursive batch STARK receipt.
  const cacheKey = `${batch.receiptRef}:${batch.batchJournalRef}:${batch.aggregatorVk}`
  let batchStmt = options.verifiedBatches?.get(cacheKey)
  if (batchStmt === undefined) {
    const batchJournalBytes = await readProofBlob(cas, batch.batchJournalRef, 32768, fuel)
    const receiptBytes = await readProofBlob(cas, batch.receiptRef, WASI_PROCESS_MAX_RECEIPT_BYTES['sp1-rv64-wasi/v1'], fuel)
    batchStmt = await verifyWasiProcessBatchProof(
      { receipt: receiptBytes, journal: batchJournalBytes, aggregatorVk: batch.aggregatorVk },
      { fuel },
    )
    if (options.verifiedBatches !== undefined) {
      if (options.verifiedBatches.size >= 256) options.verifiedBatches.clear()
      options.verifiedBatches.set(cacheKey, batchStmt)
    }
  }
  const proved = batchStmt.runs[matched.at]
  if (proved === undefined || proved.vk !== matched.entry.image || proved.journalSha256 !== bytesToHex(sha256Sync(matched.run.run))) throw new Error('WASI_PROCESS_BATCH_MISMATCH')

  await checkProvedPrograms(cas, partition, matched.programs)
  return adopted
}

/** Reference helper for the pinned `wasi-sp1-base` host digest string (`sha256:...`). */
export const WASI_SP1_BASE_HOST_REF = `sha256:${WASI_SP1_BASE_ELF_SHA256}` as const

// --- On-log claim notes for automatic LogSession / DerivationClaimIndex ingestion ---------

/** The note by which the author of an entry gives their word that a build has the key it names. Whoever trusts them takes its proofs without a list of `trustedJetImages`. */
export function wasiSp1VkNote(sp1: WasiProcessSp1Build): EntryStatement {
  if (!isValidSp1Build(sp1)) throw new Error('WASI_PROCESS_JET_MISMATCH')
  return claimNote({ kind: 'build', derivationHash: wasiSp1BuildDrvRef(sp1), outputRoot: casRef(sp1.vkHash), runtime: WASI_SP1_VK_FORMAT, context: { sp1 } })
}

/** Build a log entry `claim` note carrying a single `WasiProcessProof` for `drvHash`. */
export function wasiProcessProofClaimNote(
  drvHash: string,
  proof: WasiProcessProof,
): { readonly relation: 'claim'; readonly value: Record<string, unknown> } {
  return {
    relation: 'claim',
    value: {
      kind: 'execution',
      derivationHash: drvHash,
      outputRoot: proof.proof.receiptRef,
      runtime: WASI_PROCESS_PROOF_FORMAT,
      context: { proof },
    },
  }
}

/** Build a log entry `claim` note carrying a recursive N-to-1 `WasiProcessBatchProof` for `drvHashes`. */
export function wasiProcessBatchProofClaimNote(
  drvHashes: readonly string[],
  batchProof: WasiProcessBatchProof,
): { readonly relation: 'claim'; readonly value: Record<string, unknown> } {
  if (drvHashes.length === 0) throw new Error('WASI_PROCESS_BATCH_MISMATCH')
  return {
    relation: 'claim',
    value: {
      kind: 'execution',
      derivationHash: drvHashes[0]!,
      outputRoot: batchProof.receiptRef,
      runtime: WASI_PROCESS_BATCH_PROOF_FORMAT,
      context: { drvHashes: [...drvHashes], batchProof },
    },
  }
}

/** Build a log entry `claim` note carrying a proof-carrying Mode B `WasiSp1CompileProof`. */
export function wasiSp1CompileProofClaimNote(cert: WasiSp1CompileProof, derivationHash: string): EntryStatement {
  return claimNote({
    kind: 'build',
    derivationHash,
    outputRoot: cert.receiptRef,
    runtime: WASI_SP1_COMPILE_PROOF_FORMAT,
    context: { compileProof: cert as unknown as JsonValue },
  })
}

/** Build a log entry `claim` note carrying a recursive multi-quantum `WasiProcessChainProof`. */
export function wasiProcessChainProofClaimNote(cert: WasiProcessChainProof, derivationHash: string): EntryStatement {
  return claimNote({
    kind: 'execution',
    derivationHash,
    outputRoot: cert.receiptRef,
    runtime: WASI_PROCESS_CHAIN_PROOF_FORMAT,
    context: { chainProof: cert as unknown as JsonValue },
  })
}

// --- Proof-carrying Mode B compilation (`chronolog-wasi-sp1-compile/v1`) ------------------

export const WASI_SP1_COMPILE_JOURNAL_FORMAT = 'chronolog-wasi-sp1-compile/v1' as const
export const WASI_SP1_COMPILE_PROOF_FORMAT = 'chronolog-wasi-sp1-compile-proof/v1' as const

export interface WasiSp1CompileStatement {
  readonly format: typeof WASI_SP1_COMPILE_JOURNAL_FORMAT
  readonly baseHost: string
  readonly compiler: string
  readonly maxMemoryBytes: number
  readonly modules: readonly string[]
  readonly stampedElfSha256: string
}

export interface WasiSp1CompileProof {
  readonly format: typeof WASI_SP1_COMPILE_PROOF_FORMAT
  readonly profile: 'sp1-rv64-wasi/v1'
  readonly verifierRef: string
  readonly compilerVk: string
  readonly receiptRef: string
  readonly journalRef: string
}

/** Parse and canonically validate a `wasi-sp1-compiler` compilation proof journal. */
export function parseWasiSp1CompileJournal(bytes: Uint8Array | string): WasiSp1CompileStatement {
  const text = typeof bytes === 'string' ? bytes : decodeUtf8(bytes)
  if (text.length === 0 || text.length > 32768) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  let parsed: unknown
  try { parsed = JSON.parse(text) } catch { throw new Error('WASI_PROCESS_JOURNAL_INVALID') }
  if (!isRecord(parsed) || parsed.format !== WASI_SP1_COMPILE_JOURNAL_FORMAT ||
    typeof parsed.baseHost !== 'string' || !parsed.baseHost.startsWith('sha256:') ||
    typeof parsed.compiler !== 'string' || parsed.compiler.length === 0 ||
    !Number.isSafeInteger(parsed.maxMemoryBytes) || (parsed.maxMemoryBytes as number) <= 0 ||
    !Array.isArray(parsed.modules) || parsed.modules.length === 0 ||
    !parsed.modules.every(m => typeof m === 'string' && CAS_REF_RE.test(m)) ||
    typeof parsed.stampedElfSha256 !== 'string' || !HEX64.test(parsed.stampedElfSha256)) {
    throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  }
  const stmt: WasiSp1CompileStatement = {
    format: WASI_SP1_COMPILE_JOURNAL_FORMAT,
    baseHost: parsed.baseHost,
    compiler: parsed.compiler,
    maxMemoryBytes: parsed.maxMemoryBytes as number,
    modules: parsed.modules as string[],
    stampedElfSha256: parsed.stampedElfSha256,
  }
  const canonical = stableJson(stmt as unknown as JsonValue)
  if (text !== canonical) throw new Error('WASI_PROCESS_JOURNAL_NON_CANONICAL')
  return stmt
}

/** Put a proof-carrying compilation receipt + journal into CAS. */
export async function putWasiSp1CompileProof(
  cas: ContentAddressedStore,
  input: { readonly receipt: Uint8Array; readonly journal: string; readonly compilerVk?: string },
): Promise<WasiSp1CompileProof> {
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  parseWasiSp1CompileJournal(input.journal)
  return {
    format: WASI_SP1_COMPILE_PROOF_FORMAT,
    profile: 'sp1-rv64-wasi/v1',
    verifierRef: SP1_RECEIPT_VERIFIER_CAS_REF,
    compilerVk: input.compilerVk ?? WASI_SP1_COMPILER_VK,
    receiptRef: await blob(input.receipt),
    journalRef: await blob(utf8(input.journal)),
  }
}

/** Self-contained bundle of a proof-carrying compilation certificate for in-OS `zk verify`. */
export async function wasiSp1CompileProofBundle(
  cas: ContentAddressedStore,
  certificate: WasiSp1CompileProof,
): Promise<{ readonly certificate: WasiSp1CompileProof; readonly blobs: Readonly<Record<string, string>> }> {
  const blobs: Record<string, string> = {}
  for (const ref of new Set([certificate.receiptRef, certificate.journalRef])) {
    blobs[ref] = bytesToBase64(await readProofBlob(cas, ref, 8 * 1024 * 1024 + 65536, new FuelMeter(1_000_000_000)))
  }
  return { certificate, blobs }
}

async function verifySp1BuildViaCompileProof(
  cas: ContentAddressedStore,
  sp1: WasiProcessSp1Build,
  options: Pick<WasiProcessProofOptions, 'compileProofs' | 'trustedVkBindings' | 'vkWords' | 'trustedVkSigners' | 'vkThreshold'>,
  fuel: FuelMeter,
): Promise<boolean> {
  if (sp1.stampedElfSha256 === undefined || sp1.baseHost !== WASI_SP1_BASE_HOST_REF) return false
  if (options.compileProofs === undefined || options.compileProofs.length === 0) return false
  if (options.trustedVkBindings?.get(sp1.stampedElfSha256) !== sp1.vkHash &&
    !vouched(options, said => said.baseHost === WASI_SP1_BASE_HOST_REF && said.stampedElfSha256 === sp1.stampedElfSha256 && said.vkHash === sp1.vkHash)) return false
  for (const cp of options.compileProofs) {
    if (cp.format !== WASI_SP1_COMPILE_PROOF_FORMAT || cp.profile !== 'sp1-rv64-wasi/v1' ||
      cp.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF || cp.compilerVk !== WASI_SP1_COMPILER_VK) {
      continue
    }
    let stmt: WasiSp1CompileStatement
    try {
      const jBytes = await readProofBlob(cas, cp.journalRef, 32768, fuel)
      stmt = parseWasiSp1CompileJournal(jBytes)
    } catch (error) {
      if (error instanceof FuelExhaustedError) throw error
      continue
    }
    if (stmt.stampedElfSha256 !== sp1.stampedElfSha256 ||
      stmt.baseHost !== sp1.baseHost ||
      stmt.compiler !== sp1.compiler ||
      stmt.maxMemoryBytes !== sp1.maxMemoryBytes ||
      stmt.modules.length !== sp1.modules.length ||
      !stmt.modules.every((m, i) => m === sp1.modules[i])) {
      continue
    }
    try {
      await verifyWasiSp1CompileProof(cas, cp, { fuel, expectedBaseHost: WASI_SP1_BASE_HOST_REF })
      return true
    } catch (error) {
      if (error instanceof FuelExhaustedError) throw error
    }
  }
  return false
}

/**
 * Verify a proof-carrying Mode B compilation certificate (`wasi-sp1-compiler`), proving without
 * trusting any external compiler that compiling `(modules, maxMemoryBytes)` onto `baseHost` yields
 * the exact Mode B ELF whose digest is `stampedElfSha256`.
 */
export async function verifyWasiSp1CompileProof(
  cas: ContentAddressedStore,
  proof: WasiSp1CompileProof,
  options: { readonly fuel?: FuelMeter; readonly expectedBaseHost?: string; readonly trustedCompilerVks?: ReadonlySet<string> } = {},
): Promise<WasiSp1CompileStatement> {
  if (proof.format !== WASI_SP1_COMPILE_PROOF_FORMAT || proof.profile !== 'sp1-rv64-wasi/v1' ||
    proof.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF || !HEX64.test(proof.compilerVk)) {
    throw new Error('WASI_PROCESS_PROOF_FORMAT')
  }
  if (proof.compilerVk !== WASI_SP1_COMPILER_VK && options.trustedCompilerVks?.has(proof.compilerVk) !== true) {
    throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  }
  const fuel = options.fuel ?? new FuelMeter(8_000_000)
  const journalBytes = await readProofBlob(cas, proof.journalRef, 32768, fuel)
  const receipt = await readProofBlob(cas, proof.receiptRef, WASI_PROCESS_MAX_RECEIPT_BYTES['sp1-rv64-wasi/v1'], fuel)
  const stmt = parseWasiSp1CompileJournal(journalBytes)
  if (options.expectedBaseHost !== undefined && stmt.baseHost !== options.expectedBaseHost) {
    throw new Error('WASI_PROCESS_JET_MISMATCH')
  }
  await verifyWasiProcessReceipt(
    { receipt, journal: journalBytes, image: hexToBytes(proof.compilerVk) },
    { profile: 'sp1-rv64-wasi/v1', fuel },
  )
  return stmt
}

// --- Recursive multi-quantum / resident process chain proofs (`ramRoot_0 -> ... -> ramRoot_k`) ---

export const WASI_QUANTUM_STEP_JOURNAL_FORMAT = 'chronolog-wasi-quantum-step/v1' as const
export const WASI_PROCESS_CHAIN_JOURNAL_FORMAT = 'chronolog-wasi-process-chain/v1' as const
export const WASI_PROCESS_CHAIN_PROOF_FORMAT = 'chronolog-wasi-process-chain-proof/v1' as const

export interface WasiQuantumStepStatement {
  readonly format: typeof WASI_QUANTUM_STEP_JOURNAL_FORMAT
  readonly module: string
  readonly maxMemoryBytes: number
  readonly stepIndex: number
  readonly prevRamRoot: string
  readonly nextRamRoot: string
  readonly prevCheckpointRoot: string
  readonly nextCheckpointRoot: string
  readonly inputDigest: string
  readonly outputsDigest: string
  readonly maxStepFuel: number
  readonly fuelUsed: number
}

export interface WasiProcessChainStatement {
  readonly format: typeof WASI_PROCESS_CHAIN_JOURNAL_FORMAT
  readonly module: string
  readonly maxMemoryBytes: number
  /** How much each step could take. Where a step ends shows in what a program reads, so the same work in other slices is other work. */
  readonly maxStepFuel: number
  readonly fromStep: number
  readonly toStep: number
  readonly startRamRoot: string
  readonly endRamRoot: string
  readonly startCheckpointRoot: string
  readonly endCheckpointRoot: string
  readonly stepsCount: number
  readonly totalFuelUsed: number
  readonly stepVks: readonly string[]
  readonly stepJournalSha256s: readonly string[]
  /** What each step was given (`quantumInputDigest`). Only the reader knows what it should have been given. */
  readonly inputDigests: readonly string[]
}

export interface WasiProcessChainProof {
  readonly format: typeof WASI_PROCESS_CHAIN_PROOF_FORMAT
  readonly profile: 'sp1-rv64-wasi/v1'
  readonly verifierRef: string
  readonly aggregatorVk: string
  readonly receiptRef: string
  readonly chainJournalRef: string
}

/** Parse and canonically validate a recursive multi-quantum chain journal (`chronolog-wasi-process-chain/v1`). */
export function parseWasiProcessChainJournal(bytes: Uint8Array | string): WasiProcessChainStatement {
  const text = typeof bytes === 'string' ? bytes : decodeUtf8(bytes)
  if (text.length === 0 || text.length > 32768) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  let parsed: unknown
  try { parsed = JSON.parse(text) } catch { throw new Error('WASI_PROCESS_JOURNAL_INVALID') }
  if (!isRecord(parsed) || parsed.format !== WASI_PROCESS_CHAIN_JOURNAL_FORMAT ||
    typeof parsed.module !== 'string' || !CAS_REF_RE.test(parsed.module) ||
    !Number.isSafeInteger(parsed.maxMemoryBytes) || (parsed.maxMemoryBytes as number) <= 0 ||
    !Number.isSafeInteger(parsed.maxStepFuel) || (parsed.maxStepFuel as number) <= 0 ||
    !Number.isSafeInteger(parsed.fromStep) || (parsed.fromStep as number) < 0 ||
    !Number.isSafeInteger(parsed.toStep) || (parsed.toStep as number) < (parsed.fromStep as number) ||
    typeof parsed.startRamRoot !== 'string' || !HEX64.test(parsed.startRamRoot) ||
    typeof parsed.endRamRoot !== 'string' || !HEX64.test(parsed.endRamRoot) ||
    typeof parsed.startCheckpointRoot !== 'string' || !HEX64.test(parsed.startCheckpointRoot) ||
    typeof parsed.endCheckpointRoot !== 'string' || !HEX64.test(parsed.endCheckpointRoot) ||
    !Number.isSafeInteger(parsed.stepsCount) || (parsed.stepsCount as number) < 1 || (parsed.stepsCount as number) > 64 ||
    (parsed.toStep as number) !== (parsed.fromStep as number) + (parsed.stepsCount as number) - 1 ||
    !Number.isSafeInteger(parsed.totalFuelUsed) || (parsed.totalFuelUsed as number) < 0 ||
    !Array.isArray(parsed.stepVks) || parsed.stepVks.length !== parsed.stepsCount ||
    !parsed.stepVks.every(v => typeof v === 'string' && HEX64.test(v)) ||
    !Array.isArray(parsed.stepJournalSha256s) || parsed.stepJournalSha256s.length !== parsed.stepsCount ||
    !parsed.stepJournalSha256s.every(h => typeof h === 'string' && HEX64.test(h)) ||
    !Array.isArray(parsed.inputDigests) || parsed.inputDigests.length !== parsed.stepsCount ||
    !parsed.inputDigests.every(h => typeof h === 'string' && HEX64.test(h))) {
    throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  }
  const stmt: WasiProcessChainStatement = {
    format: WASI_PROCESS_CHAIN_JOURNAL_FORMAT,
    module: parsed.module,
    maxMemoryBytes: parsed.maxMemoryBytes as number,
    maxStepFuel: parsed.maxStepFuel as number,
    fromStep: parsed.fromStep as number,
    toStep: parsed.toStep as number,
    startRamRoot: parsed.startRamRoot,
    endRamRoot: parsed.endRamRoot,
    startCheckpointRoot: parsed.startCheckpointRoot,
    endCheckpointRoot: parsed.endCheckpointRoot,
    stepsCount: parsed.stepsCount,
    totalFuelUsed: parsed.totalFuelUsed as number,
    stepVks: parsed.stepVks as string[],
    stepJournalSha256s: parsed.stepJournalSha256s as string[],
    inputDigests: parsed.inputDigests as string[],
  }
  const canonical = stableJson(stmt as unknown as JsonValue)
  if (text !== canonical) throw new Error('WASI_PROCESS_JOURNAL_NON_CANONICAL')
  return stmt
}

/** Put a recursive multi-quantum chain proof into CAS. */
export async function putWasiProcessChainProof(
  cas: ContentAddressedStore,
  input: { readonly receipt: Uint8Array; readonly chainJournal: string; readonly aggregatorVk?: string },
): Promise<WasiProcessChainProof> {
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  parseWasiProcessChainJournal(input.chainJournal)
  return {
    format: WASI_PROCESS_CHAIN_PROOF_FORMAT,
    profile: 'sp1-rv64-wasi/v1',
    verifierRef: SP1_RECEIPT_VERIFIER_CAS_REF,
    aggregatorVk: input.aggregatorVk ?? WASI_SP1_AGGREGATOR_VK,
    receiptRef: await blob(input.receipt),
    chainJournalRef: await blob(utf8(input.chainJournal)),
  }
}

/** Self-contained bundle of a recursive multi-quantum chain proof for in-OS `zk verify`. */
export async function wasiProcessChainProofBundle(
  cas: ContentAddressedStore,
  certificate: WasiProcessChainProof,
): Promise<{ readonly certificate: WasiProcessChainProof; readonly blobs: Readonly<Record<string, string>> }> {
  const blobs: Record<string, string> = {}
  for (const ref of new Set([certificate.receiptRef, certificate.chainJournalRef])) {
    blobs[ref] = bytesToBase64(await readProofBlob(cas, ref, 8 * 1024 * 1024 + 65536, new FuelMeter(1_000_000_000)))
  }
  return { certificate, blobs }
}

/** SHA-256 over the parts, after the length and the text of what they are hashed for. */
function domainHashBytes(domain: string, ...parts: Uint8Array[]): Uint8Array {
  const length = new Uint8Array(4)
  new DataView(length.buffer).setUint32(0, domain.length, false)
  return sha256Sync(concatBytes(length, utf8(domain), Uint8Array.of(0), ...parts))
}
const QUANTUM_RAM_PAGE_BYTES = 4096
const QUANTUM_PAGE_DOMAIN = 'chronolog-wasi-quantum-page/v1'
const QUANTUM_NODE_DOMAIN = 'chronolog-wasi-quantum-node/v1'
/** What a step's journal names its input by, if the step had no files (`compute_input_digest`). */
export const quantumInputDigest = (stdin: Uint8Array): string => bytesToHex(domainHashBytes('chronolog-wasi-quantum-input/v1', stdin))
/** What a step's journal and a chain's name a checkpoint by (`checkpoint_root`). */
export const quantumCheckpointRoot = (checkpoint: Uint8Array): string => bytesToHex(domainHashBytes('chronolog-wasi-quantum-ckpt/v1', checkpoint))
/** Precomputed `domainHash('chronolog-wasi-quantum-page/v1', new Uint8Array(4096))`. */
const QUANTUM_EMPTY_PAGE_HASH = new Uint8Array([
  0x17, 0xf9, 0xef, 0xf1, 0xb8, 0xc4, 0x9b, 0xb0, 0x54, 0xe9, 0x77, 0xa5, 0x3c, 0xdc, 0xe8, 0x47,
  0x12, 0x54, 0x28, 0xe6, 0x8d, 0x82, 0x55, 0x05, 0x75, 0x4f, 0x4d, 0x5b, 0x8d, 0x2a, 0xda, 0x43,
])

function isAllZeroBytes(bytes: Uint8Array, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    if (bytes[i] !== 0) return false
  }
  return true
}

/**
 * Deterministic sparse binary SHA-256 Merkle root over 4 KiB (`4096`-byte) linear memory pages,
 * padded to the next power-of-two pages (minimum 1 page). Matches
 * `chronolog_wasm_compiler::exec::quantum::merkle_ram_root` byte-for-byte.
 */
export function computeMerkleRamRoot4KiB(bytes: Uint8Array): string {
  const rawPages = Math.max(1, Math.ceil(bytes.length / QUANTUM_RAM_PAGE_BYTES))
  let treePages = 1
  let height = 0
  while (treePages < rawPages) {
    treePages *= 2
    height++
  }
  let level: [number, Uint8Array][] = []
  for (let pageIdx = 0; pageIdx * QUANTUM_RAM_PAGE_BYTES < bytes.length; pageIdx++) {
    const start = pageIdx * QUANTUM_RAM_PAGE_BYTES
    const end = Math.min(start + QUANTUM_RAM_PAGE_BYTES, bytes.length)
    if (isAllZeroBytes(bytes, start, end)) continue
    let leaf: Uint8Array
    if (end - start === QUANTUM_RAM_PAGE_BYTES) {
      leaf = domainHashBytes(QUANTUM_PAGE_DOMAIN, bytes.subarray(start, end))
    } else {
      const padded = new Uint8Array(QUANTUM_RAM_PAGE_BYTES)
      padded.set(bytes.subarray(start, end))
      leaf = domainHashBytes(QUANTUM_PAGE_DOMAIN, padded)
    }
    level.push([pageIdx, leaf])
  }
  let empty: Uint8Array = QUANTUM_EMPTY_PAGE_HASH
  for (let h = 0; h < height; h++) {
    const next: [number, Uint8Array][] = []
    let i = 0
    while (i < level.length) {
      const [idx, hash] = level[i]!
      const parent = Math.floor(idx / 2)
      if ((idx & 1) === 0) {
        let right: Uint8Array
        if (i + 1 < level.length && level[i + 1]![0] === idx + 1) {
          right = level[i + 1]![1]
          i += 2
        } else {
          right = empty
          i += 1
        }
        next.push([parent, domainHashBytes(QUANTUM_NODE_DOMAIN, hash, right)])
      } else {
        i += 1
        next.push([parent, domainHashBytes(QUANTUM_NODE_DOMAIN, empty, hash)])
      }
    }
    level = next
    empty = domainHashBytes(QUANTUM_NODE_DOMAIN, empty, empty)
  }
  return bytesToHex(level.length > 0 ? level[0]![1] : empty)
}

export interface QuantumStepProverInput {
  readonly moduleBase64: string
  readonly maxMemoryBytes: number
  readonly stepIndex: number
  readonly maxStepFuel: number
  readonly prevRamBase64?: string
  readonly prevCheckpointBase64?: string
  readonly stdinBase64?: string
}

export interface QuantumStepProverResponse {
  readonly receipt: Uint8Array
  readonly vkFullHex: string
  readonly journal: string
  readonly nextRamBase64: string
  readonly nextCheckpointBase64: string
  readonly halted: boolean
}

export interface QuantumChainProverClient {
  proveQuantumStep(input: QuantumStepProverInput): Promise<QuantumStepProverResponse>
  proveChain(items: readonly {
    readonly receiptHex: string
    readonly vkFullHex: string
    readonly journalHex: string
  }[]): Promise<{
    readonly aggregatorVk: string
    readonly journal: string
    readonly receipt: Uint8Array
  }>
}

/**
 * Drive multi-quantum proving (`proveQuantumStep` -> `proveChain` -> `putWasiProcessChainProof`)
 * over a warm SP1 prover client, halting early once the module exits or after `maxSteps`.
 */
export async function proveQuantumChainViaClient(
  client: QuantumChainProverClient,
  cas: ContentAddressedStore,
  input: {
    readonly module: Uint8Array
    readonly maxMemoryBytes: number
    readonly maxStepFuel: number
    readonly maxSteps: number
    readonly stdinChunks?: readonly Uint8Array[]
  },
): Promise<{ readonly certificate: WasiProcessChainProof; readonly steps: number; readonly halted: boolean }> {
  if (!Number.isSafeInteger(input.maxMemoryBytes) || input.maxMemoryBytes <= 0 ||
    !Number.isSafeInteger(input.maxStepFuel) || input.maxStepFuel <= 0 ||
    !Number.isSafeInteger(input.maxSteps) || input.maxSteps < 1 || input.maxSteps > 64) {
    throw new Error('WASI_PROCESS_CHAIN_MISMATCH')
  }
  const moduleBase64 = bytesToBase64(input.module)
  let prevRamBase64: string | undefined
  let prevCheckpointBase64: string | undefined
  let halted = false
  const stepItems: { readonly receiptHex: string; readonly vkFullHex: string; readonly journalHex: string }[] = []
  for (let stepIndex = 0; stepIndex < input.maxSteps; stepIndex++) {
    const stdinChunk = input.stdinChunks?.[stepIndex]
    const step = await client.proveQuantumStep({
      moduleBase64,
      maxMemoryBytes: input.maxMemoryBytes,
      stepIndex,
      maxStepFuel: input.maxStepFuel,
      ...(prevRamBase64 === undefined ? {} : { prevRamBase64 }),
      ...(prevCheckpointBase64 === undefined ? {} : { prevCheckpointBase64 }),
      ...(stdinChunk === undefined || stdinChunk.length === 0 ? {} : { stdinBase64: bytesToBase64(stdinChunk) }),
    })
    stepItems.push({ receiptHex: bytesToHex(step.receipt), vkFullHex: step.vkFullHex, journalHex: bytesToHex(utf8(step.journal)) })
    prevRamBase64 = step.nextRamBase64
    prevCheckpointBase64 = step.nextCheckpointBase64
    halted = step.halted
    if (halted) break
  }
  const chain = await client.proveChain(stepItems)
  const certificate = await putWasiProcessChainProof(cas, {
    receipt: chain.receipt,
    chainJournal: chain.journal,
    aggregatorVk: chain.aggregatorVk,
  })
  return { certificate, steps: stepItems.length, halted }
}

/**
 * Verify ONE constant-size recursive chain proof (`~806 KiB`) attesting a contiguous sequence of
 * `stepsCount` resident/quantum transitions (`startRamRoot -> endRamRoot`, `startCheckpointRoot -> endCheckpointRoot`).
 */
export async function verifyWasiProcessChainProof(
  cas: ContentAddressedStore,
  proof: WasiProcessChainProof,
  options: {
    readonly fuel?: FuelMeter
    /** The guests whose word on a step counts (default: the pinned interpreting one). */
    readonly trustedStepVks?: ReadonlySet<string>
    readonly trustedAggregatorVks?: ReadonlySet<string>
    readonly expect?: {
      readonly module?: string
      readonly startRamRoot?: string
      readonly endRamRoot?: string
      readonly startCheckpointRoot?: string
      readonly endCheckpointRoot?: string
      readonly fromStep?: number
      readonly toStep?: number
    }
  } = {},
): Promise<WasiProcessChainStatement> {
  if (proof.format !== WASI_PROCESS_CHAIN_PROOF_FORMAT || proof.profile !== 'sp1-rv64-wasi/v1' ||
    proof.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF || !HEX64.test(proof.aggregatorVk)) {
    throw new Error('WASI_PROCESS_PROOF_FORMAT')
  }
  if (proof.aggregatorVk !== WASI_SP1_AGGREGATOR_VK && options.trustedAggregatorVks?.has(proof.aggregatorVk) !== true) {
    throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  }
  const fuel = options.fuel ?? new FuelMeter(8_000_000)
  const journalBytes = await readProofBlob(cas, proof.chainJournalRef, 32768, fuel)
  const receipt = await readProofBlob(cas, proof.receiptRef, WASI_PROCESS_MAX_RECEIPT_BYTES['sp1-rv64-wasi/v1'], fuel)
  const stmt = parseWasiProcessChainJournal(journalBytes)
  if (!stmt.stepVks.every(vk => options.trustedStepVks === undefined ? vk === WASI_SP1_QUANTUM_VK : options.trustedStepVks.has(vk))) {
    throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  }
  const exp = options.expect
  if (exp !== undefined) {
    if ((exp.module !== undefined && stmt.module !== exp.module) ||
      (exp.startRamRoot !== undefined && stmt.startRamRoot !== exp.startRamRoot) ||
      (exp.endRamRoot !== undefined && stmt.endRamRoot !== exp.endRamRoot) ||
      (exp.startCheckpointRoot !== undefined && stmt.startCheckpointRoot !== exp.startCheckpointRoot) ||
      (exp.endCheckpointRoot !== undefined && stmt.endCheckpointRoot !== exp.endCheckpointRoot) ||
      (exp.fromStep !== undefined && stmt.fromStep !== exp.fromStep) ||
      (exp.toStep !== undefined && stmt.toStep !== exp.toStep)) {
      throw new Error('WASI_PROCESS_CHAIN_MISMATCH')
    }
  }
  await verifyWasiProcessReceipt(
    { receipt, journal: journalBytes, image: hexToBytes(proof.aggregatorVk) },
    { profile: 'sp1-rv64-wasi/v1', fuel },
  )
  return stmt
}

function parseExecutables(raw: unknown): WasiProcessExecutable[] {
  if (!Array.isArray(raw) || raw.length > 256) throw new Error('WASI_PROCESS_PROOF_INCOMPLETE')
  return raw.map((e: unknown) => {
    if (!isRecord(e) || typeof e.package !== 'string' || typeof e.bin !== 'string' || typeof e.module !== 'string' || !isRecord(e.env) ||
      Object.values(e.env).some(v => typeof v !== 'string')) throw new Error('WASI_PROCESS_PROOF_INCOMPLETE')
    let limits: ChronologProgramLimits | undefined
    if (e.limits !== undefined) {
      const l = e.limits
      const int = (v: unknown) => v === undefined || (typeof v === 'number' && Number.isSafeInteger(v) && v > 0)
      if (!isRecord(l) || Object.keys(l).some(k => k !== 'maxFuel' && k !== 'maxMemoryBytes') || !int(l.maxFuel) || !int(l.maxMemoryBytes)) {
        throw new Error('WASI_PROCESS_PROOF_INCOMPLETE')
      }
      limits = limitsDoc(l)
    }
    return { package: e.package, bin: e.bin, module: e.module, env: e.env as Record<string, string>, ...(limits === undefined ? {} : { limits }) }
  })
}

export interface AdoptedWasiProcess {
  /** The proven runtime output, as executing this derivation returns it. */
  readonly output: JsonValue
  /** What the output names by reference of stdout and stderr: to be stored with it. The content of files (`wasiProcessContent`) is not in a run. */
  readonly streams: WasiProcessStreams
  /** The read set the run observed: validate it against the context. */
  readonly observed: WasiProcV3Reads
  /** The read set executing it reports: the observed one, for every outcome. */
  readonly reads: WasiProcV3Reads
}

/** The packages whose programs the run says it could start. A claim: `question` compares them. */
export async function wasiProcessProofPrograms(cas: ContentAddressedStore, runRef: string): Promise<readonly string[]> {
  const { open } = await shownRun(cas, runRef, new FuelMeter(1_000_000_000))
  return startable(open).map(e => e.package)
}
const startable = ({ grants }: OpenFields): WasiProcessExecutable[] => {
  const said: unknown = grants === undefined || grants.length === 0 ? {} : JSON.parse(decodeUtf8(grants))
  return parseExecutables(isRecord(said) ? said.executables ?? [] : undefined)
}

/** What a proof says of the run, as this runtime would record it. */
function adoptedRun(open: OpenFields): AdoptedWasiProcess {
  // A guest shows of a proof inside of the run that there is one of that name, not that the program was given it: it could have been given anything in its place, and a device that runs the program
  // would tell it so. So such a run says what it says of the proofs it took, and is no answer for whoever didn't check them
  if (open.given?.length !== 0) throw new Error('WASI_PROCESS_TAKES_PROOFS')
  const output = wasiProcessOutput(open), observed = wasiProcessReads(open)
  if (!fitsWasiProcV3Output(output)) throw new Error('WASI_PROCESS_OUTPUT_INVALID')
  if (!isRecord(observed.entries) || !isRecord(observed.dirs) || !Array.isArray(observed.log)) throw new Error('WASI_PROCESS_READS_INVALID')
  return { output, streams: wasiProcessStreams(open), observed, reads: observed }
}

/**
 * What this device asks when it derives: its own descriptor and inputs, stated as a run without a place. The run says only which modules its programs were proved as, and
 * the answer is these programs, for `checkProvedPrograms`. Undefined: the run answers another question.
 */
async function question(
  cas: ContentAddressedStore, partition: CasPartition | 'any', descriptor: WasiProcV3Descriptor, inputs: JsonValue,
): Promise<(run: HandedRun, open: OpenFields) => readonly WasiProcessExecutable[] | undefined> {
  if (descriptor.processes !== undefined && descriptor.processes !== 'posix-processes-v1') throw new Error('WASI_PROCESS_NOT_PROVABLE:processes')
  const command = await wasiRunCommand(cas, descriptor, inputs, partition), asked = isRecord(inputs) ? { ...inputs, args: [...command.args] } : inputs
  const mounted = { ...descriptor, packages: await wasiProcV3Packages(cas, descriptor, partition) }
  const stdin = await wasiProcV3Stdin(cas, isRecord(inputs) ? inputs : {}, partition)
  // The environment and the limits of a program are its package's own, whatever a proof ran it with
  const own = (program: string, bin: string, module: string): WasiProcessExecutable => {
    const { toolEnv, limits } = resolveExecutableIdentity(cas, program, partition, bin === '' ? undefined : bin)
    return { package: program, bin, module, env: { ...(toolEnv ?? {}) }, ...(limits === undefined ? {} : { limits }) }
  }
  return (run, open) => {
    if (open.program?.length !== 32 || open.grants === undefined) return undefined
    const module = casRef(bytesToHex(open.program))
    let root: WasiProcessExecutable, started: WasiProcessExecutable[]
    try {
      root = own(command.ref, command.bin ?? '', module)
      started = startable(open).map(e => own(e.package, e.bin, e.module))
    } catch { return undefined }
    const invocation = normalizeWasiProcessInvocation(mounted, asked, stdin, { toolEnv: root.env, executables: started, ...(root.limits === undefined ? {} : { programLimits: root.limits }) })
    return has(run, wasiProcessQuestion(module, invocation, new Uint8Array())) ? [root, ...started] : undefined
  }
}

/**
 * Refuses programs whose proved module isn't the one this runtime makes of them. Each is read, also
 * one that needs no lowering: a guest can prove that a program with exceptions is refused, which
 * the runtime, lowering it, runs.
 */
export async function checkProvedPrograms(cas: ContentAddressedStore, partition: CasPartition | 'any', executables: readonly Pick<WasiProcessExecutable, 'package' | 'bin' | 'module'>[]): Promise<void> {
  for (const e of executables) {
    const { wasmHash } = resolveExecutableIdentity(cas, e.package, partition, e.bin === '' ? undefined : e.bin)
    const program = await readBlobDag(cas, wasmHash, partition, { maxBytes: WASM_ENGINE_LIMITS.module_size })
    if (program === null) throw new Error('WASI_PROCESS_PROGRAM_MISSING')
    const made = wasiProcessProofModule(program)
    if (casRef(made.lowering === undefined ? wasmHash : computeBlobDagHash(made.bytes)) !== e.module) throw new Error('WASI_PROCESS_EXECUTABLE_MISMATCH')
  }
}

/** Adopt a derivation's answer from a process proof: `AdoptedWasiProcess` once the proof is one of exactly this descriptor and these inputs. */
export async function adoptWasiProcessProof(
  cas: ContentAddressedStore,
  partition: CasPartition | 'any',
  descriptor: WasiProcV3Descriptor,
  inputs: JsonValue,
  proof: WasiProcessProof,
  options: WasiProcessProofOptions = {},
): Promise<AdoptedWasiProcess> {
  const { verifiedBatches: _batches, ...verifier } = options, fuel = options.fuel ?? new FuelMeter(CHECK_FUEL)
  const { run, open } = await shownRun(cas, proof.runRef, fuel), programs = (await question(cas, partition, descriptor, inputs))(run, open)
  // Bound first, then verified: the verifier is loaded only for a proof that names this run
  if (programs === undefined) throw new Error('WASI_PROCESS_INVOCATION_MISMATCH')
  const adopted = adoptedRun(open)
  await verifyWasiProcessProof(cas, proof, { ...verifier, fuel })
  // Only now the programs: reading and lowering up to 256 of them is work nobody without a valid proof may ask for
  await checkProvedPrograms(cas, partition, programs)
  return adopted
}
