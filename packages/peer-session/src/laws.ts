/**
 * Unified laws and letting-in for Chronolog (docs/specs/17-LAWS.md §13, 28 §4).
 *
 * One mechanism lets in apps, contracts, and lemmas alike:
 *   law   = hash of { checker, asks: [before, after], shell: null | Id, of: "answer" | "whole" }
 *   shown = { program, law } -> { by: "proof" | "claims" | "lemma", from, atMs, output, marks, claims, convicted }
 *
 * `law.checker` is the 32-byte CAS hash of a canonical `LawChecker` specification pinning every
 * WASI checker descriptor, its exact fixed `args`, and how `from` (the proof) is cryptographically
 * bound to `program` (`'self' | 'output' | 'program'`). Submitters NEVER supply checker arguments
 * or descriptors.
 *
 * Three ways to show that `program` keeps `law`:
 *   1. `proof`: every device runs the law's own pinned `LawChecker` against `(program, law, from)`
 *      and records the verified result.
 *   2. `claims`: `L + 1` enrolled checkers run the checker off-path, commit to `lawCommit(...)` first (anti-copying),
 *      and then reveal ML-DSA-65 signed claims agreeing on identical run marks.
 *   3. `lemma`: a previously shown `(program, fromLaw)` plus a shown lemma `(fromLaw -> law)`.
 *
 * `L + 1` enrolled checkers can convict any false `shown` record permanently; conviction of a source law or lemma
 * transitively invalidates any `by: 'lemma'` record resting on it unless `(program, law)` was shown directly.
 */
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, principalOf, sha256Sync, utf8, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import { signMLDSA65Sync, throwHostFault, verifyMLDSA65Sync } from '@chronolog/crypto'
import { parseCasRef, type ContentAddressedStore } from '@chronolog/records'

/** Canonical format tag for a CAS-stored `LawChecker` specification (addressed by `Law.checker`). */
export const LAW_CHECKER_FORMAT = 'chronolog/law-checker/1' as const

/** Maximum enrolled proof checkers in one log's law policy. */
export const MAX_LAW_CHECKERS = 64
/** Maximum length of a conviction reason string, in characters. */
export const MAX_LAW_REASON_BYTES = 256
/** Maximum length of each half of `Law.asks`. */
export const MAX_LAW_ASK_BYTES = 64 * 1024
/** Maximum checker steps in a `LawChecker`. */
export const MAX_LAW_CHECKER_STEPS = 4
/** Maximum argv entries per checker step. */
export const MAX_LAW_ARGS = 32
/** Maximum UTF-8 length of one checker argv string. */
export const MAX_LAW_ARG_BYTES = 512
/** Maximum laws required on a single binding (Spec 17 §13). */
export const MAX_BIND_LAWS = 16

const HEX32 = /^[0-9a-f]{64}$/u
const HEX_KEY = /^[0-9a-f]{3904}$/u
const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u

/** One pinned WASI checker step inside a `LawChecker`. */
export interface LawCheckerStep {
  /** Canonical CAS ref (`cas:sha256-...`) of a `WasiProcV3Descriptor`. */
  readonly descriptor: string
  /** Fixed argv built into the law — never supplied by a submitter. */
  readonly args: readonly string[]
}

/**
 * Canonical checker specification stored in CAS; its 32-byte CAS hash is `Law.checker`.
 * Commits cryptographically to every WASI checker descriptor, its exact argv, and how the proof
 * (`from`) is tied to `program`.
 */
export interface LawChecker {
  readonly format: typeof LAW_CHECKER_FORMAT
  /** Ordered WASI checker steps; every step must exit 0. */
  readonly steps: readonly LawCheckerStep[]
  /**
   * How `from` (the proof blob) is cryptographically bound to `program`:
   * - `'self'`: `program === from` (self-contained proof+program archive, e.g. a Lean app release; step 0 stdout is `output`).
   * - `'output'`: step 0 stdout IS the verified `program` bytes (`output === program`).
   * - `'program'`: `program` is the hash of a program that a topic is bound to (`bindingProgramHash`), and the checker says whether `from`, on stdin, proves
   *   the law of that. It gets all that decides what the program does: `/pkg/program/bound` is what the hash is of (`programBytes`: module, export, imports,
   *   builtins, interpreter and config), `/pkg/program/module` the module, `/pkg/program/files/<hash>` each file it imports, `/pkg/program/hash` the hash, and
   *   the law is in `/pkg/law/{before,after,id}`. A law that holds for every config or import has a checker that says so by not looking at them.
   */
  readonly binding: 'self' | 'output' | 'program'
}

/** Canonical law descriptor: the single name for what code is held to, for apps and contracts alike. */
export interface Law {
  /** 32-byte hex CAS hash of the `LawChecker` specification. */
  readonly checker: string
  /** Statement template `[before, after]` with one gap for the program. */
  readonly asks: readonly [before: string, after: string]
  /** 32-byte hex hash of the shell wrapped around the program, or `null`. */
  readonly shell: string | null
  /** `'answer'`: about one question/answer (provable or testable). `'whole'`: about more than one answer (provable only). */
  readonly of: 'answer' | 'whole'
}

/** Enrolled proof checkers and liar bound `L`: `L + 1` distinct checkers must claim or convict. */
export interface LawPolicy {
  readonly liars: number
  /** Strictly sorted ML-DSA-65 public keys (1952 bytes each, hex). */
  readonly checkers: readonly KeyHex[]
}

/** One enrolled checker's phase-2 signed reveal for `law_show` (`by: 'claims'`). */
export interface LawClaim {
  readonly checker: PrincipalId
  readonly signatureHex: string
}

/** Permanent conviction stopping a `shown` record whose claim was false. */
export interface LawConviction {
  readonly atMs: number
  readonly guilty: readonly PrincipalId[]
  readonly refuters: readonly PrincipalId[]
  readonly reason: string
}

/** Permanent authority row for `{ program, law }`. */
export interface ShownRecord {
  readonly program: string
  readonly law: string
  readonly by: 'proof' | 'claims' | 'lemma'
  /** Proof CAS hash (for `'proof'`/`'claims'`), or source law id A (for `'lemma'`), or `null`. */
  readonly from: string | null
  readonly atMs: number
  /** Optional verified output CAS hash (e.g. checked app program). */
  readonly output: string | null
  /** Run marks digest agreed on by all `L + 1` checkers (when `by === 'claims'`). */
  readonly marks: string | null
  /** Enrolled checkers who vouched (when `by === 'claims'`). */
  readonly claims: readonly PrincipalId[]
  /** Conviction record, or `null` while standing. */
  readonly convicted: LawConviction | null
}

/** Input passed to `AuthorityCheck.lawProof` when verifying `law_show` (`by: 'proof'`). */
export interface LawProofCheckInput {
  readonly program: string
  readonly law: string
  readonly lawSpec: Law
  readonly proof: string
  /** The content that holds what `program` is the hash of, where a topic is bound to it (`LawChecker.binding`). */
  readonly bound?: string
}

/** Deterministic outcome of verifying a `law_show` (`by: 'proof'`) on this device. */
export type LawProofCheckResult =
  /** Something it takes isn't here yet. That says nothing about the proof. */
  | 'pending'
  /** Whoever asks can never open the proof, as a service that keeps a private log for others: it goes by the entry's word, and each member checks. */
  | 'sealed'
  | { readonly ok: true; readonly output: string | null }
  | { readonly ok: false; readonly reason: string }

/** Synchronous lookup into a device's verified law-proof results (populated asynchronously before fold). */
export type LawProofCheck = (input: LawProofCheckInput) => LawProofCheckResult

/** Validate a `LawChecker` specification. */
export function isLawChecker(v: unknown): v is LawChecker {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false
  const c = v as Record<string, unknown>
  if (Object.keys(c).length !== 3) return false
  if (c['format'] !== LAW_CHECKER_FORMAT) return false
  if (c['binding'] !== 'self' && c['binding'] !== 'output' && c['binding'] !== 'program') return false
  const steps = c['steps']
  if (!Array.isArray(steps) || steps.length === 0 || steps.length > MAX_LAW_CHECKER_STEPS) return false
  for (const step of steps) {
    if (step === null || typeof step !== 'object' || Array.isArray(step)) return false
    const s = step as Record<string, unknown>
    if (Object.keys(s).length !== 2) return false
    if (typeof s['descriptor'] !== 'string' || !CAS_REF_RE.test(s['descriptor'])) return false
    const args = s['args']
    if (!Array.isArray(args) || args.length > MAX_LAW_ARGS) return false
    for (const arg of args) {
      if (typeof arg !== 'string' || utf8(arg).byteLength > MAX_LAW_ARG_BYTES) return false
    }
  }
  return true
}

/** Store a canonical `LawChecker` in CAS `'public'` with links to all step descriptors; returns its 32-byte hex hash (`Law.checker`). */
export async function putLawChecker(cas: ContentAddressedStore, spec: Omit<LawChecker, 'format'>): Promise<string> {
  const full: LawChecker = {
    format: LAW_CHECKER_FORMAT,
    binding: spec.binding,
    steps: spec.steps.map(s => ({ descriptor: s.descriptor, args: [...s.args] })),
  }
  if (!isLawChecker(full)) throw new TypeError('LAW_CHECKER_INVALID: malformed LawChecker specification')
  const links = [...new Set(full.steps.map(s => parseCasRef(s.descriptor)))]
  return await cas.put(
    encodeCanonicalCbor([
      full.format,
      full.binding,
      full.steps.map(s => [s.descriptor, [...s.args]]),
    ]),
    links,
    'public',
  )
}

/** Read and validate a `LawChecker` from CAS `'public'` by its hash (`Law.checker`), or `null` if missing/invalid. */
export async function readLawChecker(cas: ContentAddressedStore, checkerHash: string): Promise<LawChecker | null> {
  if (!HEX32.test(checkerHash)) return null
  const node = await cas.get(checkerHash, 'public')
  if (node === null) return null
  try {
    const decoded = decodeCanonicalCbor(node.bytes, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(decoded) || decoded.length !== 3 || !Array.isArray(decoded[2])) return null
    const steps: LawCheckerStep[] = []
    for (const item of decoded[2]) {
      if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string' || !Array.isArray(item[1])) return null
      steps.push({ descriptor: item[0], args: item[1] as readonly string[] })
    }
    const format: unknown = decoded[0]
    const binding: unknown = decoded[1]
    const candidate = { format, binding, steps }
    return isLawChecker(candidate) ? candidate : null
  } catch {
    return null
  }
}

/** What a run of the check is kept by: all that its verdict follows from. */
export function lawProofKey({ program, law, proof, bound }: Pick<LawProofCheckInput, 'program' | 'law' | 'proof' | 'bound'>): string {
  return bytesToHex(sha256Sync(encodeCanonicalCbor([
    'chronolog/law-proof-key/v3',
    hexToBytes(program),
    hexToBytes(law),
    hexToBytes(proof),
    bound === undefined ? null : hexToBytes(bound),
  ])))
}

/** Validate a `Law` descriptor. */
export function isLaw(v: unknown): v is Law {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false
  const l = v as Record<string, unknown>
  if (typeof l['checker'] !== 'string' || !HEX32.test(l['checker'])) return false
  if (!Array.isArray(l['asks']) || l['asks'].length !== 2) return false
  if (typeof l['asks'][0] !== 'string' || typeof l['asks'][1] !== 'string') return false
  if (l['asks'][0].length > MAX_LAW_ASK_BYTES || l['asks'][1].length > MAX_LAW_ASK_BYTES) return false
  if (l['shell'] !== null && (typeof l['shell'] !== 'string' || !HEX32.test(l['shell']))) return false
  if (l['of'] !== 'answer' && l['of'] !== 'whole') return false
  return Object.keys(l).length === 4
}

/** Canonical 32-byte hex id of a `Law`. */
export function lawId(law: Law): string {
  if (!isLaw(law)) throw new TypeError('LAW_INVALID: malformed Law descriptor')
  return bytesToHex(sha256Sync(encodeCanonicalCbor([
    'chronolog/law/v1',
    hexToBytes(law.checker),
    [law.asks[0], law.asks[1]],
    law.shell === null ? null : hexToBytes(law.shell),
    law.of,
  ])))
}

/** Canonical 32-byte hex key for a `{ program, law }` entry in `AuthorityRegisters.shown`. */
export function shownId(program: string, law: string): string {
  return bytesToHex(sha256Sync(encodeCanonicalCbor(['chronolog/shown/v1', hexToBytes(program), hexToBytes(law)])))
}

/** Deterministic `program` id of a lemma stating "whatever keeps `fromLaw` keeps `toLaw`". */
export function lemmaProgramId(fromLaw: string, toLaw: string): string {
  return bytesToHex(sha256Sync(encodeCanonicalCbor(['chronolog/law-lemma/v1', hexToBytes(fromLaw), hexToBytes(toLaw)])))
}

/** Phase-1 anti-copying commitment: `H("chronolog/law-commit/v1", law, program, proof, checker, marks)`. */
export function lawCommit(law: string, program: string, proof: string, checker: PrincipalId, marks: string): string {
  return bytesToHex(sha256Sync(encodeCanonicalCbor([
    'chronolog/law-commit/v1',
    hexToBytes(law),
    hexToBytes(program),
    hexToBytes(proof),
    hexToBytes(checker),
    hexToBytes(marks),
  ])))
}

/** Canonical bytes signed by one enrolled checker for a phase-2 `law_show` (`by: 'claims'`) reveal. */
export function lawClaimMessage(
  logId: string,
  law: string,
  program: string,
  proof: string,
  marks: string,
  output: string | null = null,
): Uint8Array {
  return encodeCanonicalCbor([
    'chronolog/law-claim/v1',
    hexToBytes(logId),
    hexToBytes(law),
    hexToBytes(program),
    hexToBytes(proof),
    hexToBytes(marks),
    output === null ? null : hexToBytes(output),
  ])
}

/** Canonical bytes co-signed by `L + 1` enrolled checkers for `law_convict`. */
export function lawRefuteMessage(
  logId: string,
  law: string,
  program: string,
  proof: string,
  reason: string,
): Uint8Array {
  return encodeCanonicalCbor([
    'chronolog/law-refute/v1',
    hexToBytes(logId),
    hexToBytes(law),
    hexToBytes(program),
    hexToBytes(proof),
    reason,
  ])
}

/** Sign one enrolled checker's phase-2 `LawClaim`. */
export function signLawClaim(
  logId: string,
  checker: { readonly id: PrincipalId; readonly signingSeed: Uint8Array },
  params: { readonly law: string; readonly program: string; readonly proof: string; readonly marks: string; readonly output?: string | null },
): LawClaim {
  const msg = lawClaimMessage(logId, params.law, params.program, params.proof, params.marks, params.output ?? null)
  return { checker: checker.id, signatureHex: bytesToHex(signMLDSA65Sync(checker.signingSeed, msg)) }
}

/** Co-sign a `law_convict` refutation by `L + 1` enrolled checkers (sorted by principal id). */
export function signLawRefutation(
  logId: string,
  refuters: readonly { readonly id: PrincipalId; readonly signingSeed: Uint8Array }[],
  params: { readonly law: string; readonly program: string; readonly proof: string; readonly reason: string },
): { readonly refuters: readonly PrincipalId[]; readonly signatures: readonly string[] } {
  const sorted = [...refuters].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  const msg = lawRefuteMessage(logId, params.law, params.program, params.proof, params.reason)
  return {
    refuters: sorted.map(r => r.id),
    signatures: sorted.map(r => bytesToHex(signMLDSA65Sync(r.signingSeed, msg))),
  }
}

/** Verify one checker's ML-DSA-65 signature over `lawClaimMessage`. */
export function verifyLawClaim(
  publicKeyHex: KeyHex,
  logId: string,
  params: { readonly law: string; readonly program: string; readonly proof: string; readonly marks: string; readonly output: string | null },
  signatureHex: string,
): boolean {
  try {
    return verifyMLDSA65Sync(
      hexToBytes(publicKeyHex),
      lawClaimMessage(logId, params.law, params.program, params.proof, params.marks, params.output),
      hexToBytes(signatureHex),
    )
  } catch (error) {
    throwHostFault(error)
    return false
  }
}

/** Verify one refuter's ML-DSA-65 signature over `lawRefuteMessage`. */
export function verifyLawRefutation(
  publicKeyHex: KeyHex,
  logId: string,
  params: { readonly law: string; readonly program: string; readonly proof: string; readonly reason: string },
  signatureHex: string,
): boolean {
  try {
    return verifyMLDSA65Sync(
      hexToBytes(publicKeyHex),
      lawRefuteMessage(logId, params.law, params.program, params.proof, params.reason),
      hexToBytes(signatureHex),
    )
  } catch (error) {
    throwHostFault(error)
    return false
  }
}

/** Map each enrolled checker's `PrincipalId` to its ML-DSA-65 public key hex. */
export function lawCheckersMap(policy: LawPolicy): ReadonlyMap<PrincipalId, KeyHex> {
  const out = new Map<PrincipalId, KeyHex>()
  for (const keyHex of policy.checkers) out.set(principalOf(keyHex), keyHex)
  return out
}

/** Validate and normalize a `LawPolicy`, or return `null` when malformed. */
export function parseLawPolicy(raw: unknown): LawPolicy | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const r = raw as Record<string, unknown>
  if (Object.keys(r).some(k => k !== 'liars' && k !== 'checkers')) return null
  const liars = r['liars'], checkers = r['checkers']
  if (typeof liars !== 'number' || !Number.isSafeInteger(liars) || liars < 0) return null
  if (!Array.isArray(checkers) || checkers.length === 0 || checkers.length > MAX_LAW_CHECKERS) return null
  if (!checkers.every((k): k is KeyHex => typeof k === 'string' && HEX_KEY.test(k))) return null
  const sorted = [...checkers].sort()
  if (sorted.some((k, i) => i > 0 && sorted[i - 1] === k)) return null
  if (liars + 1 > sorted.length) return null
  return { liars, checkers: sorted }
}

/**
 * Whether `program` is currently shown to keep `law`, accounting for convictions and transitive lemmas.
 * If `(program, law)` came `by: 'lemma'` from `fromLaw`, both `(program, fromLaw)` and the lemma
 * `(lemmaProgramId(fromLaw, law), law)` must themselves still stand unconvicted.
 */
export function isLawShown(shown: ReadonlyMap<string, ShownRecord>, program: string, law: string, seen = new Set<string>()): boolean {
  const key = shownId(program, law)
  if (seen.has(key)) return false
  const rec = shown.get(key)
  if (rec === undefined || rec.convicted !== null) return false
  if (rec.by !== 'lemma') return true
  if (rec.from === null || rec.from === law) return false
  seen.add(key)
  try {
    return isLawShown(shown, program, rec.from, seen) && isLawShown(shown, lemmaProgramId(rec.from, law), law, seen)
  } finally {
    seen.delete(key)
  }
}
