import { concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, throwHostFault, verifyMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'

type Signer = { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
type HexSigner = Signer & { readonly publicKeyHex: string }

const HEX64 = /^[0-9a-f]{64}$/u
const PUBKEY_HEX = /^[0-9a-f]{3904}$/u
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u

/** Fixed-width millisecond coordinates sort lexicographically in both storage backends. */
export function logTimeKey(ms: number): string {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms >= 1e15) throw new Error('LOG_TIME_INVALID')
  return String(ms).padStart(15, '0')
}

/** A checkpoint of a domain's final state through `throughMs` (the final cut), signed by its publisher. */
export interface LogCheckpointClaim {
  readonly v: 1
  readonly logId: string
  readonly domain: string
  readonly throughMs: number
  readonly stateRoot: string
  /** The picture beside this state, by its content root (`LogCheckpoint.picture`). */
  readonly picture: string | null
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}
type CheckpointBody = Omit<LogCheckpointClaim, 'v' | 'signer' | 'signature'>

function checkpointBytes(body: CheckpointBody): Uint8Array {
  logTimeKey(body.throughMs)
  return concatBytes(utf8('chronolog/log-checkpoint/v1'), encodeKernelCbor([body.logId, body.domain, body.throughMs, body.stateRoot, body.picture]))
}
export function signCheckpointClaim(signer: Signer, body: CheckpointBody): LogCheckpointClaim {
  return { ...body, v: 1, signer: signer.publicKey, signature: signMLDSA65Sync(signer.signingSeed, checkpointBytes(body)) }
}
export function verifyCheckpointClaim(claim: LogCheckpointClaim): boolean {
  try { return claim.v === 1 && verifyMLDSA65Sync(claim.signer, checkpointBytes(claim), claim.signature) } catch (error) {
    throwHostFault(error)
    return false
  }
}

// ---------------------------------------------------------------------------
// ExportedViewCut: unified M-of-N rotatable quorum + anchored release observations
// ---------------------------------------------------------------------------

/** Active signer set & threshold of a source log's release/export quorum at `authoritySeq`. */
export interface QuorumState {
  readonly authoritySeq: number
  /** Canonical sorted, distinct valid ML-DSA-65 public keys (hex). */
  readonly signers: readonly string[]
  /** Required distinct valid signatures (`1 <= threshold <= signers.length`). */
  readonly threshold: number
}

/**
 * A signer in a step or beside a signature: its key in full, or its number in the set of signers that is
 * asked, which whoever checks holds already (`briefCut`). The signature covers the keys in full either way,
 * so a wrong number is a wrong signature.
 */
export type SignerRef = string | number
const signerOf = (state: QuorumState, ref: SignerRef): string | undefined => typeof ref === 'number' ? state.signers[ref] : ref

/** One signed step in a source log's quorum rotation transcript (`authoritySeq = prev + 1`). */
export interface QuorumRotationCert {
  readonly logId: string
  readonly authoritySeq: number
  readonly nextSigners: readonly SignerRef[]
  readonly nextThreshold: number
  readonly effectiveAtMs: number
  /** >= prevThreshold distinct signatures from the previous active signer set. */
  readonly signatures: readonly { readonly key: SignerRef; readonly signature: Uint8Array }[]
}

/** Auth payload for a quorum-signed `ExportedViewCut`. */
export interface ExportedViewCutQuorumAuth {
  readonly kind: 'quorum'
  readonly authoritySeq: number
  /** Contiguous rotation transcript from the verifier's held `authoritySeq` to `authoritySeq`. */
  readonly rotationChain: readonly QuorumRotationCert[]
  /** >= active threshold distinct signatures from the signer set at `authoritySeq`. */
  readonly signers: readonly { readonly key: SignerRef; readonly signature: Uint8Array }[]
}

/** Auth payload for an observation-verified `ExportedViewCut` (`chronolog-release-observation/v1`). */
export interface ExportedViewCutObservationAuth {
  readonly kind: 'observation'
  /** CAS ref of the `chronolog-release-observation/v1` certificate. */
  readonly certificateRef: string
  readonly profile: 'release-replay/v1' | 'release-proof/v1'
  /** CAS ref of the `chronolog-finality-certificate/v2` proving complete finalized coverage. */
  readonly finalityCertRef: string
  /** CAS ref of the pinned pure projection program (`chronolog/release-channel`). */
  readonly projectionProgramRef: string
  readonly authorityCutThroughMs: number
  readonly domainCutThroughMs: number
  readonly coverageCount: number
}

export type ExportedViewCutAuth = ExportedViewCutQuorumAuth | ExportedViewCutObservationAuth

/** An exported view's cut: its root at `cutTimeMs`, authenticated by an M-of-N quorum (1-of-1 for single-exporter views) or an anchored release observation. */
export interface ExportedViewCut {
  readonly v: 2
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly cutTimeMs: number
  readonly viewRoot: string
  readonly auth: ExportedViewCutAuth
}

type ViewBody = Omit<ExportedViewCut, 'v' | 'auth'>

/** Validate and canonicalize a signer list & threshold (`1 <= threshold <= signers.length`, distinct valid keys). */
export function canonicalQuorumState(state: QuorumState): QuorumState | null {
  if (!Number.isSafeInteger(state.authoritySeq) || state.authoritySeq < 0) return null
  if (!Array.isArray(state.signers) || state.signers.length === 0 || state.signers.length > 128) return null
  if (!Number.isSafeInteger(state.threshold) || state.threshold < 1 || state.threshold > state.signers.length) return null
  const seen = new Set<string>()
  for (const key of state.signers) {
    if (typeof key !== 'string' || !PUBKEY_HEX.test(key) || seen.has(key)) return null
    seen.add(key)
  }
  return {
    authoritySeq: state.authoritySeq,
    signers: [...seen].sort(),
    threshold: state.threshold,
  }
}

// Keep readonly element types when validating arrays at runtime. Array.isArray narrows them to any[].
const isArray: (value: unknown) => boolean = Array.isArray

/** What the signers before sign: the next ones by their keys in full. */
type QuorumRotation = Omit<QuorumRotationCert, 'signatures' | 'nextSigners'> & { readonly nextSigners: readonly string[] }

function quorumRotationBytes(cert: QuorumRotation): Uint8Array {
  logTimeKey(cert.effectiveAtMs)
  const sorted = [...cert.nextSigners].sort()
  return concatBytes(
    utf8('chronolog/quorum-rotation/v1'),
    encodeKernelCbor([cert.logId, cert.authoritySeq, sorted, cert.nextThreshold, cert.effectiveAtMs]),
  )
}

function viewV2QuorumBytes(body: ViewBody & { readonly authoritySeq: number }): Uint8Array {
  logTimeKey(body.cutTimeMs)
  return concatBytes(
    utf8('chronolog/exported-view-quorum/v2'),
    encodeKernelCbor([body.logId, body.domain, body.viewName, body.cutTimeMs, body.viewRoot, body.authoritySeq]),
  )
}

/** Sign one quorum rotation certificate (`authoritySeq = prev.authoritySeq + 1`) with the approving previous signers. */
export function signQuorumRotationCert(
  approvers: readonly HexSigner[],
  body: QuorumRotation,
): QuorumRotationCert {
  const next = canonicalQuorumState({
    authoritySeq: body.authoritySeq,
    signers: body.nextSigners,
    threshold: body.nextThreshold,
  })
  if (next === null || body.authoritySeq < 1 || !HEX64.test(body.logId)) {
    throw new Error('QUORUM_ROTATION_INVALID')
  }
  const canonicalBody = {
    logId: body.logId,
    authoritySeq: next.authoritySeq,
    nextSigners: next.signers,
    nextThreshold: next.threshold,
    effectiveAtMs: body.effectiveAtMs,
  }
  const payload = quorumRotationBytes(canonicalBody)
  const seen = new Set<string>()
  const signatures: { readonly key: string; readonly signature: Uint8Array }[] = []
  for (const signer of approvers) {
    if (seen.has(signer.publicKeyHex)) continue
    seen.add(signer.publicKeyHex)
    signatures.push({ key: signer.publicKeyHex, signature: signMLDSA65Sync(signer.signingSeed, payload) })
  }
  signatures.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
  return { ...canonicalBody, signatures }
}

/** Verify one quorum rotation step from `current` to `cert.authoritySeq === current.authoritySeq + 1`. */
export function verifyQuorumRotationCert(
  logId: string,
  current: QuorumState,
  cert: QuorumRotationCert,
): { readonly ok: true; readonly next: QuorumState } | { readonly ok: false; readonly reason: string } {
  const cur = canonicalQuorumState(current)
  if (cur === null) return { ok: false, reason: 'invalid current quorum state' }
  if (cert === null || typeof cert !== 'object') return { ok: false, reason: 'malformed rotation cert' }
  if (cert.logId !== logId) return { ok: false, reason: 'rotation logId mismatch' }
  if (cert.authoritySeq !== cur.authoritySeq + 1) return { ok: false, reason: 'non-contiguous authoritySeq' }
  if (!isArray(cert.nextSigners)) return { ok: false, reason: 'invalid next quorum state' }
  const next = canonicalQuorumState({
    authoritySeq: cert.authoritySeq,
    // A number that names nobody is no key, which `canonicalQuorumState` refuses
    signers: cert.nextSigners.map(ref => signerOf(cur, ref) ?? ''),
    threshold: cert.nextThreshold,
  })
  if (next === null) return { ok: false, reason: 'invalid next quorum state' }
  if (!isArray(cert.signatures) || cert.signatures.length < cur.threshold) {
    return { ok: false, reason: 'insufficient rotation signatures' }
  }
  let payload: Uint8Array
  try {
    payload = quorumRotationBytes({
      logId: cert.logId,
      authoritySeq: next.authoritySeq,
      nextSigners: next.signers,
      nextThreshold: next.threshold,
      effectiveAtMs: cert.effectiveAtMs,
    })
  } catch {
    return { ok: false, reason: 'invalid rotation timestamp' }
  }
  const active = new Set(cur.signers)
  const verified = new Set<string>()
  for (const s of cert.signatures) {
    const key = s ? signerOf(cur, s.key) : undefined
    if (typeof key !== 'string' || !(s.signature instanceof Uint8Array)) return { ok: false, reason: 'malformed rotation signature' }
    if (!active.has(key) || verified.has(key)) continue
    try {
      if (verifyMLDSA65Sync(hexToBytes(key), payload, s.signature)) verified.add(key)
    } catch (error) {
      // A malformed one counts for nobody
      throwHostFault(error)
    }
  }
  if (verified.size < cur.threshold) {
    return { ok: false, reason: `rotation quorum not met (${verified.size}/${cur.threshold})` }
  }
  return { ok: true, next }
}

/**
 * Verify a contiguous chain of skipped rotations from `held` to `targetAuthoritySeq`.
 * If `held.authoritySeq === targetAuthoritySeq`, `chain` must be empty.
 * If `chain` includes earlier certs already absorbed (`cert.authoritySeq <= held.authoritySeq`),
 * only the contiguous suffix starting at `held.authoritySeq + 1` is applied (enabling one shared
 * transcript to serve followers at different checkpoints!).
 */
export function verifyQuorumRotationChain(
  logId: string,
  held: QuorumState,
  targetAuthoritySeq: number,
  chain: readonly QuorumRotationCert[],
): { readonly ok: true; readonly state: QuorumState } | { readonly ok: false; readonly reason: string } {
  const start = canonicalQuorumState(held)
  if (start === null) return { ok: false, reason: 'invalid held quorum state' }
  if (!Number.isSafeInteger(targetAuthoritySeq) || targetAuthoritySeq < start.authoritySeq) {
    return { ok: false, reason: 'stale authoritySeq' }
  }
  if (!isArray(chain)) return { ok: false, reason: 'malformed rotationChain' }
  if (targetAuthoritySeq === start.authoritySeq) {
    // Allow empty chain or historical certs <= held.authoritySeq (never newer ones)
    if (chain.some(c => !c || c.authoritySeq > start.authoritySeq)) {
      return { ok: false, reason: 'unexpected rotation cert beyond target authoritySeq' }
    }
    return { ok: true, state: start }
  }
  const relevant = chain.filter(c => c && c.authoritySeq > start.authoritySeq)
  if (relevant.length !== targetAuthoritySeq - start.authoritySeq) {
    return { ok: false, reason: 'incomplete rotation chain for skipped rotations' }
  }
  let state = start
  for (const cert of relevant) {
    const step = verifyQuorumRotationCert(logId, state, cert)
    if (!step.ok) return step
    state = step.next
  }
  if (state.authoritySeq !== targetAuthoritySeq) {
    return { ok: false, reason: 'rotation chain did not reach target authoritySeq' }
  }
  return { ok: true, state }
}

/** Sign a quorum-authenticated exported view cut with the approving active signers. */
export function signExportedViewCutQuorum(
  approvers: readonly HexSigner[],
  body: ViewBody & {
    readonly authoritySeq: number
    readonly rotationChain?: readonly QuorumRotationCert[]
  },
): ExportedViewCut {
  const payload = viewV2QuorumBytes(body)
  const seen = new Set<string>()
  const signers: { readonly key: string; readonly signature: Uint8Array }[] = []
  for (const signer of approvers) {
    if (seen.has(signer.publicKeyHex)) continue
    seen.add(signer.publicKeyHex)
    signers.push({ key: signer.publicKeyHex, signature: signMLDSA65Sync(signer.signingSeed, payload) })
  }
  signers.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
  return {
    v: 2,
    logId: body.logId,
    domain: body.domain,
    viewName: body.viewName,
    cutTimeMs: body.cutTimeMs,
    viewRoot: body.viewRoot,
    auth: {
      kind: 'quorum',
      authoritySeq: body.authoritySeq,
      rotationChain: body.rotationChain ? [...body.rotationChain] : [],
      signers,
    },
  }
}

/** Sign a single-exporter (1-of-1 quorum) exported view cut. */
export function signExportedViewCut(signer: HexSigner, body: ViewBody): ExportedViewCut {
  return signExportedViewCutQuorum([signer], { ...body, authoritySeq: 0 })
}

/** Construct an observation-authenticated exported view cut (`chronolog-release-observation/v1`). */
export function createExportedViewCutObservation(
  body: ViewBody,
  auth: Omit<ExportedViewCutObservationAuth, 'kind'>,
): ExportedViewCut {
  if (!CAS_REF.test(auth.certificateRef) || !CAS_REF.test(auth.finalityCertRef) || !CAS_REF.test(auth.projectionProgramRef)) {
    throw new Error('OBSERVATION_CUT_REF_INVALID')
  }
  return {
    v: 2,
    logId: body.logId,
    domain: body.domain,
    viewName: body.viewName,
    cutTimeMs: body.cutTimeMs,
    viewRoot: body.viewRoot,
    auth: { kind: 'observation', ...auth },
  }
}

/**
 * Verify a quorum-authenticated cut against `held` quorum state (applying any contiguous
 * `rotationChain` steps first), returning the new active `QuorumState`.
 */
export function verifyExportedViewCutQuorum(
  cut: ExportedViewCut,
  held: QuorumState,
): { readonly ok: true; readonly state: QuorumState } | { readonly ok: false; readonly reason: string } {
  if (cut === null || typeof cut !== 'object' || cut.v !== 2 || cut.auth?.kind !== 'quorum') {
    return { ok: false, reason: 'not a quorum cut' }
  }
  if (!HEX64.test(cut.logId) || !HEX64.test(cut.viewRoot) || !cut.domain || !cut.viewName) {
    return { ok: false, reason: 'malformed cut header' }
  }
  const rotated = verifyQuorumRotationChain(cut.logId, held, cut.auth.authoritySeq, cut.auth.rotationChain)
  if (!rotated.ok) return rotated
  const activeState = rotated.state
  if (!isArray(cut.auth.signers) || cut.auth.signers.length < activeState.threshold) {
    return { ok: false, reason: 'insufficient cut signatures' }
  }
  let payload: Uint8Array
  try {
    payload = viewV2QuorumBytes({
      logId: cut.logId,
      domain: cut.domain,
      viewName: cut.viewName,
      cutTimeMs: cut.cutTimeMs,
      viewRoot: cut.viewRoot,
      authoritySeq: activeState.authoritySeq,
    })
  } catch {
    return { ok: false, reason: 'invalid cutTimeMs' }
  }
  const allowed = new Set(activeState.signers)
  const verified = new Set<string>()
  for (const s of cut.auth.signers) {
    const key = s ? signerOf(activeState, s.key) : undefined
    if (typeof key !== 'string' || !(s.signature instanceof Uint8Array)) {
      return { ok: false, reason: 'malformed cut signature entry' }
    }
    if (!allowed.has(key) || verified.has(key)) continue
    try {
      if (verifyMLDSA65Sync(hexToBytes(key), payload, s.signature)) verified.add(key)
    } catch (error) {
      // A malformed one counts for nobody
      throwHostFault(error)
    }
  }
  if (verified.size < activeState.threshold) {
    return { ok: false, reason: `cut quorum not met (${verified.size}/${activeState.threshold})` }
  }
  return { ok: true, state: activeState }
}

/**
 * `cut` for whoever holds the signers `held`: without the steps up to them, and with numbers for the keys
 * they know from there on. A key takes 8 KB in an entry that relays the cut, and a step names all of them.
 */
export function briefCut(cut: ExportedViewCut, held: QuorumState): ExportedViewCut {
  if (cut.auth.kind !== 'quorum') return cut
  let state = canonicalQuorumState(held)
  if (state === null) return cut
  const rotationChain: QuorumRotationCert[] = []
  for (const step of cut.auth.rotationChain.filter(c => c.authoritySeq > held.authoritySeq)) {
    const before: QuorumState = state, brief = (ref: SignerRef): SignerRef => briefSigner(before, ref)
    const next = canonicalQuorumState({ authoritySeq: step.authoritySeq, signers: step.nextSigners.map(ref => signerOf(before, ref) ?? ''), threshold: step.nextThreshold })
    if (next === null) return cut
    rotationChain.push({ ...step, nextSigners: next.signers.map(brief), signatures: step.signatures.map(s => ({ ...s, key: brief(s.key) })) })
    state = next
  }
  const last = state
  return { ...cut, auth: { ...cut.auth, rotationChain, signers: cut.auth.signers.map(s => ({ ...s, key: briefSigner(last, s.key) })) } }
}
function briefSigner(state: QuorumState, ref: SignerRef): SignerRef {
  const at = typeof ref === 'string' ? state.signers.indexOf(ref) : ref
  return at < 0 ? ref : at
}

/** Whether `cut` is a valid 1-of-1 quorum cut signed by `exporterHex` (or its named sole signer). */
export function verifyExportedViewCut(cut: ExportedViewCut, exporterHex?: string): boolean {
  try {
    if (cut === null || typeof cut !== 'object' || cut.v !== 2 || cut.auth?.kind !== 'quorum') return false
    const key = exporterHex ?? cut.auth.signers[0]?.key
    if (typeof key !== 'string' || key === '') return false
    return verifyExportedViewCutQuorum(cut, { authoritySeq: cut.auth.authoritySeq, signers: [key], threshold: 1 }).ok
  } catch { return false }
}

/** Structural validation of an observation-authenticated `ExportedViewCut` header (full verification runs `verifyReleaseObservation`). */
export function isWellFormedObservationCut(cut: ExportedViewCut): boolean {
  if (cut === null || typeof cut !== 'object' || cut.v !== 2 || cut.auth?.kind !== 'observation') return false
  const a = cut.auth
  return (
    HEX64.test(cut.logId)
    && HEX64.test(cut.viewRoot)
    && typeof cut.domain === 'string' && cut.domain.length > 0
    && typeof cut.viewName === 'string' && cut.viewName.length > 0
    && Number.isSafeInteger(cut.cutTimeMs) && cut.cutTimeMs >= 0
    && CAS_REF.test(a.certificateRef)
    && CAS_REF.test(a.finalityCertRef)
    && CAS_REF.test(a.projectionProgramRef)
    && (a.profile === 'release-replay/v1' || a.profile === 'release-proof/v1')
    && Number.isSafeInteger(a.authorityCutThroughMs) && a.authorityCutThroughMs >= 0
    && Number.isSafeInteger(a.domainCutThroughMs) && a.domainCutThroughMs >= 0
    && Number.isSafeInteger(a.coverageCount) && a.coverageCount >= 0
  )
}
