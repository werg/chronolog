/**
 * Signed Update & Emergency Advisory Push Envelopes, Zero-Trust Quorum Verification,
 * Persistent Local Update Inbox, Live Peer-to-Peer Signal Push, and Multi-Channel Watchers
 * (docs/SOVEREIGN_UPDATES.md — Pushing Updates, Proof-Carrying Advisories, and Agentic Upgrades).
 *
 * Security model:
 * - Zero trust in the pusher (peer, relay, host, HTTP mirror, or agent).
 * - Every `UpdatePushBundle` carries a compact self-verifying `shown` proof from the pinned
 *   Release Channel Log's genesis `logId` (root domain `/`), checked directly via
 *   `@chronolog/peer-session/shown` (`takeShown` + `readWord` + `keysBeside`).
 * - The proof covers the hash of the whole payload (`entryHash`, `advisoryHash`). A courier chooses which rows it shows, so a bundle without that row is refused.
 * - Monotonic per-(channel, stream, key) sequence high-water marks prevent replay and
 *   downgrade attacks; persisted `SourceRecord` state catches channel signer split-brain.
 * - Inline CAS closures (when present for offline/airgapped delivery) are verified hash-for-hash
 *   against `computeCasHash(bytes)`.
 */
import { base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, equalBytes, sha256Sync, takeOldest, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  contentResourceHashes,
  hashCasNode,
  MemoryBytesStore,
  type BytesStore,
  type CasPartition,
} from '@chronolog/records'
import type {
  EntryPart,
  LogApplicationSession,
  ShownRows,
  WholeKey,
} from '@chronolog/peer-session'
import type { SourceRecord, SourceRule } from '@chronolog/peer-session/shown'
import type {
  AdvisoryAffected,
  AdvisorySeverity,
  ReleaseAdvisory,
  ReleaseChannelEntry,
  UpdatePushKind,
} from './release-channel-client.js'

export interface ShownProofWithKeys {
  readonly rows: readonly ShownRows[]
  readonly keys: readonly WholeKey[]
}

export const UPDATE_PUSH_FORMAT = 'chronolog-update-push/v1' as const
/** Default live-signal topic for peer-to-peer pushing of verified `UpdatePushBundle`s. */
export const UPDATE_PUSH_SIGNAL_TOPIC = 'chronolog-updates/push/v1' as const

const STREAM_RE = /^channel\/[a-z0-9][a-z0-9._-]{0,63}$/u
const KEY_RE = /^(?:std|pkg|template|verifier|shell|advisory)\/[A-Za-z0-9._:/-]{1,127}$/u
const HEX64_RE = /^[0-9a-f]{64}$/u
/** Maximum raw bytes per signal chunk (leaves comfortable margin under `LOG_SIGNAL_MAX_FRAME_BYTES = 60 KiB`). */
const SIGNAL_CHUNK_RAW_BYTES = 32 * 1024
const MAX_SIGNAL_CHUNKS = 32
const MAX_PENDING_CHUNKS = 64

export interface UpdatePushCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
  readonly partition?: CasPartition
}

/**
 * Compact, portable, self-verifying update or emergency advisory envelope.
 * Can be delivered over live P2P signals, HTTP, webhooks, files, or agent messages with zero
 * trust in the courier: the receiver verifies the quorum-signed `shown` proof against the pinned
 * Release Channel Log genesis `channelLogId`.
 */
export interface UpdatePushBundle {
  readonly format: typeof UPDATE_PUSH_FORMAT
  readonly channelLogId: string
  readonly stream: string
  readonly key: string
  readonly kind: UpdatePushKind
  readonly payload: ReleaseChannelEntry | ReleaseAdvisory
  readonly shown: ShownProofWithKeys
  /** Optional content-addressed artifact closure for offline / peer-pushed delivery. */
  readonly casNodes?: readonly UpdatePushCasNode[]
  readonly pushedAtMs?: number
}

export type UpdatePushEnvelope = UpdatePushBundle

export type UpdatePushRejectionCode =
  | 'PUSH_FORMAT_INVALID'
  | 'PUSH_CHANNEL_MISMATCH'
  | 'PUSH_DOMAIN_INVALID'
  | 'PUSH_STREAM_MISMATCH'
  | 'PUSH_PATH_INVALID'
  | 'PUSH_PROOF_INVALID'
  | 'PUSH_QUORUM_INSUFFICIENT'
  | 'PUSH_PAYLOAD_MISMATCH'
  | 'PUSH_STALE_SEQ'
  | 'PUSH_EXPIRED'
  | 'PUSH_CAS_HASH_MISMATCH'
  | 'PUSH_SOURCE_ENDED'

export interface VerifiedUpdatePush {
  readonly channelLogId: string
  readonly stream: string
  readonly key: string
  readonly kind: UpdatePushKind
  readonly seq: number
  readonly severity: AdvisorySeverity
  readonly payload: ReleaseChannelEntry | ReleaseAdvisory
  readonly isAdvisory: boolean
  readonly revoked: boolean
  readonly rootHex: string
  readonly throughMs: number
  readonly authorityMs: number
  readonly proofWeight: number
  readonly verifiedAtMs: number
  readonly casNodes: readonly UpdatePushCasNode[]
  readonly bundle: UpdatePushBundle
}

export type VerifyUpdatePushResult =
  | { readonly ok: true; readonly verified: VerifiedUpdatePush; readonly nextSourceRecord: SourceRecord | null }
  /** `nextSourceRecord`: the record that the bundle ended (`PUSH_SOURCE_ENDED`). Who keeps records keeps this one, or the source would count again. */
  | { readonly ok: false; readonly code: UpdatePushRejectionCode; readonly reason: string; readonly nextSourceRecord?: SourceRecord }

export interface VerifyUpdatePushOptions {
  /** Pinned Release Channel Log genesis `logId` (64 lowercase hex). */
  readonly channelLogId: string
  /** Optional allowlist of accepted streams (e.g. `['channel/production']`). */
  readonly allowedStreams?: readonly string[]
  /** Optional persisted `SourceRecord` for monotonic signer-step progression and split-brain checks. */
  readonly sourceRecord?: SourceRecord | null
  /** Optional additional quorum/signer constraints beyond the channel log's own rule. */
  readonly extraRule?: Pick<Partial<SourceRule>, 'need' | 'who' | 'old' | 'age' | 'stronger'>
  /** Optional minimum signer weight required under the channel's root signer list. */
  readonly minWeight?: number
  /** Current wall-clock timestamp (ms) for expiry and `shown` time checks. */
  readonly nowMs?: number
  /** Accept advisories whose `expiresAtMs` has passed (default: `false`). */
  readonly allowExpired?: boolean
  /** Highest sequence already seen for `(channelLogId, stream, key)` — rejects `seq <= lastSeenSeq`. */
  readonly lastSeenSeq?: number
}

export interface InstalledStateSnapshot {
  readonly versions?: Readonly<Record<string, string>>
  readonly hashes?: Readonly<Record<string, string>>
  readonly seqs?: Readonly<Record<string, number>>
}

export type UpdateDeliveryVia = 'log-sync' | 'peer-signal' | 'poll' | 'direct-push'

export interface UpdateNotification {
  readonly id: string
  readonly channelLogId: string
  readonly stream: string
  readonly key: string
  readonly kind: UpdatePushKind
  readonly severity: AdvisorySeverity
  readonly seq: number
  readonly title: string
  readonly summary: string
  readonly affectedInstalled: boolean
  readonly installedVersion: string | null
  readonly targetVersion: string | null
  readonly rollbackToVersion: string | null
  readonly requiresMigration: boolean
  readonly actionHint: string | null
  readonly expiresAtMs: number | null
  readonly supersedes: string | null
  readonly receivedVia: UpdateDeliveryVia
  readonly verified: VerifiedUpdatePush
}

export type IngestUpdateResult =
  | { readonly ok: true; readonly ingested: true; readonly notification: UpdateNotification; readonly verified: VerifiedUpdatePush }
  | { readonly ok: false; readonly code: UpdatePushRejectionCode; readonly reason: string }

/** Canonical SHA-256 digest of a release entry, matching `chronolog/release-channel` (`entryHash`). */
export function computeReleaseEntryHash(entry: ReleaseChannelEntry): string {
  const { entryHash: _, ...body } = entry as ReleaseChannelEntry & { readonly entryHash?: string }
  return bytesToHex(sha256Sync(utf8(canonicalJson(body as unknown as JsonValue))))
}

/** Canonical SHA-256 digest of an advisory record, matching `chronolog/release-channel` (`advisoryHash`). */
export function computeAdvisoryHash(advisory: ReleaseAdvisory): string {
  const { advisoryHash: _, ...body } = advisory as ReleaseAdvisory & { readonly advisoryHash?: string }
  return bytesToHex(sha256Sync(utf8(canonicalJson(body as unknown as JsonValue))))
}

/** Normalize any advisory or release severity string to one of the 4 canonical `AdvisorySeverity` tiers. */
export function normalizeSeverity(raw: unknown, fallback: AdvisorySeverity = 'info'): AdvisorySeverity {
  if (raw === 'critical' || raw === 'security' || raw === 'recommended' || raw === 'info') return raw
  if (raw === 'high') return 'security'
  if (raw === 'medium' || raw === 'warning') return 'recommended'
  return fallback
}

/** Infer canonical `UpdatePushKind` from a stream key and payload. */
export function inferPushKind(key: string, payload: ReleaseChannelEntry | ReleaseAdvisory): UpdatePushKind {
  if (key.startsWith('advisory/')) {
    const adv = payload as ReleaseAdvisory
    if (adv.kind === 'yank' || adv.kind === 'rollback' || adv.kind === 'deprecation' || adv.kind === 'security-advisory' || adv.kind === 'release') {
      return adv.kind
    }
    if (adv.kind === 'security') return 'security-advisory'
    if (adv.severity === 'critical') return 'security-advisory'
    return 'release'
  }
  const rel = payload as ReleaseChannelEntry
  if (rel.revoked) return 'yank'
  if (typeof rel.yankedVersion === 'string' && rel.yankedVersion.length > 0) return 'rollback'
  return 'release'
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isAdvisoryKey(key: string): boolean {
  return key.startsWith('advisory/')
}

function isAdvisoryPayload(key: string, payload: ReleaseChannelEntry | ReleaseAdvisory): payload is ReleaseAdvisory {
  return isAdvisoryKey(key) && typeof (payload as ReleaseAdvisory).id === 'string'
}

/** Check whether an installed state snapshot is affected by a verified release/yank or advisory. */
export function isInstalledAffected(
  key: string,
  payload: ReleaseChannelEntry | ReleaseAdvisory,
  installed?: InstalledStateSnapshot,
): { readonly affected: boolean; readonly installedVersion: string | null } {
  if (installed === undefined) return { affected: false, installedVersion: null }
  const versions = installed.versions ?? {}
  const hashes = installed.hashes ?? {}
  const seqs = installed.seqs ?? {}

  if (isAdvisoryPayload(key, payload)) {
    const aff: AdvisoryAffected | null = payload.affected ?? null
    const targetKey = aff?.key ?? payload.targetKey ?? null
    const candidateKeys = targetKey !== null
      ? [targetKey]
      : [...new Set([...Object.keys(versions), ...Object.keys(hashes), ...Object.keys(seqs)])]
    for (const k of candidateKeys) {
      const ver = versions[k]
      const hash = hashes[k]
      const seq = seqs[k]
      if (ver === undefined && hash === undefined && seq === undefined) continue
      const hasVersions = Boolean(aff?.versions && aff.versions.length > 0)
      const hasHashes = Boolean(aff?.hashes && aff.hashes.length > 0)
      const hasSeqRange = aff?.minSeq !== undefined || aff?.maxSeq !== undefined
      const hasConstraint = hasVersions || hasHashes || hasSeqRange
      let matched = true
      if (hasVersions || hasHashes) {
        const versionMatch = hasVersions && ver !== undefined && aff!.versions!.includes(ver)
        const hashMatch = hasHashes && hash !== undefined && aff!.hashes!.includes(hash)
        if (!versionMatch && !hashMatch) matched = false
      }
      if (hasSeqRange) {
        if (seq === undefined) {
          if (!hasVersions && !hasHashes) matched = false
        } else {
          if (aff?.minSeq !== undefined && seq < aff.minSeq) matched = false
          if (aff?.maxSeq !== undefined && seq > aff.maxSeq) matched = false
        }
      }
      if (matched && (hasConstraint || targetKey === k)) {
        return { affected: true, installedVersion: ver ?? null }
      }
    }
    return { affected: false, installedVersion: targetKey !== null ? (versions[targetKey] ?? null) : null }
  }

  const rel = payload
  const ver = versions[key] ?? null
  const hash = hashes[key] ?? null
  const seq = seqs[key]
  if (rel.revoked) {
    const affected = (ver !== null && ver === rel.version)
      || (hash !== null && (hash === rel.pkgRef || hash === rel.sha256 || hash === rel.treeRoot))
      || (seq !== undefined && seq > 0 && seq <= rel.seq)
    return { affected, installedVersion: ver }
  }
  if (typeof rel.yankedVersion === 'string' && ver === rel.yankedVersion) {
    return { affected: true, installedVersion: ver }
  }
  if (seq !== undefined && seq < rel.seq) {
    return { affected: true, installedVersion: ver }
  }
  if (ver !== null && ver !== rel.version) {
    return { affected: true, installedVersion: ver }
  }
  return { affected: false, installedVersion: ver }
}

/**
 * Export a compact, self-verifying `UpdatePushBundle` directly from an open Release Channel Log
 * session. Returns `null` if the target key does not exist yet or if the release channel's signers
 * have not yet signed a state root covering its current `seq`.
 */
export async function createUpdatePushBundle(
  releaseSession: LogApplicationSession,
  options: {
    readonly stream: string
    readonly key: string
    readonly includeCas?: boolean
    readonly pushedAtMs?: number
  },
): Promise<UpdatePushBundle | null> {
  if (!STREAM_RE.test(options.stream) || !KEY_RE.test(options.key)) return null
  const topicState: unknown = releaseSession.topic('releases')
  if (!isRecord(topicState)) return null
  const streamsObj: unknown = topicState['streams']
  if (!isRecord(streamsObj)) return null
  const streamEntries: unknown = streamsObj[options.stream]
  if (!isRecord(streamEntries)) return null
  const raw: unknown = streamEntries[options.key]
  if (!isRecord(raw)) return null
  const row: Record<string, unknown> = raw
  const seq = row['seq']
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) return null

  const basePath = ['topic', 'releases', 'streams', options.stream, options.key] as const
  const isAdv = isAdvisoryKey(options.key)
  const hash = isAdv ? 'advisoryHash' : 'entryHash'
  // One of a release channel before these hashes: it has to be published again
  if (typeof row[hash] !== 'string') return null
  const fields: string[] = ['seq', 'revoked', 'security', 'publishedAtMs', hash]
  // By these a log that follows the line takes the release (`buildFollowedRebindFromPush`)
  if (!isAdv) for (const field of ['code', 'reason']) if (typeof row[field] === 'string') fields.push(field)

  const shown = await releaseSession.show('/', fields.map(field => ({ path: [...basePath, field], taker: null })))
  if (shown === null || shown.rows.length !== 1) return null

  // Ensure the signed root actually includes this `seq` (and not an older checkpoint).
  const [{ keysBeside }, { readWord, takeShown }] = await Promise.all([
    import('@chronolog/peer-session'),
    import('@chronolog/peer-session/shown'),
  ])
  const keyOf = keysBeside(shown.keys)
  let provenSeq: unknown
  try {
    const taken = takeShown(shown.rows[0]!, null, null, (of, root, word) => readWord(of, root, word, keyOf))
    provenSeq = taken.given.rows.find(r => r.path.at(-1) === 'seq' && r.found === 'value')?.value
  } catch {
    return null
  }
  if (provenSeq !== seq) return null

  let casNodes: UpdatePushCasNode[] | undefined
  if (options.includeCas === true && !isAdv) {
    const rel = row as unknown as ReleaseChannelEntry
    const hashes = contentResourceHashes([rel.pkgRef, rel.imports, rel.migrationProgram, rel.treeRoot, rel.ref])
    if (hashes.length > 0) {
      await releaseSession.session.fetchContent(hashes)
      const collected = await releaseSession.cas.collectSubgraph(hashes, { allowedPartition: 'public' })
      casNodes = collected.map(n => ({ hash: n.hash, bytes: n.bytes, partition: n.partition }))
    }
  }

  const payload = structuredClone(raw) as unknown as ReleaseChannelEntry | ReleaseAdvisory
  return {
    format: UPDATE_PUSH_FORMAT,
    channelLogId: releaseSession.logId,
    stream: options.stream,
    key: options.key,
    kind: inferPushKind(options.key, payload),
    payload,
    shown,
    ...(casNodes !== undefined && casNodes.length > 0 ? { casNodes } : {}),
    ...(options.pushedAtMs !== undefined ? { pushedAtMs: options.pushedAtMs } : { pushedAtMs: Date.now() }),
  }
}

/** Encode an `UpdatePushBundle` to canonical CBOR bytes for wire/signal/file/HTTP transport. */
export async function encodeUpdatePushBundle(bundle: UpdatePushBundle): Promise<Uint8Array> {
  if (bundle.format !== UPDATE_PUSH_FORMAT || bundle.shown.rows.length !== 1) {
    throw new Error('PUSH_FORMAT_INVALID: bundle must carry one shown part')
  }
  const { encodeKernelCbor, shownPart } = await import('@chronolog/peer-session')
  const payloadBytes = utf8(canonicalJson(bundle.payload as unknown as JsonValue))
  const casWire = (bundle.casNodes ?? []).map(n => [n.hash, n.bytes, n.partition ?? 'public'])
  return encodeKernelCbor([
    bundle.format,
    bundle.channelLogId,
    bundle.stream,
    bundle.key,
    bundle.kind,
    payloadBytes,
    shownPart(0, bundle.shown.rows[0]!),
    bundle.shown.keys,
    casWire,
    bundle.pushedAtMs ?? null,
  ])
}

/** Decode an `UpdatePushBundle` from canonical CBOR bytes (structure only; call `verifyUpdatePushBundle` to trust). */
export async function decodeUpdatePushBundle(bytes: Uint8Array): Promise<UpdatePushBundle> {
  const refuse = (reason: string): never => { throw new Error(`PUSH_FORMAT_INVALID: ${reason}`) }
  const { decodeKernelCbor, encodeKernelCbor, readShown } = await import('@chronolog/peer-session')
  let value: unknown
  try {
    value = decodeKernelCbor(bytes)
    if (!equalBytes(encodeKernelCbor(value), bytes)) return refuse('non-canonical CBOR bytes')
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('PUSH_FORMAT_INVALID:')) throw err
    return refuse('invalid CBOR bytes')
  }
  if (!Array.isArray(value) || value.length !== 10) return refuse('expected 10-element tuple')
  const [format, channelLogId, stream, key, kind, payloadBytes, partRaw, keysRaw, casRaw, pushedAtMs] = value as readonly unknown[]
  if (format !== UPDATE_PUSH_FORMAT) return refuse('unsupported format')
  if (typeof channelLogId !== 'string' || !HEX64_RE.test(channelLogId)) return refuse('invalid channelLogId')
  if (typeof stream !== 'string' || !STREAM_RE.test(stream)) return refuse('invalid stream')
  if (typeof key !== 'string' || !KEY_RE.test(key)) return refuse('invalid key')
  if (kind !== 'release' && kind !== 'yank' && kind !== 'security-advisory' && kind !== 'rollback' && kind !== 'deprecation') {
    return refuse('invalid kind')
  }
  if (!(payloadBytes instanceof Uint8Array)) return refuse('payload must be UTF-8 JSON bytes')
  let payload: unknown
  try { payload = JSON.parse(decodeUtf8(payloadBytes)) } catch { return refuse('invalid payload JSON') }
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return refuse('payload must be an object')
  if (!Array.isArray(partRaw) || !Array.isArray(keysRaw)) return refuse('missing shown proof or signer keys')
  let shownRow: ReturnType<typeof readShown>
  try { shownRow = readShown(partRaw as unknown as EntryPart) } catch { shownRow = null }
  if (shownRow === null) return refuse('malformed shown part')
  if (!Array.isArray(casRaw)) return refuse('invalid casNodes array')
  const casNodes: UpdatePushCasNode[] = []
  for (const item of casRaw as readonly unknown[]) {
    if (!Array.isArray(item) || item.length !== 3) return refuse('malformed CAS node')
    const [hash, nodeBytes, partition] = item as readonly unknown[]
    if (typeof hash !== 'string' || !HEX64_RE.test(hash) || !(nodeBytes instanceof Uint8Array)) {
      return refuse('invalid CAS node fields')
    }
    if (partition !== 'public' && partition !== 'private') return refuse('invalid CAS partition')
    casNodes.push({ hash, bytes: nodeBytes, partition })
  }
  if (pushedAtMs !== null && (!Number.isSafeInteger(pushedAtMs) || (pushedAtMs as number) < 0)) return refuse('invalid pushedAtMs')
  return {
    format,
    channelLogId,
    stream,
    key,
    kind,
    payload: payload as ReleaseChannelEntry | ReleaseAdvisory,
    shown: { rows: [shownRow], keys: keysRaw as WholeKey[] },
    ...(casNodes.length > 0 ? { casNodes } : {}),
    ...(typeof pushedAtMs === 'number' ? { pushedAtMs } : {}),
  }
}

/**
 * Cryptographically verify an `UpdatePushBundle` (object or canonical CBOR bytes) directly against
 * the pinned Release Channel Log genesis `channelLogId`. Zero trust in the pusher.
 */
export async function verifyUpdatePushBundle(
  bundleOrBytes: UpdatePushBundle | Uint8Array,
  options: VerifyUpdatePushOptions,
): Promise<VerifyUpdatePushResult> {
  const fail = (code: UpdatePushRejectionCode, reason: string): VerifyUpdatePushResult => ({ ok: false, code, reason })

  let bundle: UpdatePushBundle
  if (bundleOrBytes instanceof Uint8Array) {
    try {
      bundle = await decodeUpdatePushBundle(bundleOrBytes)
    } catch (err) {
      return fail('PUSH_FORMAT_INVALID', err instanceof Error ? err.message : 'malformed push bundle')
    }
  } else {
    bundle = bundleOrBytes
  }

  if (bundle === null || typeof bundle !== 'object' || bundle.format !== UPDATE_PUSH_FORMAT) {
    return fail('PUSH_FORMAT_INVALID', 'unsupported or missing update push format')
  }
  if (!HEX64_RE.test(options.channelLogId) || !HEX64_RE.test(bundle.channelLogId)) {
    return fail('PUSH_FORMAT_INVALID', 'invalid channelLogId')
  }
  if (bundle.channelLogId !== options.channelLogId) {
    return fail('PUSH_CHANNEL_MISMATCH', `expected channel ${options.channelLogId}, got ${bundle.channelLogId}`)
  }
  if (!STREAM_RE.test(bundle.stream)) {
    return fail('PUSH_STREAM_MISMATCH', `invalid stream name: ${bundle.stream}`)
  }
  if (options.allowedStreams !== undefined && !options.allowedStreams.includes(bundle.stream)) {
    return fail('PUSH_STREAM_MISMATCH', `stream ${bundle.stream} is not in allowedStreams`)
  }
  if (!KEY_RE.test(bundle.key)) {
    return fail('PUSH_PATH_INVALID', `invalid release key: ${bundle.key}`)
  }
  if (bundle.payload === null || typeof bundle.payload !== 'object' || Array.isArray(bundle.payload)) {
    return fail('PUSH_FORMAT_INVALID', 'missing payload object')
  }

  const [part, ...extraParts] = bundle.shown?.rows ?? []
  if (part === undefined || extraParts.length > 0 || !Array.isArray(part.of) || part.of[0] === 'self') {
    return fail('PUSH_FORMAT_INVALID', 'push bundle must carry exactly one self-introducing shown part')
  }
  const proofLogId = bytesToHex(part.of[0] as Uint8Array)
  const proofDomain = part.of[1] as string
  if (proofLogId !== options.channelLogId) {
    return fail('PUSH_CHANNEL_MISMATCH', `shown proof is for log ${proofLogId}, not ${options.channelLogId}`)
  }
  if (proofDomain !== '/') {
    return fail('PUSH_DOMAIN_INVALID', `release channel proof must come from root domain '/', got '${proofDomain}'`)
  }

  const [{ keysBeside }, { firstRecord, readWord, ShownError, ShownKeyMissing, takeShown }] = await Promise.all([
    import('@chronolog/peer-session'),
    import('@chronolog/peer-session/shown'),
  ])

  const nowMs = options.nowMs ?? Date.now()
  const keyOf = keysBeside(bundle.shown.keys)
  const useRecord = options.sourceRecord !== undefined && options.sourceRecord !== null
    ? options.sourceRecord
    : options.extraRule !== undefined
      ? firstRecord({
          of: [options.channelLogId, '/'],
          at: [['topic', 'releases']],
          need: options.extraRule.need ?? null,
          who: options.extraRule.who ?? null,
          sample: null,
          old: options.extraRule.old ?? null,
          age: options.extraRule.age ?? null,
          stronger: options.extraRule.stronger ?? 'follow',
          from: null,
        })
      : null

  if (useRecord !== null) {
    if (useRecord.rule.of[0] !== options.channelLogId || useRecord.rule.of[1] !== '/') {
      return fail('PUSH_CHANNEL_MISMATCH', 'sourceRecord does not match pinned channelLogId')
    }
    if (useRecord.ended !== null) {
      return fail('PUSH_SOURCE_ENDED', 'channel source record has ended due to equivocation or stronger step')
    }
  }

  let taken: ReturnType<typeof takeShown>
  try {
    const checkPart = useRecord !== null ? { ...part, of: 'release-channel' } : part
    taken = takeShown(checkPart, useRecord, useRecord !== null && useRecord.rule.age !== null ? nowMs : options.nowMs ?? null, (of, root, word) => readWord(of, root, word, keyOf))
  } catch (error) {
    if (error instanceof ShownKeyMissing) {
      return fail('PUSH_PROOF_INVALID', `missing signer key: ${error.message}`)
    }
    if (error instanceof ShownError) {
      if (error.code === 'shown:few') return fail('PUSH_QUORUM_INSUFFICIENT', error.message)
      if (error.code === 'shown:ended') return fail('PUSH_SOURCE_ENDED', error.message)
      if (error.code === 'shown:path') return fail('PUSH_PATH_INVALID', error.message)
      if (error.code === 'shown:form') return fail('PUSH_FORMAT_INVALID', error.message)
      return fail('PUSH_PROOF_INVALID', error.message)
    }
    return fail('PUSH_PROOF_INVALID', error instanceof Error ? error.message : 'proof verification failed')
  }

  if (taken.record !== null && taken.record.ended !== null) {
    return { ok: false, code: 'PUSH_SOURCE_ENDED', reason: 'release channel signers equivocated or violated stronger-step policy', nextSourceRecord: taken.record }
  }
  const by = taken.given.by
  if (by === null) {
    return fail('PUSH_PROOF_INVALID', 'shown proof lacks quorum signature metadata')
  }
  if (options.minWeight !== undefined && by.weight < options.minWeight) {
    return fail('PUSH_QUORUM_INSUFFICIENT', `signer weight ${by.weight} is below required minWeight ${options.minWeight}`)
  }

  // Verify every proven row lies strictly under `['topic', 'releases', 'streams', stream, key, <field>]`
  const basePath = ['topic', 'releases', 'streams', bundle.stream, bundle.key]
  const proven = new Map<string, unknown>()
  for (const row of taken.given.rows) {
    if (row.path.length !== basePath.length + 1) {
      return fail('PUSH_PATH_INVALID', `unexpected proven row path depth: ${JSON.stringify(row.path)}`)
    }
    for (let i = 0; i < basePath.length; i++) {
      if (row.path[i] !== basePath[i]) {
        return fail('PUSH_PATH_INVALID', `proven row path does not match stream/key: ${JSON.stringify(row.path)}`)
      }
    }
    const field = row.path[basePath.length]
    if (typeof field !== 'string') {
      return fail('PUSH_PATH_INVALID', 'proven leaf field must be a string')
    }
    if (row.found === 'value') {
      proven.set(field, row.value)
    }
  }

  const provenSeq = proven.get('seq')
  const provenRevoked = proven.get('revoked')
  const provenSecurity = proven.get('security')
  const provenPublishedAt = proven.get('publishedAtMs')
  if (!Number.isSafeInteger(provenSeq) || (provenSeq as number) < 1) {
    return fail('PUSH_PATH_INVALID', 'shown proof must prove positive integer seq')
  }
  if (typeof provenRevoked !== 'boolean') {
    return fail('PUSH_PATH_INVALID', 'shown proof must prove boolean revoked')
  }
  if (provenSecurity !== 'normal' && provenSecurity !== 'critical') {
    return fail('PUSH_PATH_INVALID', 'shown proof must prove security level')
  }
  if (!Number.isSafeInteger(provenPublishedAt) || (provenPublishedAt as number) < 0) {
    return fail('PUSH_PATH_INVALID', 'shown proof must prove publishedAtMs')
  }

  const payload = bundle.payload as unknown as Record<string, unknown>
  if (
    payload['seq'] !== provenSeq
    || payload['revoked'] !== provenRevoked
    || payload['security'] !== provenSecurity
    || payload['publishedAtMs'] !== provenPublishedAt
  ) {
    return fail('PUSH_PAYLOAD_MISMATCH', 'payload core fields (seq/revoked/security/publishedAtMs) do not match quorum-proven rows')
  }

  const isAdv = isAdvisoryKey(bundle.key)
  if (isAdv && `advisory/${String(payload['id'])}` !== bundle.key) {
    return fail('PUSH_PAYLOAD_MISMATCH', 'advisory id does not match stream key')
  }
  // The courier brings the payload and picks the rows, so the hash of all of it has to be among them
  const hashField = isAdv ? 'advisoryHash' : 'entryHash'
  const provenHash = proven.get(hashField)
  if (typeof provenHash !== 'string') return fail('PUSH_PATH_INVALID', `shown proof must prove ${hashField}`)
  const actualHash = isAdv ? computeAdvisoryHash(bundle.payload as ReleaseAdvisory) : computeReleaseEntryHash(bundle.payload)
  if (actualHash !== provenHash) {
    return fail('PUSH_PAYLOAD_MISMATCH', `${hashField} mismatch: payload hashes to ${actualHash}, proof says ${provenHash}`)
  }
  const kind = inferPushKind(bundle.key, bundle.payload)
  if (bundle.kind !== kind) return fail('PUSH_PAYLOAD_MISMATCH', `a push of this payload is a ${kind}, not a ${bundle.kind}`)

  // Anti-replay / anti-downgrade check
  const seq = provenSeq as number
  if (options.lastSeenSeq !== undefined && seq <= options.lastSeenSeq) {
    return fail('PUSH_STALE_SEQ', `stale or replayed update seq ${seq} <= lastSeenSeq ${options.lastSeenSeq}`)
  }

  // Expiry check for advisories
  if (isAdv && typeof payload['expiresAtMs'] === 'number' && !options.allowExpired && nowMs > payload['expiresAtMs']) {
    return fail('PUSH_EXPIRED', `advisory ${String(payload['id'])} expired at ${payload['expiresAtMs']} (now=${nowMs})`)
  }

  // Verify any inline CAS artifact nodes hash-for-hash (encoded CAS bodies from `collectSubgraph`)
  const verifiedCasNodes: UpdatePushCasNode[] = []
  for (const node of bundle.casNodes ?? []) {
    if (!HEX64_RE.test(node.hash) || hashCasNode(node.bytes) !== node.hash) {
      return fail('PUSH_CAS_HASH_MISMATCH', `inline CAS node hash mismatch for ${node.hash}`)
    }
    verifiedCasNodes.push(node)
  }

  const severity: AdvisorySeverity = isAdv
    ? normalizeSeverity(payload['severity'], provenSecurity === 'critical' ? 'critical' : 'info')
    : provenSecurity === 'critical'
      ? 'critical'
      : 'recommended'

  return {
    ok: true,
    verified: {
      channelLogId: bundle.channelLogId,
      stream: bundle.stream,
      key: bundle.key,
      kind: bundle.kind,
      seq,
      severity,
      payload: bundle.payload,
      isAdvisory: isAdv,
      revoked: provenRevoked,
      rootHex: bytesToHex(part.root),
      throughMs: by.throughMs,
      authorityMs: by.authorityMs,
      proofWeight: by.weight,
      verifiedAtMs: nowMs,
      casNodes: verifiedCasNodes,
      bundle,
    },
    nextSourceRecord: taken.record,
  }
}

export interface PinnedReleaseChannel {
  readonly channelLogId: string
  readonly streams?: readonly string[]
  readonly extraRule?: VerifyUpdatePushOptions['extraRule']
  readonly minWeight?: number
}

interface PersistedInboxItem {
  readonly channelLogId: string
  readonly stream: string
  readonly key: string
  readonly kind: UpdatePushKind
  readonly seq: number
  readonly severity: AdvisorySeverity
  readonly payload: ReleaseChannelEntry | ReleaseAdvisory
  readonly isAdvisory: boolean
  readonly revoked: boolean
  readonly rootHex: string
  readonly throughMs: number
  readonly authorityMs: number
  readonly proofWeight: number
  readonly verifiedAtMs: number
}

const INBOX_PREFIX = 'update-inbox/v1'

function itemKey(channelLogId: string, stream: string, key: string): string {
  return `${channelLogId}|${stream}|${key}`
}

function buildNotification(
  verified: VerifiedUpdatePush,
  receivedVia: UpdateDeliveryVia,
  installed?: InstalledStateSnapshot,
): UpdateNotification {
  const { affected, installedVersion } = isInstalledAffected(verified.key, verified.payload, installed)
  if (verified.isAdvisory) {
    const adv = verified.payload as ReleaseAdvisory
    return {
      id: `${verified.channelLogId}:${verified.stream}:${verified.key}@${verified.seq}`,
      channelLogId: verified.channelLogId,
      stream: verified.stream,
      key: verified.key,
      kind: verified.kind,
      severity: verified.severity,
      seq: verified.seq,
      title: adv.title,
      summary: adv.summary,
      affectedInstalled: affected,
      installedVersion,
      targetVersion: adv.targetVersion ?? null,
      rollbackToVersion: adv.rollbackTo ?? null,
      requiresMigration: adv.requiresMigration === true,
      actionHint: adv.actionHint ?? (typeof adv.action === 'string' ? adv.action : null),
      expiresAtMs: adv.expiresAtMs ?? null,
      supersedes: adv.supersedes ?? null,
      receivedVia,
      verified,
    }
  }
  const rel = verified.payload as ReleaseChannelEntry
  const isRollback = typeof rel.yankedVersion === 'string' && rel.yankedVersion.length > 0
  const title = rel.revoked
    ? `YANKED: ${verified.key}@${rel.version}`
    : isRollback
      ? `Emergency rollback: ${verified.key} ${rel.yankedVersion} -> ${rel.version}`
      : `Release ${verified.key}@${rel.version}`
  const summary = rel.reason
    ?? (rel.revoked
      ? `Version ${rel.version} has been revoked on ${verified.stream}.`
      : isRollback
        ? `Version ${rel.yankedVersion} was yanked; roll forward to ${rel.version}.`
        : `New release ${rel.version} (seq ${rel.seq}) published on ${verified.stream}.`)
  return {
    id: `${verified.channelLogId}:${verified.stream}:${verified.key}@${verified.seq}`,
    channelLogId: verified.channelLogId,
    stream: verified.stream,
    key: verified.key,
    kind: verified.kind,
    severity: verified.severity,
    seq: verified.seq,
    title,
    summary,
    affectedInstalled: affected,
    installedVersion,
    targetVersion: rel.revoked ? null : rel.version,
    rollbackToVersion: isRollback ? (rel.rollbackToVersion ?? rel.version) : null,
    requiresMigration: rel.migration === 'auto-drv' || rel.migration === 'manual' || rel.migrationProgram !== undefined,
    actionHint: rel.revoked
      ? `Halt writes or roll back ${verified.key} immediately`
      : isRollback
        ? `Apply critical rollback of ${verified.key} to ${rel.version}`
        : `Upgrade ${verified.key} to ${rel.version}`,
    expiresAtMs: null,
    supersedes: null,
    receivedVia,
    verified,
  }
}

/**
 * Persistent local inbox of quorum-verified release entries, yanks, and advisories.
 * Enforces monotonic per-(channel, stream, key) `seq` high-water marks and monotonic
 * `SourceRecord` advancement across process restarts.
 */
export class UpdateInbox {
  readonly #store: BytesStore
  readonly #channels = new Map<string, PinnedReleaseChannel>()
  readonly #items = new Map<string, VerifiedUpdatePush>()
  readonly #sourceRecords = new Map<string, SourceRecord>()
  #loading: Promise<void> | null = null
  #last: Promise<unknown> = Promise.resolve()

  constructor(options: {
    readonly channels: readonly PinnedReleaseChannel[]
    readonly store?: BytesStore
  }) {
    this.#store = options.store ?? new MemoryBytesStore()
    for (const ch of options.channels) {
      if (!HEX64_RE.test(ch.channelLogId)) throw new Error(`INVALID_CHANNEL_LOG_ID:${ch.channelLogId}`)
      this.#channels.set(ch.channelLogId, ch)
    }
  }

  /** Hydrate persisted items, bundles, and `SourceRecord`s from the backing `BytesStore`. */
  load(): Promise<void> {
    // Whoever comes while it loads waits, too: without the high-water marks it would take an old push for a new one
    return this.#loading ??= this.#load().catch((error: unknown) => { this.#loading = null; throw error })
  }

  async #load(): Promise<void> {
    const indexRaw = await this.#store.get(`${INBOX_PREFIX}/index`)
    if (indexRaw !== null) {
      const keys = JSON.parse(decodeUtf8(indexRaw)) as readonly string[]
      for (const composite of keys) {
        const metaRaw = await this.#store.get(`${INBOX_PREFIX}/meta/${composite}`)
        const bundleRaw = await this.#store.get(`${INBOX_PREFIX}/bundle/${composite}`)
        if (metaRaw === null || bundleRaw === null) continue
        try {
          const meta = JSON.parse(decodeUtf8(metaRaw)) as PersistedInboxItem
          const bundle = await decodeUpdatePushBundle(bundleRaw)
          this.#items.set(composite, {
            ...meta,
            casNodes: bundle.casNodes ?? [],
            bundle,
          })
        } catch {
          // Ignore corrupted persisted record; will be replaced on next verified push
        }
      }
    }
    for (const channelLogId of this.#channels.keys()) {
      const srcRaw = await this.#store.get(`${INBOX_PREFIX}/source/${channelLogId}`)
      if (srcRaw !== null) {
        try {
          this.#sourceRecords.set(channelLogId, JSON.parse(decodeUtf8(srcRaw)) as SourceRecord)
        } catch {
          // Ignore corrupted source record
        }
      }
    }
  }

  /** Verify an untrusted `UpdatePushBundle`, enforce anti-replay, persist locally, and return an `UpdateNotification`. */
  verifyAndIngest(
    bundleOrBytes: UpdatePushBundle | Uint8Array,
    options: {
      readonly via?: UpdateDeliveryVia
      readonly nowMs?: number
      readonly allowExpired?: boolean
      readonly installed?: InstalledStateSnapshot
    } = {},
  ): Promise<IngestUpdateResult> {
    // One after another: each is judged by the marks that the one before it left
    const mine = this.#last.then(() => this.#ingest(bundleOrBytes, options))
    this.#last = mine.catch(() => {})
    return mine
  }

  async #ingest(bundleOrBytes: UpdatePushBundle | Uint8Array, options: NonNullable<Parameters<UpdateInbox['verifyAndIngest']>[1]>): Promise<IngestUpdateResult> {
    await this.load()

    let bundle: UpdatePushBundle
    let encodedBytes: Uint8Array | null = null
    if (bundleOrBytes instanceof Uint8Array) {
      encodedBytes = bundleOrBytes
      try {
        bundle = await decodeUpdatePushBundle(bundleOrBytes)
      } catch (err) {
        return { ok: false, code: 'PUSH_FORMAT_INVALID', reason: err instanceof Error ? err.message : 'malformed push bundle' }
      }
    } else {
      bundle = bundleOrBytes
    }

    const pinned = this.#channels.get(bundle.channelLogId)
    if (pinned === undefined) {
      return { ok: false, code: 'PUSH_CHANNEL_MISMATCH', reason: `channel ${bundle.channelLogId} is not pinned in this inbox` }
    }

    const composite = itemKey(bundle.channelLogId, bundle.stream, bundle.key)
    const existing = this.#items.get(composite)
    const { firstRecord } = await import('@chronolog/peer-session/shown')
    const seen = this.#sourceRecords.get(bundle.channelLogId)
    const { need = null, who = null, old = null, age = null, stronger = 'follow' } = pinned.extraRule ?? {}
    const rule: SourceRule = { of: [pinned.channelLogId, '/'], at: [['topic', 'releases']], need, who, sample: null, old, age, stronger, from: seen?.rule.from ?? null }
    // The pin says by which rule the channel counts, now as when it was first seen here
    const sourceRecord = seen === undefined ? firstRecord(rule) : { ...seen, rule }

    const checked = await verifyUpdatePushBundle(bundle, {
      channelLogId: pinned.channelLogId,
      ...(pinned.streams !== undefined ? { allowedStreams: pinned.streams } : {}),
      sourceRecord,
      ...(pinned.minWeight !== undefined ? { minWeight: pinned.minWeight } : {}),
      ...(options.nowMs !== undefined ? { nowMs: options.nowMs } : {}),
      ...(options.allowExpired !== undefined ? { allowExpired: options.allowExpired } : {}),
      ...(existing !== undefined ? { lastSeenSeq: existing.seq } : {}),
    })
    if (!checked.ok) {
      if (checked.nextSourceRecord !== undefined) await this.#keepSource(pinned.channelLogId, checked.nextSourceRecord)
      return { ok: false, code: checked.code, reason: checked.reason }
    }

    const bytesToStore = encodedBytes ?? await encodeUpdatePushBundle(bundle)
    const meta: PersistedInboxItem = {
      channelLogId: checked.verified.channelLogId,
      stream: checked.verified.stream,
      key: checked.verified.key,
      kind: checked.verified.kind,
      seq: checked.verified.seq,
      severity: checked.verified.severity,
      payload: checked.verified.payload,
      isAdvisory: checked.verified.isAdvisory,
      revoked: checked.verified.revoked,
      rootHex: checked.verified.rootHex,
      throughMs: checked.verified.throughMs,
      authorityMs: checked.verified.authorityMs,
      proofWeight: checked.verified.proofWeight,
      verifiedAtMs: checked.verified.verifiedAtMs,
    }

    this.#items.set(composite, checked.verified)
    await this.#store.put(`${INBOX_PREFIX}/meta/${composite}`, utf8(JSON.stringify(meta)))
    await this.#store.put(`${INBOX_PREFIX}/bundle/${composite}`, bytesToStore)
    await this.#store.put(`${INBOX_PREFIX}/index`, utf8(JSON.stringify([...this.#items.keys()].sort())))
    if (checked.nextSourceRecord !== null) await this.#keepSource(pinned.channelLogId, checked.nextSourceRecord)

    const notification = buildNotification(checked.verified, options.via ?? 'direct-push', options.installed)
    return { ok: true, ingested: true, notification, verified: checked.verified }
  }

  async #keepSource(channelLogId: string, record: SourceRecord): Promise<void> {
    this.#sourceRecords.set(channelLogId, record)
    await this.#store.put(`${INBOX_PREFIX}/source/${channelLogId}`, utf8(JSON.stringify(record)))
  }

  /**
   * Why a channel counts for nothing here any more (`PUSH_SOURCE_ENDED`): its signers signed two states for one time, or a step took the place of one that was seen,
   * and the pin says `stronger: 'stop'`. Null: it counts.
   */
  async ended(channelLogId: string): Promise<SourceRecord['ended']> {
    await this.load()
    return this.#sourceRecords.get(channelLogId)?.ended ?? null
  }

  /** Somebody looked at why a channel ended and takes it again, from the last step that was seen. Its high-water marks stay. */
  async trustAgain(channelLogId: string): Promise<void> {
    await this.load()
    const { firstRecord, goesOnFrom } = await import('@chronolog/peer-session/shown')
    const mine = this.#last.then(async () => {
      const record = this.#sourceRecords.get(channelLogId)
      if (record !== undefined && record.ended !== null) await this.#keepSource(channelLogId, firstRecord({ ...record.rule, from: goesOnFrom(record, record.rule.of) }))
    })
    this.#last = mine.catch(() => {})
    await mine
  }

  /** Highest verified sequence number persisted for `(channelLogId, stream, key)` (0 if unseen). */
  highWaterSeq(channelLogId: string, stream: string, key: string): number {
    return this.#items.get(itemKey(channelLogId, stream, key))?.seq ?? 0
  }

  /** Return all verified items matching optional filters. */
  allVerified(filter?: { readonly channelLogId?: string; readonly stream?: string }): readonly VerifiedUpdatePush[] {
    return [...this.#items.values()]
      .filter(it => (filter?.channelLogId === undefined || it.channelLogId === filter.channelLogId)
        && (filter?.stream === undefined || it.stream === filter.stream))
      .sort((a, b) => a.key.localeCompare(b.key))
  }

  /** Return the latest verified `UpdatePushBundle` for `(channelLogId, stream, key)`, if any. */
  getBundle(channelLogId: string, stream: string, key: string): UpdatePushBundle | null {
    return this.#items.get(itemKey(channelLogId, stream, key))?.bundle ?? null
  }

  /** Return `key -> payload` map for a stream, ready to feed into `chronolog/upgrade-planner`. */
  latestEntries(channelLogId: string, stream: string): Readonly<Record<string, ReleaseChannelEntry | ReleaseAdvisory>> {
    const out: Record<string, ReleaseChannelEntry | ReleaseAdvisory> = {}
    for (const item of this.allVerified({ channelLogId, stream })) {
      out[item.key] = item.payload
    }
    return out
  }

  /** Return all active (non-revoked, non-expired, non-superseded) advisories in the inbox. */
  activeAdvisories(options: { readonly channelLogId?: string; readonly stream?: string; readonly nowMs?: number } = {}): readonly ReleaseAdvisory[] {
    const nowMs = options.nowMs ?? Date.now()
    const raw = this.allVerified(options)
      .filter(it => it.isAdvisory && !it.revoked)
      .map(it => it.payload as ReleaseAdvisory)
    const superseded = new Set<string>()
    for (const adv of raw) {
      if (typeof adv.supersedes === 'string' && adv.supersedes.length > 0) superseded.add(adv.supersedes)
    }
    // What took another's place still has it when its own time is over
    return raw.filter(adv => !superseded.has(adv.id) && (typeof adv.expiresAtMs !== 'number' || nowMs <= adv.expiresAtMs))
  }
}

/** Convenience one-shot helper to verify and ingest a pushed bundle into an `UpdateInbox`. */
export async function verifyAndIngestUpdatePush(
  inbox: UpdateInbox,
  bundleOrBytes: UpdatePushBundle | Uint8Array,
  options?: Parameters<UpdateInbox['verifyAndIngest']>[1],
): Promise<IngestUpdateResult> {
  return inbox.verifyAndIngest(bundleOrBytes, options)
}

interface SignalPushFrame {
  readonly v: 1
  readonly pushId: string
  readonly idx: number
  readonly total: number
  readonly data: string
}

function isSignalPushFrame(value: unknown): value is SignalPushFrame {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const f = value as Record<string, unknown>
  return f['v'] === 1
    && typeof f['pushId'] === 'string' && f['pushId'].length >= 8 && f['pushId'].length <= 64
    && Number.isSafeInteger(f['idx']) && (f['idx'] as number) >= 0
    && Number.isSafeInteger(f['total']) && (f['total'] as number) >= 1 && (f['total'] as number) <= MAX_SIGNAL_CHUNKS
    && (f['idx'] as number) < (f['total'] as number)
    && typeof f['data'] === 'string' && f['data'].length > 0
}

/**
 * Push a proof-carrying `UpdatePushBundle` to peers over a `LogApplicationSession`'s live signal
 * fabric (direct WebRTC peer links + service relay). Automatically chunks bundles larger than
 * 32 KiB so large proofs or inline CAS closures travel safely inside `LOG_SIGNAL_MAX_FRAME_BYTES`.
 */
export async function pushUpdateOverSignals(
  session: LogApplicationSession,
  bundleOrBytes: UpdatePushBundle | Uint8Array,
  options: {
    readonly topic?: string
    readonly to?: string
    readonly ttlMs?: number
  } = {},
): Promise<{ readonly pushId: string; readonly chunks: number; readonly bytes: number }> {
  const topic = options.topic ?? UPDATE_PUSH_SIGNAL_TOPIC
  const bytes = bundleOrBytes instanceof Uint8Array ? bundleOrBytes : await encodeUpdatePushBundle(bundleOrBytes)
  const total = Math.max(1, Math.ceil(bytes.byteLength / SIGNAL_CHUNK_RAW_BYTES))
  if (total > MAX_SIGNAL_CHUNKS) {
    throw new Error(`PUSH_TOO_LARGE: bundle (${bytes.byteLength} bytes) exceeds max ${MAX_SIGNAL_CHUNKS} signal chunks`)
  }
  const pushId = bytesToHex(sha256Sync(bytes)).slice(0, 24)
  for (let idx = 0; idx < total; idx++) {
    const slice = bytes.subarray(idx * SIGNAL_CHUNK_RAW_BYTES, (idx + 1) * SIGNAL_CHUNK_RAW_BYTES)
    const frame: SignalPushFrame = { v: 1, pushId, idx, total, data: bytesToBase64(slice) }
    await session.signals.send(topic, frame, {
      ...(options.to !== undefined ? { to: options.to } : {}),
      ...(options.ttlMs !== undefined ? { ttlMs: options.ttlMs } : {}),
    })
  }
  return { pushId, chunks: total, bytes: bytes.byteLength }
}

export interface WatchUpdatesOptions {
  readonly channels: readonly PinnedReleaseChannel[]
  readonly store?: BytesStore
  readonly inbox?: UpdateInbox
  /** Optional open Release Channel Log sessions to watch via live sync. */
  readonly releaseSessions?: readonly LogApplicationSession[]
  /** Optional application sessions whose live signal fabric carries peer-pushed `UpdatePushBundle`s. */
  readonly signalSessions?: readonly LogApplicationSession[]
  readonly signalTopic?: string
  /** Optional HTTP/custom poll fallback returning raw CBOR bytes or decoded `UpdatePushBundle`s. */
  readonly pollFetch?: () => Promise<readonly (UpdatePushBundle | Uint8Array)[]>
  readonly pollIntervalMs?: number
  /** Callback providing current installed versions/hashes/seqs for `affectedInstalled` tagging. */
  readonly getInstalledState?: () => InstalledStateSnapshot
  /** Re-broadcast newly verified critical/yank bundles over `signalSessions` (default: `false`). */
  readonly gossip?: boolean
  readonly onNotification?: (notification: UpdateNotification) => void | Promise<void>
  readonly onRejected?: (rejection: { readonly code: UpdatePushRejectionCode; readonly reason: string; readonly via: UpdateDeliveryVia }) => void
}

export interface UpdateWatcher {
  readonly inbox: UpdateInbox
  /** Directly inject a pushed bundle (e.g. from webhook, MCP tool, host header, or file). */
  ingest(bundleOrBytes: UpdatePushBundle | Uint8Array, via?: UpdateDeliveryVia): Promise<IngestUpdateResult>
  /** Perform one immediate pass over all configured `releaseSessions` and `pollFetch`. */
  syncNow(): Promise<readonly UpdateNotification[]>
  /** Push a verified bundle to peers over all configured `signalSessions`. */
  pushToPeers(bundleOrBytes: UpdatePushBundle | Uint8Array, options?: { readonly to?: string; readonly ttlMs?: number }): Promise<void>
  /** All notifications emitted during this watcher's lifetime. */
  notifications(): readonly UpdateNotification[]
  /** Stop all signal listeners, log listeners, and poll timers cleanly. */
  stop(): Promise<void>
}

/**
 * Subscribe an installed replica or autonomous agent to one or more pinned Release Channels across
 * live log sync, peer-to-peer signal pushes, HTTP poll fallback, and direct push injection.
 */
export function watchUpdates(options: WatchUpdatesOptions): UpdateWatcher {
  const inbox = options.inbox ?? new UpdateInbox({ channels: options.channels, ...(options.store !== undefined ? { store: options.store } : {}) })
  const channelMap = new Map(options.channels.map(c => [c.channelLogId, c]))
  const signalTopic = options.signalTopic ?? UPDATE_PUSH_SIGNAL_TOPIC
  const emitted: UpdateNotification[] = []
  const abort = new AbortController()
  const cleanups: (() => void)[] = []
  const pendingLoops: Promise<void>[] = []
  let stopped = false

  // Reassembly buffer for chunked signal pushes: `authorId:pushId` -> chunks
  const chunkBuffer = new Map<string, { readonly total: number; readonly parts: Map<number, Uint8Array> }>()

  const handleIngest = async (
    bundleOrBytes: UpdatePushBundle | Uint8Array,
    via: UpdateDeliveryVia,
    sourceSignalSession?: LogApplicationSession,
  ): Promise<IngestUpdateResult> => {
    const res = await inbox.verifyAndIngest(bundleOrBytes, {
      via,
      ...(options.getInstalledState !== undefined ? { installed: options.getInstalledState() } : {}),
    })
    if (!res.ok) {
      options.onRejected?.({ code: res.code, reason: res.reason, via })
      return res
    }
    emitted.push(res.notification)
    await options.onNotification?.(res.notification)
    if (options.gossip === true && (res.notification.severity === 'critical' || res.notification.kind === 'yank' || res.notification.kind === 'rollback')) {
      const encoded = await encodeUpdatePushBundle(res.verified.bundle)
      for (const sigSession of options.signalSessions ?? []) {
        if (sigSession === sourceSignalSession) continue
        await pushUpdateOverSignals(sigSession, encoded, { topic: signalTopic }).catch(() => {})
      }
    }
    return res
  }

  /** A bundle from a peer. Whatever it makes fail, here or in the caller's `onNotification`, the next one is still heard. */
  const takePushed = async (bytes: Uint8Array, from: LogApplicationSession): Promise<void> => {
    try { await handleIngest(bytes, 'peer-signal', from) } catch (error) {
      options.onRejected?.({ code: 'PUSH_FORMAT_INVALID', reason: error instanceof Error ? error.message : String(error), via: 'peer-signal' })
    }
  }

  // 1. Live peer-to-peer signal push subscriptions
  for (const sigSession of options.signalSessions ?? []) {
    const loop = (async () => {
      try {
        for await (const sig of sigSession.signals.subscribe({ topics: [signalTopic], signal: abort.signal })) {
          if (stopped) break
          if (!isSignalPushFrame(sig.payload)) {
            options.onRejected?.({ code: 'PUSH_FORMAT_INVALID', reason: 'malformed signal push frame', via: 'peer-signal' })
            continue
          }
          let chunkBytes: Uint8Array
          try {
            chunkBytes = base64ToBytes(sig.payload.data)
          } catch {
            options.onRejected?.({ code: 'PUSH_FORMAT_INVALID', reason: 'invalid base64 in signal push frame', via: 'peer-signal' })
            continue
          }
          if (sig.payload.total === 1) {
            await takePushed(chunkBytes, sigSession)
            continue
          }
          const bufKey = `${sig.authorId}:${sig.payload.pushId}`
          let bucket = chunkBuffer.get(bufKey)
          if (bucket === undefined || bucket.total !== sig.payload.total) {
            if (chunkBuffer.size >= MAX_PENDING_CHUNKS) takeOldest(chunkBuffer)
            bucket = { total: sig.payload.total, parts: new Map() }
            chunkBuffer.set(bufKey, bucket)
          }
          bucket.parts.set(sig.payload.idx, chunkBytes)
          if (bucket.parts.size === bucket.total) {
            chunkBuffer.delete(bufKey)
            let totalLen = 0
            const ordered: Uint8Array[] = []
            for (let i = 0; i < bucket.total; i++) {
              const part = bucket.parts.get(i)!
              ordered.push(part)
              totalLen += part.byteLength
            }
            const joined = new Uint8Array(totalLen)
            let offset = 0
            for (const part of ordered) {
              joined.set(part, offset)
              offset += part.byteLength
            }
            await takePushed(joined, sigSession)
          }
        }
      } catch {
        // Subscription ended on abort or session close
      }
    })()
    pendingLoops.push(loop)
  }

  const syncingRelease = new Set<LogApplicationSession>()
  const syncReleaseSession = async (relSession: LogApplicationSession, doSync: boolean): Promise<UpdateNotification[]> => {
    const pinned = channelMap.get(relSession.logId)
    if (pinned === undefined || syncingRelease.has(relSession)) return []
    syncingRelease.add(relSession)
    try {
      if (doSync) await relSession.sync().catch(() => {})
      const state = relSession.topic('releases')
      const streams = isRecord(state) && isRecord(state['streams']) ? state['streams'] : {}
      const fresh: UpdateNotification[] = []
      for (const [stream, entries] of Object.entries(streams)) {
        if (pinned.streams !== undefined && !pinned.streams.includes(stream)) continue
        if (!isRecord(entries)) continue
        for (const [key, raw] of Object.entries(entries)) {
          if (!isRecord(raw)) continue
          const seq = raw['seq']
          if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq <= inbox.highWaterSeq(relSession.logId, stream, key)) continue
          const bundle = await createUpdatePushBundle(relSession, { stream, key })
          if (bundle === null) continue
          const res = await handleIngest(bundle, 'log-sync')
          if (res.ok) fresh.push(res.notification)
        }
      }
      return fresh
    } finally {
      syncingRelease.delete(relSession)
    }
  }

  const syncNow = async (): Promise<readonly UpdateNotification[]> => {
    if (stopped) return []
    await inbox.load()
    const fresh: UpdateNotification[] = []
    for (const relSession of options.releaseSessions ?? []) {
      fresh.push(...await syncReleaseSession(relSession, true))
    }
    if (options.pollFetch !== undefined) {
      const pulled = await options.pollFetch()
      for (const item of pulled) {
        const res = await handleIngest(item, 'poll')
        if (res.ok) fresh.push(res.notification)
      }
    }
    return fresh
  }

  // 2. Live Release Channel Log subscriptions (read-only on status change to avoid re-entrant sync loops)
  for (const relSession of options.releaseSessions ?? []) {
    const off = relSession.onStatus(() => {
      if (!stopped) void syncReleaseSession(relSession, false).catch(() => {})
    })
    cleanups.push(off)
  }

  // 3. Optional periodic poll fallback
  if (options.pollIntervalMs !== undefined && options.pollIntervalMs > 0) {
    const timer = setInterval(() => {
      if (!stopped) void syncNow().catch(() => {})
    }, options.pollIntervalMs)
    cleanups.push(() => clearInterval(timer))
  }

  return {
    inbox,
    ingest: (bundleOrBytes, via = 'direct-push') => handleIngest(bundleOrBytes, via),
    syncNow,
    pushToPeers: async (bundleOrBytes, sendOpts) => {
      const bytes = bundleOrBytes instanceof Uint8Array ? bundleOrBytes : await encodeUpdatePushBundle(bundleOrBytes)
      for (const sigSession of options.signalSessions ?? []) {
        await pushUpdateOverSignals(sigSession, bytes, { topic: signalTopic, ...sendOpts })
      }
    },
    notifications: () => [...emitted],
    stop: async () => {
      stopped = true
      abort.abort()
      for (const fn of cleanups.splice(0)) fn()
      await Promise.allSettled(pendingLoops)
    },
  }
}
