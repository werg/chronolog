import type { ReplayPartition } from '@chronolog/protocol'
import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, replayClaimKind } from '@chronolog/protocol'
/**
 * Snapshot bundle v6: the one self-verifying format a replica adopts as its starting state (the
 * sync-v3 `snapshot` message, a host-cached `materializedSnapshot`, a checkpoint bootstrap) and
 * persists as its own materialized cache.
 *
 *   bundle    = CBOR [6, logId, sealing, epoch, sealer, signature, header, body]
 *   logId     = bstr(32)
 *   sealing   = 0 (body is plaintext) | 1 (body is AES-256-GCM under the default key group's epoch key)
 *   epoch     = uint (sealing 1) | null (sealing 0)
 *   sealer    = bstr(1952) ML-DSA-65 public key of the device that produced the bundle
 *   signature = bstr(3309) ML-DSA-65 over domain `chronolog/snapshot-bundle/v6` of
 *               CBOR [logId, sealing, epoch, header, SHA-256(body)]
 *   header    = bstr: canonical CBOR map, plaintext on every log (blind-readable):
 *     "partition":     0 (state: every partition this replica holds) | 1 (control: the public `$*`
 *                  partition of a private log only, as a blind control replay holds it; always
 *                  sealing 0, no envelopes, cache in blind mode)
 *     "stateRoot" / "historyDigest": bstr(32)
 *     "partitions": { partition: [stateRoot bstr(32) | null, historyDigest bstr(32) | null] }
 *     "derivation": null | [drvRef, outputRef, runtime]  exact computation claim
 *     "claim":     null | bstr(3309)  the sealer's ML-DSA-65 signature of the derivation claim
 *                  `{ kind: 'control' | 'state', drvRef, outputRef, runtime }` (`chronolog-attestation/v1`),
 *                  present exactly when "derivation" is: the seal as a claim anyone can
 *                  challenge in `$builders`
 *     "ops":       [count, digest bstr(32), ids bstr(32·count)]   covered op ids, sorted ascending
 *     "envelopes": [count, digest bstr(32), ids bstr(32·count)]   covered envelope digests (private logs)
 *     "evidence":  [record bstr, ...]  admission evidence (`encodeRecord(AdmissionEvidence)`), oldest first;
 *                  the last record is the checkpoint attesting exactly this frontier ([] = unattested)
 *     digest = SHA-256(JSON.stringify(sorted lowercase-hex ids)) = `computeIncludedSetDigest(ids)`
 *   body      = sealing 0: CBOR [cache bstr, casNodes, replayBase]
 *               sealing 1: CBOR [nonce bstr, ciphertext bstr] of that plaintext, with AAD
 *               CBOR ["chronolog/snapshot-bundle/v6", logId, epoch, SHA-256(header)]
 *   cache     = encodeMaterializedCache(...) (frontier only on the wire; a local cache keeps its suffix)
 *   casNodes  = [[hash bstr(32), partition (0 public | 1 private), encoded node bstr], ...]
 *
 * Header invariants (checked by `readSnapshotBundleHeader`): the partition roots combine to
 * `stateRoot` / `historyDigest` (CRDT contract §4), each coverage digest matches its sorted id
 * list, and the seal verifies. `openSnapshotBundle` also checks that the body's state is exactly
 * what the header claims. Trust is decided from the bundle alone (`snapshotEvidence`): verified
 * when the embedded checkpoint evidence is verified by the log's `$admission` policy and attests
 * exactly this header, otherwise provisional until replay settles it. The local cache is the same
 * bundle sealed by this device. A control bundle (partition 1) lets a never-opened device skip the
 * replay of the public control log; `control-snapshot.ts` decides its trust.
 */
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, sha256Sync, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'
import { CLAIM_FORMAT, DOMAINS, signClaim, signDomain, verifyClaim, verifyDomain, type ComputationResult, type SignedClaim } from '@chronolog/protocol'
import { computeIncludedSetDigest, decodeRecord, encodeRecord, evidenceDigest, hasCheckpointCoverage, type AdmissionEvidence, type SigningIdentity } from '@chronolog/authority'
import { computeBlobDagHash, decodeCasNode, hashCasNode, parseCasRef, type CasPartition } from '@chronolog/records'
import {
  combineHistoryDigests,
  combineStateRoots,
  computePartitionRoots,
  decodeMaterializedCache,
  encodeMaterializedCache,
  type KernelMaterializedCache,
} from '@chronolog/materializer'

export const SNAPSHOT_BUNDLE_VERSION = 6

export interface SnapshotCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
  readonly partition: CasPartition
}

/** A covered id set: its size, its `computeIncludedSetDigest`, and the sorted ids. */
export interface SnapshotCoverage {
  readonly count: number
  readonly digest: string
  readonly ids: readonly string[]
}

/**
 * What a bundle covers: `state` (the replica's whole materialized state) or `control` (only the
 * public control partition of a private log: `$*` topics folded by the public ops).
 */
export type SnapshotPartition = ReplayPartition

/** The blind-readable part of a bundle (no key needed). */
export interface SnapshotBundleHeader {
  readonly logId: string
  readonly partition: SnapshotPartition
  readonly sealing: 'plain' | 'epoch'
  /** Epoch of the default key group the body is sealed under; -1 for a plaintext body. */
  readonly epoch: number
  readonly sealer: string
  readonly stateRoot: string
  readonly historyDigest: string
  /** Claimed input → state computation; null only for an unproven cache or provisional state. */
  readonly derivation: ComputationResult | null
  /**
   * The sealer's signed `state` / `control` claim over `derivation` (verified on read): the
   * evidence a challenge in `$builders` carries when replay disproves this bundle.
   */
  readonly claim: SignedClaim<'state' | 'control'> | null
  readonly partitions: Readonly<Record<string, { readonly stateRoot: string | null; readonly historyDigest: string | null }>>
  /** Every operation folded into the bundle's state (public and encrypted). */
  readonly ops: SnapshotCoverage
  /** Encrypted envelopes of the covered ops (private logs; several when an op was rewrapped). */
  readonly envelopes: SnapshotCoverage
  /** Embedded admission evidence, oldest first; the last record attests this frontier. */
  readonly evidence: readonly AdmissionEvidence[]
}

export interface OpenedSnapshotBundle {
  readonly header: SnapshotBundleHeader
  readonly cache: KernelMaterializedCache
  readonly casNodes: readonly SnapshotCasNode[]
  /** Prior exact history retained across local cache persistence and ordinary fact compaction. */
  readonly replayBase: ComputationResult | null
}

const SNAPSHOT_LIMITS = Object.freeze({ ...DEFAULT_DECODE_LIMITS, maxBytes: 256 * 1024 * 1024, maxBlobBytes: 256 * 1024 * 1024, maxArrayItems: 4_000_000 })
const HEX32 = /^[0-9a-f]{64}$/u

function packIds(ids: readonly string[]): Uint8Array {
  const out = new Uint8Array(ids.length * 32)
  ids.forEach((id, i) => out.set(hexToBytes(id), i * 32))
  return out
}

function unpackIds(bytes: Uint8Array, count: number): string[] | null {
  if (bytes.length !== count * 32) return null
  const out: string[] = []
  for (let i = 0; i < count; i++) out.push(bytesToHex(bytes.subarray(i * 32, i * 32 + 32)))
  for (let i = 1; i < out.length; i++) if (out[i - 1]! >= out[i]!) return null
  return out
}

/** Coverage of an id set (deduplicated and sorted). */
export function snapshotCoverage(ids: Iterable<string>): SnapshotCoverage {
  const sorted = [...new Set(ids)].sort()
  for (const id of sorted) if (!HEX32.test(id)) throw new Error('SNAPSHOT_COVERAGE_ID_INVALID')
  return { count: sorted.length, digest: computeIncludedSetDigest(sorted), ids: sorted }
}

/**
 * Incremental `snapshotCoverage` for a set that mostly grows (the local cache's covered ops and
 * envelopes, persisted after every few writes): new ids are merged into the previous sorted list
 * instead of re-sorting it, and an unchanged set reuses its digest. Any removal recomputes.
 */
export class CoverageTracker {
  #sorted: string[] = []
  #set = new Set<string>()
  #digest = computeIncludedSetDigest([])

  coverage(ids: Iterable<string>): SnapshotCoverage {
    const next = new Set(ids)
    const added: string[] = []
    for (const id of next) if (!this.#set.has(id)) added.push(id)
    if (this.#set.size + added.length !== next.size) {
      const full = snapshotCoverage(next)
      this.#sorted = [...full.ids]; this.#set = next; this.#digest = full.digest
      return full
    }
    if (added.length > 0) {
      for (const id of added) if (!HEX32.test(id)) throw new Error('SNAPSHOT_COVERAGE_ID_INVALID')
      added.sort()
      const merged = new Array<string>(this.#sorted.length + added.length)
      let i = 0, j = 0, k = 0
      while (i < this.#sorted.length && j < added.length) merged[k++] = this.#sorted[i]! < added[j]! ? this.#sorted[i++]! : added[j++]!
      while (i < this.#sorted.length) merged[k++] = this.#sorted[i++]!
      while (j < added.length) merged[k++] = added[j++]!
      this.#sorted = merged; this.#set = next
      // computeIncludedSetDigest over an already sorted, deduplicated list (no re-sort).
      this.#digest = bytesToHex(sha256Sync(new TextEncoder().encode(JSON.stringify(merged))))
    }
    return { count: this.#sorted.length, digest: this.#digest, ids: this.#sorted }
  }
}

const nullableHex = (v: string | null): CborValue => (v === null ? null : hexToBytes(v))

type HeaderFields = Omit<SnapshotBundleHeader, 'logId' | 'sealing' | 'epoch' | 'sealer' | 'claim'> & { readonly claimSignature: string | null }

function encodeHeader(h: HeaderFields): Uint8Array {
  const coverage = (c: SnapshotCoverage): CborValue => [BigInt(c.count), hexToBytes(c.digest), packIds(c.ids)]
  return encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
    ['claim', h.claimSignature === null ? null : hexToBytes(h.claimSignature)],
    ['derivation', encodeComputation(h.derivation)],
    ['envelopes', coverage(h.envelopes)],
    ['evidence', h.evidence.map(ev => encodeRecord(ev))],
    ['historyDigest', hexToBytes(h.historyDigest)],
    ['ops', coverage(h.ops)],
    ['partitions', new Map<CborMapKey, CborValue>(Object.entries(h.partitions).map(([p, r]) => [p, [nullableHex(r.stateRoot), nullableHex(r.historyDigest)]]))],
    ['partition', h.partition === 'public' ? 1n : 0n],
    ['stateRoot', hexToBytes(h.stateRoot)],
  ]))
}

function encodeComputation(result: ComputationResult | null): CborValue {
  if (result === null) return null
  if (decodeComputation([result.drvRef, result.outputRef, result.runtime]) === undefined) throw new Error('SNAPSHOT_DERIVATION_INVALID')
  return [result.drvRef, result.outputRef, result.runtime]
}

function decodeComputation(value: CborValue | undefined): ComputationResult | null | undefined {
  if (value === null) return null
  if (!Array.isArray(value) || value.length !== 3) return undefined
  const [drvRef, outputRef, runtime] = value as readonly CborValue[]
  if (typeof drvRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(drvRef) ||
      typeof outputRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(outputRef) ||
      typeof runtime !== 'string' || runtime.length === 0 || runtime.length > 256) return undefined
  return { drvRef, outputRef, runtime }
}

const hex32 = (v: CborValue | undefined): string | null => (v instanceof Uint8Array && v.length === 32 ? bytesToHex(v) : null)

/**
 * Decode a coverage triple. `verify: false` (a bundle from this device's own store) trusts the
 * digest it wrote and unpacks the ids only when read: a warm open neither hex-decodes nor hashes
 * the O(N) id lists.
 */
function decodeCoverage(v: CborValue | undefined, verify = true): SnapshotCoverage | null {
  if (!Array.isArray(v) || v.length !== 3) return null
  const [count, digest, ids] = v as readonly CborValue[]
  const d = hex32(digest)
  if (typeof count !== 'bigint' || count < 0n || count > 4_000_000n || d === null || !(ids instanceof Uint8Array)) return null
  if (!verify) {
    if (ids.length !== Number(count) * 32) return null
    let list: string[] | null = null
    return {
      count: Number(count),
      digest: d,
      get ids(): readonly string[] {
        list ??= unpackIds(ids, Number(count))
        if (list === null) throw new Error('SNAPSHOT_COVERAGE_INVALID')
        return list
      },
    }
  }
  const list = unpackIds(ids, Number(count))
  if (list === null || computeIncludedSetDigest(list) !== d) return null
  return { count: list.length, digest: d, ids: list }
}

function decodeHeaderBody(raw: Uint8Array, verify = true): HeaderFields | null {
  const map = decodeCanonicalCbor(raw, SNAPSHOT_LIMITS)
  if (!(map instanceof Map)) return null
  const m = map as ReadonlyMap<CborMapKey, CborValue>
  const stateRoot = hex32(m.get('stateRoot')), historyDigest = hex32(m.get('historyDigest'))
  const ops = decodeCoverage(m.get('ops'), verify), envelopes = decodeCoverage(m.get('envelopes'), verify)
  const derivation = decodeComputation(m.get('derivation'))
  const partsRaw = m.get('partitions'), evRaw = m.get('evidence'), partitionRaw = m.get('partition'), claimRaw = m.get('claim')
  if (partitionRaw !== 0n && partitionRaw !== 1n) return null
  if (m.size !== 9 || (claimRaw !== null && !(claimRaw instanceof Uint8Array && claimRaw.length === MLDSA65_SIGNATURE_BYTES))) return null
  const claimSignature = claimRaw instanceof Uint8Array ? bytesToHex(claimRaw) : null
  if (stateRoot === null || historyDigest === null || ops === null || envelopes === null || derivation === undefined) return null
  if (!(partsRaw instanceof Map) || !Array.isArray(evRaw)) return null
  const partitions: Record<string, { readonly stateRoot: string | null; readonly historyDigest: string | null }> = {}
  for (const [p, r] of partsRaw as ReadonlyMap<CborMapKey, CborValue>) {
    if (typeof p !== 'string' || !Array.isArray(r) || r.length !== 2) return null
    const [s, h] = r as readonly CborValue[]
    const sr = s === null ? null : hex32(s), hd = h === null ? null : hex32(h)
    if ((s !== null && sr === null) || (h !== null && hd === null)) return null
    partitions[p] = { stateRoot: sr, historyDigest: hd }
  }
  const evidence: AdmissionEvidence[] = []
  for (const item of evRaw) {
    if (!(item instanceof Uint8Array)) return null
    evidence.push(decodeRecord<AdmissionEvidence>(item))
  }
  const partition: SnapshotPartition = partitionRaw === 1n ? 'public' : 'log'
  // A control bundle holds the public partition only, with no envelopes.
  if (partition === 'public' && (envelopes.count !== 0 || Object.keys(partitions).some(p => p !== 'public'))) return null
  if ((derivation === null) !== (claimSignature === null)) return null
  return { partition, stateRoot, historyDigest, partitions, ops, derivation, envelopes, evidence, claimSignature }
}

/** The derivation claim a seal makes: a `control` claim for a public-partition bundle, else a `state` claim. */
function sealClaimPayload(partition: SnapshotPartition, derivation: ComputationResult): Omit<SignedClaim<'state' | 'control'>['payload'], 'format'> {
  return { kind: replayClaimKind(partition), drvRef: derivation.drvRef, outputRef: derivation.outputRef, runtime: derivation.runtime }
}

/** The partition roots must combine to the header's combined commitments (CRDT contract §4). */
function partitionsCombine(h: Pick<SnapshotBundleHeader, 'partitions' | 'stateRoot' | 'historyDigest'>): boolean {
  const states: Record<string, string> = {}, histories: Record<string, string> = {}
  for (const [p, r] of Object.entries(h.partitions)) {
    if (r.stateRoot !== null) states[p] = r.stateRoot
    if (r.historyDigest !== null) histories[p] = r.historyDigest
  }
  return combineStateRoots(states) === h.stateRoot && combineHistoryDigests(histories) === h.historyDigest
}

const signedMessage = (logId: Uint8Array, sealing: bigint, epoch: CborValue, header: Uint8Array, body: Uint8Array): Uint8Array =>
  encodeCanonicalCbor([logId, sealing, epoch, header, sha256Sync(body)])

const bodyAad = (logId: Uint8Array, epoch: number, header: Uint8Array): Uint8Array =>
  encodeCanonicalCbor(['chronolog/snapshot-bundle/v6', logId, BigInt(epoch), sha256Sync(header)])

/**
 * The CAS nodes a bundle needs to check its derivation without carrying its reachable state: the
 * replay output and the cut it names. Missing nodes are left out (the bundle then fails to open).
 */
export async function derivationOutputNodes<P extends CasPartition>(
  cas: { getRaw(hash: string, partition: CasPartition): Promise<Uint8Array | null> }, outputRef: string, partition: P,
): Promise<{ readonly hash: string; readonly bytes: Uint8Array; readonly partition: P }[]> {
  const nodes: { readonly hash: string; readonly bytes: Uint8Array; readonly partition: P }[] = []
  const output = await cas.getRaw(parseCasRef(outputRef), partition)
  if (output === null) return nodes
  nodes.push({ hash: parseCasRef(outputRef), bytes: output, partition })
  const state = decodeRecord<{ readonly state?: unknown }>(decodeCasNode(output).bytes).state
  if (typeof state !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(state)) return nodes
  const cut = await cas.getRaw(parseCasRef(state), partition)
  if (cut !== null) nodes.push({ hash: parseCasRef(state), bytes: cut, partition })
  return nodes
}

export async function encodeSnapshotBundle(input: {
  readonly logId: string
  /** Default `state`. A `control` bundle is always plaintext and its cache is in blind mode. */
  readonly partition?: SnapshotPartition
  readonly cache: KernelMaterializedCache
  readonly derivation?: ComputationResult | null
  readonly replayBase?: ComputationResult | null
  readonly casNodes: readonly SnapshotCasNode[]
  readonly partitions: SnapshotBundleHeader['partitions']
  readonly envelopes: SnapshotCoverage
  /** The covered op set when the caller tracks it (`CoverageTracker`); default computed from the cache. */
  readonly ops?: SnapshotCoverage
  readonly evidence: readonly AdmissionEvidence[]
  readonly sealer: SigningIdentity
  readonly encryption?: { readonly epoch: number; readonly key: Uint8Array }
}): Promise<Uint8Array> {
  const logIdBytes = hexToBytes(input.logId)
  const partition = input.partition ?? 'log'
  if (partition === 'public' && (input.encryption !== undefined || !input.cache.blindHostMode)) throw new Error('SNAPSHOT_CONTROL_BUNDLE_INVALID')
  const derivation = input.derivation ?? null
  const claim = derivation === null ? null : await signClaim(sealClaimPayload(partition, derivation), input.sealer.publicKey, input.sealer.privateKey)
  const header = encodeHeader({
    partition,
    claimSignature: claim?.signature ?? null,
    stateRoot: input.cache.stateRoot,
    historyDigest: input.cache.historyDigest,
    derivation: input.derivation ?? null,
    partitions: input.partitions,
    ops: input.ops ?? snapshotCoverage([...input.cache.frontierOpIds, ...input.cache.orderOpIds]),
    envelopes: input.envelopes,
    evidence: input.evidence,
  })
  const plain = encodeCanonicalCbor([
    encodeMaterializedCache(input.cache),
    input.casNodes.map(node => [hexToBytes(node.hash), node.partition === 'public' ? 0n : 1n, node.bytes]),
    encodeComputation(input.replayBase ?? input.derivation ?? null),
  ])
  const sealing = input.encryption === undefined ? 0n : 1n
  const epoch: CborValue = input.encryption === undefined ? null : BigInt(input.encryption.epoch)
  let body = plain
  if (input.encryption !== undefined) {
    const enc = await encryptEpochPayload(input.encryption.key, BigInt(input.encryption.epoch), plain, bodyAad(logIdBytes, input.encryption.epoch, header))
    body = encodeCanonicalCbor([enc.nonce, enc.ciphertext])
  }
  const signature = await signDomain(DOMAINS.snapshotBundle, signedMessage(logIdBytes, sealing, epoch, header, body), input.sealer.privateKey)
  return encodeCanonicalCbor([BigInt(SNAPSHOT_BUNDLE_VERSION), logIdBytes, sealing, epoch, hexToBytes(input.sealer.publicKey), signature, header, body])
}

interface ParsedOuter {
  readonly header: SnapshotBundleHeader
  readonly headerBytes: Uint8Array
  readonly body: Uint8Array
}

async function parseOuter(bytes: Uint8Array, logId: string, verifySeal = true): Promise<ParsedOuter | null> {
  const outer = decodeCanonicalCbor(bytes, SNAPSHOT_LIMITS)
  if (!Array.isArray(outer) || outer.length !== 8 || outer[0] !== BigInt(SNAPSHOT_BUNDLE_VERSION)) return null
  const [, logIdRaw, sealing, epochRaw, sealer, signature, headerBytes, body] = outer as readonly CborValue[]
  if (!(logIdRaw instanceof Uint8Array) || bytesToHex(logIdRaw) !== logId) return null
  if ((sealing !== 0n && sealing !== 1n) || (sealing === 0n ? epochRaw !== null : typeof epochRaw !== 'bigint' || epochRaw < 0n)) return null
  if (!(sealer instanceof Uint8Array) || sealer.length !== MLDSA65_PUBLIC_KEY_BYTES || !(signature instanceof Uint8Array) || signature.length !== MLDSA65_SIGNATURE_BYTES) return null
  if (!(headerBytes instanceof Uint8Array) || !(body instanceof Uint8Array)) return null
  if (verifySeal && !await verifyDomain(DOMAINS.snapshotBundle, signedMessage(logIdRaw, sealing, epochRaw ?? null, headerBytes, body), signature, sealer)) return null
  const decoded = decodeHeaderBody(headerBytes, verifySeal)
  if (decoded === null || !partitionsCombine(decoded) || (decoded.partition === 'public' && sealing !== 0n)) return null
  const { claimSignature, ...fields } = decoded
  const sealerHex = bytesToHex(sealer)
  let claim: SignedClaim<'state' | 'control'> | null = null
  if (fields.derivation !== null && claimSignature !== null) {
    claim = { payload: { format: CLAIM_FORMAT, ...sealClaimPayload(fields.partition, fields.derivation) }, signer: sealerHex, signature: claimSignature }
    if (verifySeal && !verifyClaim(claim)) return null
  }
  return {
    header: {
      logId,
      sealing: sealing === 0n ? 'plain' : 'epoch',
      epoch: typeof epochRaw === 'bigint' ? Number(epochRaw) : -1,
      sealer: sealerHex,
      ...fields,
      claim,
    },
    headerBytes,
    body,
  }
}

/**
 * Read and verify a bundle's blind-readable header without any key: the seal (ML-DSA-65 over the
 * header and the body hash), the coverage digests, and that the partition roots combine to the
 * combined roots. Null for anything malformed or for another log. Blind hosts use the coverage
 * (`ops.ids`, `envelopes.ids`) of a bundle whose evidence they verified (`snapshotEvidence`) to
 * compact their mailbox.
 */
export async function readSnapshotBundleHeader(bytes: Uint8Array, logId: string): Promise<SnapshotBundleHeader | null> {
  try {
    return (await parseOuter(bytes, logId))?.header ?? null
  } catch {
    return null
  }
}

/**
 * Read, decrypt (sealing 1, with the default group's key for `header.epoch`) and check a bundle:
 * the body's state must be exactly the header's (roots, per-partition roots and history digests,
 * execution-state roots, covered op set). Null when malformed, for another log, or when the key is missing.
 * `ownStore`: the bytes are this device's own computed cache (seal and coverage not re-verified),
 * never an original remote bundle retained while provisional or administrator-trusted.
 */
export async function openSnapshotBundle(
  bytes: Uint8Array,
  logId: string,
  privateLog: boolean,
  epochKey: (epoch: number) => Uint8Array | undefined,
  options: { readonly ownStore?: boolean } = {},
): Promise<OpenedSnapshotBundle | null> {
  try {
    // Own-store trust shortcut: a bundle this device wrote to its own store skips the seal check
    // (like public ops, which are verified once at ingress). The caller still requires its sealer.
    const parsed = await parseOuter(bytes, logId, options.ownStore !== true)
    if (parsed === null) return null
    const { header } = parsed
    let plain = parsed.body
    if (header.sealing === 'epoch') {
      const key = epochKey(header.epoch)
      if (key === undefined) return null
      const sealed = decodeCanonicalCbor(parsed.body, SNAPSHOT_LIMITS)
      if (!Array.isArray(sealed) || sealed.length !== 2 || !(sealed[0] instanceof Uint8Array) || !(sealed[1] instanceof Uint8Array)) return null
      plain = await decryptEpochPayload(key, { epoch: BigInt(header.epoch), nonce: sealed[0], ciphertext: sealed[1] }, bodyAad(hexToBytes(logId), header.epoch, parsed.headerBytes))
    }
    const decodedBody = decodeCanonicalCbor(plain, SNAPSHOT_LIMITS)
    if (!Array.isArray(decodedBody) || decodedBody.length !== 3) return null
    const [cacheBytes, rawNodes, base] = decodedBody as readonly CborValue[]
    const replayBase = decodeComputation(base)
    if (replayBase === undefined) return null
    if (!(cacheBytes instanceof Uint8Array) || !Array.isArray(rawNodes)) return null
    const cache = decodeMaterializedCache(cacheBytes)
    if (cache === null || cache.logId !== logId || !bodyMatchesHeader(cache, header, privateLog, options.ownStore !== true)) return null
    if (header.partition === 'public' && (!privateLog || !cache.blindHostMode)) return null
    const casNodes: SnapshotCasNode[] = []
    for (const item of rawNodes) {
      if (!Array.isArray(item) || item.length !== 3) return null
      const [hash, partition, nodeBytes] = item as readonly CborValue[]
      if (!(hash instanceof Uint8Array) || hash.length !== 32 || (partition !== 0n && partition !== 1n) || !(nodeBytes instanceof Uint8Array)) return null
      const nodeHash = bytesToHex(hash)
      if (hashCasNode(nodeBytes) !== nodeHash) return null
      casNodes.push({ hash: nodeHash, bytes: nodeBytes, partition: partition === 0n ? 'public' : 'private' })
    }
    if (header.derivation !== null) {
      // The output names its cut (`chronolog-replay-state/v2`), which names this bundle's cache.
      const record = <T>(ref: string): T | null => {
        const raw = casNodes.find(node => node.hash === parseCasRef(ref))
        return raw === undefined ? null : decodeRecord<T>(decodeCasNode(raw.bytes).bytes)
      }
      const output = record<{ readonly format: string; readonly logId: string; readonly state: string }>(header.derivation.outputRef)
      if (output === null || output.format !== 'chronolog-replay-output/v3' || output.logId !== logId) return null
      const cut = record<{ readonly format: string; readonly cacheRef: string; readonly stateRoot: string; readonly historyDigest: string }>(output.state)
      if (cut === null || cut.format !== 'chronolog-replay-state/v2' || cut.stateRoot !== header.stateRoot ||
          cut.historyDigest !== header.historyDigest || parseCasRef(cut.cacheRef) !== computeBlobDagHash(cacheBytes)) return null
    }
    return { header, cache, casNodes, replayBase }
  } catch {
    return null
  }
}

function bodyMatchesHeader(cache: KernelMaterializedCache, header: SnapshotBundleHeader, privateLog: boolean, verifyCoverage: boolean): boolean {
  if (cache.stateRoot !== header.stateRoot || cache.historyDigest !== header.historyDigest) return false
  if (header.ops.count !== cache.frontierOpIds.length + cache.orderOpIds.length) return false
  // This device's own bundle: the covered set is the one it sealed (counted above, not rehashed).
  if (verifyCoverage && snapshotCoverage([...cache.frontierOpIds, ...cache.orderOpIds]).digest !== header.ops.digest) return false
  // The body's per-partition state roots and history digests are exactly the header's (§4).
  const roots = computePartitionRoots(cache.topics, privateLog, cache.executionState)
  for (const p of new Set([...Object.keys(roots), ...Object.keys(cache.historyDigests), ...Object.keys(header.partitions)])) {
    const claimed = header.partitions[p]
    if (claimed === undefined) return false
    if ((roots[p] ?? null) !== claimed.stateRoot || (cache.historyDigests[p] ?? null) !== claimed.historyDigest) return false
  }
  return true
}

/**
 * The checkpoint evidence that attests `header`, given the records the log's `$admission` policy
 * verified out of `header.evidence` (e.g. `evaluateAdmission(...).verifiedEvidence`, or a blind
 * host's `replayBlindHostControl({ evidence: header.evidence }).admission.verifiedEvidence`).
 * Returns the attesting record when the last embedded record is verified and its checkpoint is
 * exactly this frontier (`stateRoot` including execution state, `historyDigest`, covered op set), else null.
 */
export async function snapshotEvidence(header: SnapshotBundleHeader, verified: readonly AdmissionEvidence[]): Promise<AdmissionEvidence | null> {
  const target = header.evidence.at(-1)
  if (target === undefined) return null
  const targetDigest = await evidenceDigest(target)
  let isVerified = false
  for (const ev of verified) if (ev === target || await evidenceDigest(ev) === targetDigest) { isVerified = true; break }
  if (!isVerified) return null
  const p = target.payload
  if (!hasCheckpointCoverage(p) || p.logId !== header.logId) return null
  if (p.stateRoot !== header.stateRoot || p.historyDigest !== header.historyDigest) return null
  if (header.derivation === null || p.derivation?.drvRef !== header.derivation.drvRef || p.derivation.outputRef !== header.derivation.outputRef || p.derivation.runtime !== header.derivation.runtime) return null
  // The evaluator verified this record only after resolving its coverage against the same digest.
  return p.includedSetDigest === header.ops.digest ? target : null
}
