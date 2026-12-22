/**
 * The `settled-sequence` lane's evidence (docs/SOVEREIGN_DOMAINS.md §2, §3): batches of fact ids at
 * consecutive heights, each certified under the domain's finality binding by a sequencer, a BFT
 * committee or a crash-fault-tolerant one. The byte layouts are those of
 * `rust/finality-verifiers/src/sequence.rs`, which judges every certificate; nothing here decides.
 *
 * A batch names its height, the digest of the batch before it, its time, the authority cut its facts
 * fold under, and the fact ids in the order they settle. Facts keep their author time: it bounds
 * which batch may settle a fact, and orders what no batch has settled yet.
 */
import { assertKnownOptions, bytesToHex, concatBytes, hexToBytes, optionKeys, sha256Sync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'
import { ByteReader, ByteWriter } from './finality-call.js'
import { MAX_SETTLEMENT_WEIGHT, type SettlementKey } from './log-anchors.js'

export type SequenceKind = 'sequencer' | 'bft-qc' | 'crash-quorum'
export const SEQUENCE_KINDS: readonly SequenceKind[] = Object.freeze(['sequencer', 'bft-qc', 'crash-quorum'])

/** A chain position governance names: the binding judges from the height after it, over this batch. */
export interface SequenceStart { readonly height: number; readonly head: string }

/** Who certifies a `settled-sequence` domain's batches, and its times (`VerifierBinding.policy` on that lane). */
export interface SequencePolicy {
  /** How a batch is certified: its verifier's kind. */
  readonly kind: SequenceKind
  /** One sequencer, or the committee: public keys (hex), each weighing 1 or `{ key, weight }`. */
  readonly members: readonly SettlementKey[]
  /** How long before a batch's time a fact it settles may be dated; an older undecided one is refused (`late`). */
  readonly windowMs: number
  /** The least time between two batches of one producer. */
  readonly intervalMs: number
  /** Facts and batches dated further ahead of a replica's clock are held until due. */
  readonly maxFutureSkewMs: number
  /**
   * The chain position this binding starts at, for a rotation the certifying members cannot settle
   * themselves (they are gone, or certified two batches at one height). Without it a rotation takes
   * effect at the height after the batch that settles its authority cut.
   */
  readonly start?: SequenceStart
}

export type SequencePolicyOptions = Partial<Pick<SequencePolicy, 'windowMs' | 'intervalMs' | 'maxFutureSkewMs' | 'start'>>

export const DEFAULT_SEQUENCE_TIMING = Object.freeze({ windowMs: 600_000, intervalMs: 1_000, maxFutureSkewMs: 60_000 })
const TIMING_OPTIONS = optionKeys<SequencePolicyOptions>()(['windowMs', 'intervalMs', 'maxFutureSkewMs', 'start'])

const canonicalMember = (m: SettlementKey): SettlementKey => typeof m !== 'string' && m?.weight === 1 ? m.key : m

function policyOf(kind: SequenceKind, members: readonly SettlementKey[], options: SequencePolicyOptions): SequencePolicy {
  assertKnownOptions(options, TIMING_OPTIONS, `${kind} policy`)
  const policy: SequencePolicy = { kind, members: members.map(canonicalMember), ...DEFAULT_SEQUENCE_TIMING, ...options }
  const problem = sequencePolicyProblem(policy)
  if (problem !== null) throw new Error(`SEQUENCE_POLICY_INVALID: ${problem}`)
  return policy
}

/** One key orders the domain: `final` rests on that key alone not signing two batches at one height. */
export function sequencerPolicy(keyHex: string, options: SequencePolicyOptions = {}): SequencePolicy {
  return policyOf('sequencer', [keyHex], options)
}

/** A Byzantine-fault-tolerant committee: more than two thirds of the weight precommits a batch. */
export function bftPolicy(members: readonly SettlementKey[], options: SequencePolicyOptions = {}): SequencePolicy {
  return policyOf('bft-qc', members, options)
}

/** A crash-fault-tolerant committee: a majority of the weight commits a batch, and no member lies. */
export function crashQuorumPolicy(members: readonly SettlementKey[], options: SequencePolicyOptions = {}): SequencePolicy {
  return policyOf('crash-quorum', members, options)
}

const HEX_KEY = /^[0-9a-f]{3904}$/u
const HASH = /^[0-9a-f]{64}$/u
export const MAX_SEQUENCE_MEMBERS = 256
/** The most ids one batch orders. */
export const MAX_BATCH_FACTS = 4096
/** The most bytes one certificate may carry: a full batch and a proof of every member. */
export const MAX_CERTIFICATE_BYTES = 1024 * 1024
const YEAR_MS = 365 * 86_400_000

export interface SequenceMember { readonly key: string; readonly weight: number }

/** A policy's members with their weights, in the order the verifier numbers them. */
export function sequenceMembers(policy: SequencePolicy): readonly SequenceMember[] {
  return policy.members.map(m => typeof m === 'string' ? { key: m, weight: 1 } : m)
}

/** The least weight that certifies a batch (`Context::quorum` in the verifier). */
export function sequenceQuorum(policy: SequencePolicy): number {
  const total = sequenceMembers(policy).reduce((w, m) => w + m.weight, 0)
  if (policy.kind === 'sequencer') return total
  // Whole numbers throughout: 2 * total stays below 2^53
  return policy.kind === 'bft-qc' ? Number(BigInt(total) * 2n / 3n) + 1 : Math.floor(total / 2) + 1
}

export function isSequencePolicy(policy: unknown): policy is SequencePolicy {
  return policy !== null && typeof policy === 'object' && 'kind' in policy
}

/** Why `policy` is not a canonical sequence policy, or null. */
export function sequencePolicyProblem(policy: unknown): string | null {
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) return 'malformed policy'
  const p = policy as Record<string, unknown>
  if (Object.keys(p).some(k => !['kind', 'members', 'windowMs', 'intervalMs', 'maxFutureSkewMs', 'start'].includes(k))) return 'malformed policy'
  if (!SEQUENCE_KINDS.includes(p['kind'] as SequenceKind)) return `kind is one of ${SEQUENCE_KINDS.join(', ')}`
  const members = p['members']
  if (!Array.isArray(members) || members.length === 0 || members.length > MAX_SEQUENCE_MEMBERS) return `1 to ${MAX_SEQUENCE_MEMBERS} members`
  if (p['kind'] === 'sequencer' && (members.length !== 1 || typeof members[0] !== 'string')) return 'a sequencer is one key'
  const keys = new Set<string>()
  let weight = 0
  for (const m of members as unknown[]) {
    const key = typeof m === 'string' ? m : (m as SequenceMember | null)?.key
    const w = typeof m === 'string' ? 1 : (m as SequenceMember | null)?.weight
    if (typeof key !== 'string' || !HEX_KEY.test(key)) return 'members are ML-DSA-65 public keys (hex), or { key, weight }'
    if (typeof m !== 'string' && (Object.keys(m as object).length !== 2 || !Number.isSafeInteger(w) || w! < 2)) return 'a member weighs an integer of at least 2 ({ key, weight }), or 1 (its bare key)'
    if (keys.has(key)) return 'members must be distinct'
    keys.add(key)
    weight += w!
  }
  if (weight > MAX_SETTLEMENT_WEIGHT) return `members may weigh at most ${MAX_SETTLEMENT_WEIGHT} together`
  for (const name of ['windowMs', 'intervalMs', 'maxFutureSkewMs']) {
    const v = p[name]
    if (!Number.isSafeInteger(v) || (v as number) < 0 || (v as number) > YEAR_MS) return `${name} must be a non-negative integer of at most a year`
  }
  if ('start' in p) {
    const s = p['start'] as Record<string, unknown> | null
    if (s === null || typeof s !== 'object' || Object.keys(s).length !== 2 || !Number.isSafeInteger(s['height']) || (s['height'] as number) < 0 || typeof s['head'] !== 'string' || !HASH.test(s['head'])) {
      return 'start is { height, head }'
    }
  }
  return null
}

// --- Batches and certificates ---

export interface SequenceBatch {
  /** 1 for a chain's first batch, then one more each. */
  readonly height: number
  /** The digest of the batch before it (`sequenceGenesisHead` at height 1). */
  readonly prev: string
  /** The batch's time; never decreases along the chain. */
  readonly atMs: number
  /** The authority domain's final cut its facts fold under: every fact it settles is dated at or before it. */
  readonly authorityMs: number
  /** Fact ids, in the order they settle. */
  readonly ids: readonly string[]
}

/** A batch with the proof its binding's verifier checks (`encodeSequencerProof`, `encodeQuorumProof`). */
export interface SequenceCertificate {
  readonly v: 1
  readonly logId: string
  readonly domain: string
  readonly batch: SequenceBatch
  readonly proof: Uint8Array
}

const IDS = new Map<string, string>()

/** What a domain's batches are bound to: its log and name, hashed. */
export function sequenceId(logId: string, domain: string): string {
  const key = `${logId}\0${domain}`
  let id = IDS.get(key)
  if (id === undefined) {
    id = bytesToHex(sha256Sync(concatBytes(utf8('chronolog/sequence/v1'), encodeKernelCbor([logId, domain]))))
    if (IDS.size > 4096) IDS.clear()
    IDS.set(key, id)
  }
  return id
}

/** `prev` of a chain's first batch. */
export function sequenceGenesisHead(logId: string, domain: string): string {
  return bytesToHex(sha256Sync(concatBytes(utf8('chronolog/sequence-genesis/v1'), hexToBytes(sequenceId(logId, domain)))))
}

function writeBatch(w: ByteWriter, b: SequenceBatch): ByteWriter {
  w.u64(b.height).id(b.prev).time(b.atMs).time(b.authorityMs).u32(b.ids.length)
  for (const id of b.ids) w.id(id)
  return w
}

export function sequenceBatchDigest(logId: string, domain: string, batch: SequenceBatch): string {
  return bytesToHex(sha256Sync(writeBatch(new ByteWriter().raw(utf8('chronolog/sequence-batch/v1')).id(sequenceId(logId, domain)), batch).done()))
}

/** A certificate as the verifier takes it (evidence bytes). */
export function encodeCertificateEvidence(c: SequenceCertificate): Uint8Array {
  return writeBatch(new ByteWriter(), c.batch).bytes(c.proof).done()
}

/** Why `c` is not a well-formed certificate, or null (its proof is the verifier's to judge). */
export function certificateProblem(c: unknown): string | null {
  if (c === null || typeof c !== 'object') return 'certificate'
  const { v, logId, domain, batch, proof } = c as SequenceCertificate
  if (v !== 1) return 'version'
  if (typeof logId !== 'string' || !HASH.test(logId)) return 'logId'
  if (typeof domain !== 'string' || domain.length === 0 || domain.length > 256) return 'domain'
  if (batch === null || typeof batch !== 'object') return 'batch'
  if (!Number.isSafeInteger(batch.height) || batch.height < 1) return 'height'
  if (typeof batch.prev !== 'string' || !HASH.test(batch.prev)) return 'prev'
  for (const t of [batch.atMs, batch.authorityMs]) if (!Number.isSafeInteger(t) || t < 0 || t >= 1e15) return 'time'
  if (batch.authorityMs > batch.atMs) return 'time'
  if (!Array.isArray(batch.ids) || batch.ids.length > MAX_BATCH_FACTS || !batch.ids.every(id => typeof id === 'string' && HASH.test(id)) || new Set(batch.ids).size !== batch.ids.length) return 'ids'
  if (!(proof instanceof Uint8Array) || proof.length + 32 * batch.ids.length + 128 > MAX_CERTIFICATE_BYTES) return 'proof'
  return null
}

/** A certificate as it is sent: its ids as bytes, so the largest one still fits a message. Its log and domain go beside it. */
export interface PackedCertificate {
  readonly height: number
  readonly prev: string
  readonly atMs: number
  readonly authorityMs: number
  /** 32 bytes an id, in order. */
  readonly ids: Uint8Array
  readonly proof: Uint8Array
}

export function packCertificate({ batch, proof }: SequenceCertificate): PackedCertificate {
  const { height, prev, atMs, authorityMs } = batch
  return { height, prev, atMs, authorityMs, ids: concatBytes(...batch.ids.map(hexToBytes)), proof }
}

/** The certificate a packed one stands for in `domain`; throws when it is malformed. */
export function unpackCertificate(logId: string, domain: string, packed: unknown): SequenceCertificate {
  if (packed === null || typeof packed !== 'object') throw new Error('SEQUENCE_CERTIFICATE_INVALID: packed')
  const { height, prev, atMs, authorityMs, ids: bytes, proof } = packed as PackedCertificate
  if (!(bytes instanceof Uint8Array) || bytes.length % 32 !== 0 || bytes.length > 32 * MAX_BATCH_FACTS) throw new Error('SEQUENCE_CERTIFICATE_INVALID: ids')
  const ids = Array.from({ length: bytes.length / 32 }, (_, i) => bytesToHex(bytes.subarray(32 * i, 32 * (i + 1))))
  const certificate: SequenceCertificate = { v: 1, logId, domain, batch: { height, prev, atMs, authorityMs, ids }, proof }
  const problem = certificateProblem(certificate)
  if (problem !== null) throw new Error(`SEQUENCE_CERTIFICATE_INVALID: ${problem}`)
  return certificate
}

const KIND_BYTE: Record<SequenceKind, number> = { sequencer: 0, 'bft-qc': 1, 'crash-quorum': 2 }

/** A committee's id under one binding: what its votes name, so none counts anywhere else. */
export function sequenceCommitteeId(logId: string, domain: string, policy: SequencePolicy, epoch: number): string {
  const members = sequenceMembers(policy)
  const w = new ByteWriter().raw(utf8('chronolog/sequence-committee/v1')).u8(KIND_BYTE[policy.kind]).id(sequenceId(logId, domain)).time(epoch).u32(members.length)
  for (const m of members) w.raw(hexToBytes(m.key)).u64(m.weight)
  return bytesToHex(sha256Sync(w.done()))
}

export function sequencerMessage(digest: string): Uint8Array {
  return concatBytes(utf8('chronolog/sequencer/v1'), hexToBytes(digest))
}
export function crashCommitMessage(committee: string, digest: string): Uint8Array {
  return concatBytes(utf8('chronolog/crash-commit/v1'), hexToBytes(committee), hexToBytes(digest))
}
/** What a BFT member signs to vote: `digest` null for nil. A precommit for a digest is what a certificate carries. */
export function bftVoteMessage(committee: string, vote: { readonly type: 'prevote' | 'precommit'; readonly height: number; readonly round: number; readonly digest: string | null }): Uint8Array {
  const w = new ByteWriter().raw(utf8('chronolog/bft-vote/v1')).id(committee).u8(vote.type === 'prevote' ? 1 : 2).u64(vote.height).u32(vote.round)
  return (vote.digest === null ? w.u8(0) : w.u8(1).id(vote.digest)).done()
}

/** One member's signature in a quorum proof: `member` is its index in the policy. */
export interface MemberSignature { readonly member: number; readonly signature: Uint8Array }

/** A `bft-qc` (with the round its precommits name) or `crash-quorum` proof. */
export function encodeQuorumProof(kind: 'bft-qc' | 'crash-quorum', signatures: readonly MemberSignature[], round = 0): Uint8Array {
  const w = new ByteWriter()
  if (kind === 'bft-qc') w.u32(round)
  w.u32(signatures.length)
  for (const s of [...signatures].sort((a, b) => a.member - b.member)) w.u32(s.member).raw(s.signature)
  return w.done()
}

const SIGNATURE_BYTES = 3309

/** The members a certificate's proof names under `policy` (none when it is malformed). */
export function certificateSigners(policy: SequencePolicy, proof: Uint8Array): readonly string[] {
  const members = sequenceMembers(policy)
  if (policy.kind === 'sequencer') return [members[0]!.key]
  const view = new DataView(proof.buffer, proof.byteOffset, proof.byteLength)
  const head = policy.kind === 'bft-qc' ? 8 : 4
  if (proof.length < head) return []
  const k = view.getUint32(head - 4, true)
  if (proof.length !== head + k * (4 + SIGNATURE_BYTES)) return []
  const out: string[] = []
  for (let i = 0; i < k; i++) {
    const member = members[view.getUint32(head + i * (4 + SIGNATURE_BYTES), true)]
    if (member !== undefined) out.push(member.key)
  }
  return out
}

/** Sign `batch` as the domain's sequencer. */
export function signSequencerCertificate(signer: { readonly signingSeed: Uint8Array }, logId: string, domain: string, batch: SequenceBatch): SequenceCertificate {
  const certificate: SequenceCertificate = {
    v: 1, logId, domain, batch,
    proof: signMLDSA65Sync(signer.signingSeed, sequencerMessage(sequenceBatchDigest(logId, domain, batch))),
  }
  const problem = certificateProblem(certificate)
  if (problem !== null) throw new Error(`SEQUENCE_CERTIFICATE_INVALID: ${problem}`)
  return certificate
}

// --- The verifier's context and answer ---

/** Where a chain stands: its last settled height, that batch's digest and its times. */
export interface SequenceChain {
  readonly height: number
  readonly head: string
  /** -Infinity before the first batch. */
  readonly atMs: number
  readonly authorityMs: number
  /** An undecided fact dated before it is late: the highest `atMs - windowMs` of the chain's batches. */
  readonly floorMs: number
}

export function sequenceGenesis(logId: string, domain: string): SequenceChain {
  return { height: 0, head: sequenceGenesisHead(logId, domain), atMs: Number.NEGATIVE_INFINITY, authorityMs: Number.NEGATIVE_INFINITY, floorMs: Number.NEGATIVE_INFINITY }
}

const writeChain = (w: ByteWriter, c: SequenceChain): ByteWriter => w.u64(c.height).id(c.head).time(c.atMs).time(c.authorityMs).time(c.floorMs)

export function encodeSequenceState(chain: SequenceChain): Uint8Array {
  return writeChain(new ByteWriter().u8(1), chain).done()
}

export function encodeSequenceContext(logId: string, domain: string, policy: SequencePolicy, epoch: number, start: SequenceChain): Uint8Array {
  const members = sequenceMembers(policy)
  const w = writeChain(new ByteWriter().u8(KIND_BYTE[policy.kind]).id(sequenceId(logId, domain)).time(epoch).time(policy.windowMs), start).u32(members.length)
  for (const m of members) w.raw(hexToBytes(m.key)).u64(m.weight)
  return w.done()
}

/** What the verifier decided: the chain after the call, the ids settled now in order, those refused. */
export interface SequenceDecision {
  readonly chain: SequenceChain
  readonly order: readonly string[]
  readonly refused: readonly string[]
}

function readU64(r: ByteReader): number {
  const lo = r.u32(), hi = r.u32()
  const n = hi * 2 ** 32 + lo
  if (!Number.isSafeInteger(n)) throw new Error('FINALITY_OUTPUT_INVALID: u64')
  return n
}

/** Decode a decision (tag 2), or a check's answer (tag 3). */
export function decodeSequenceOutput(bytes: Uint8Array): { readonly decision: SequenceDecision } | { readonly valid: boolean; readonly digest: string } {
  const r = new ByteReader(bytes)
  const state = r.bytes()
  const tag = r.u8()
  if (tag === 3) {
    const valid = r.u8()
    const digest = r.id()
    r.done()
    if (valid > 1) throw new Error('FINALITY_OUTPUT_INVALID: valid')
    return { valid: valid === 1, digest }
  }
  if (tag !== 2) throw new Error('FINALITY_OUTPUT_INVALID: decision')
  const chain: SequenceChain = { height: readU64(r), head: r.id(), atMs: r.time(), authorityMs: r.time(), floorMs: r.time() }
  const ids = (): string[] => Array.from({ length: r.count(32) }, () => r.id())
  const order = ids(), refused = ids()
  r.done()
  // The state is the chain, so the answer states it once more: both must agree
  if (bytesToHex(state) !== bytesToHex(encodeSequenceState(chain))) throw new Error('FINALITY_OUTPUT_INVALID: state')
  return { decision: { chain, order, refused } }
}
