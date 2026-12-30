/**
 * The `settled-sequence` lane's evidence (docs/SOVEREIGN_DOMAINS.md §2, §3): batches of fact ids at
 * consecutive heights, each certified under the domain's finality binding by a sequencer, a BFT
 * committee or a crash-fault-tolerant one. The byte layouts are those of
 * `rust/core/finality-verifiers/src/sequence.rs`, which judges every certificate; nothing here decides.
 *
 * A batch names its height, the digest of the batch before it, its time, the authority cut its facts
 * fold under, the programs they run in, and the fact ids in the order they settle. Facts keep their author time: it bounds
 * which batch may settle a fact, and orders what no batch has settled yet.
 *
 * The members sign the digest of the batch's header (`SequenceHeader`), which holds the ids by the root
 * of their list: at most 261 bytes and the signatures prove a batch to someone who holds none of its
 * facts, and a path of at most 12 steps that one id is in it. Where the policy says so
 * (`SequencePolicy.stateBefore`) the header also names the application's state before the batch and the
 * authority's, so the same signatures prove both.
 */
import { AUTHORITY_DOMAIN, bytesToHex, concatBytes, hexToBytes, sha256Sync, utf8, NO_STEP, type StepName } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'
import { check as checkTree, Tree, WitnessError } from '@chronolog/state-tree'
import { ByteReader, ByteWriter } from './finality-call.js'
import {
  DEFAULT_MAX_LEAD_MS,
  DEFAULT_SEQUENCE_TIMING,
  MAX_BATCH_FACTS,
  MAX_CERTIFICATE_BYTES,
  MAX_SEQUENCE_MEMBERS,
  SEQUENCE_KINDS,
  bftPolicy,
  crashQuorumPolicy,
  isSequencePolicy,
  isStateFormat,
  maxLeadOf,
  sequenceMembers,
  sequencePolicyProblem,
  sequenceQuorum,
  sequencerPolicy,
  type SequenceKind,
  type SequenceMember,
  type SequencePolicy,
  type SequencePolicyOptions,
} from './sequence-policies.js'
export {
  DEFAULT_MAX_LEAD_MS,
  DEFAULT_SEQUENCE_TIMING,
  MAX_BATCH_FACTS,
  MAX_CERTIFICATE_BYTES,
  MAX_SEQUENCE_MEMBERS,
  SEQUENCE_KINDS,
  bftPolicy,
  crashQuorumPolicy,
  isSequencePolicy,
  isStateFormat,
  maxLeadOf,
  sequenceMembers,
  sequencePolicyProblem,
  sequenceQuorum,
  sequencerPolicy,
  type SequenceKind,
  type SequenceMember,
  type SequencePolicy,
  type SequencePolicyOptions,
}

const HASH = /^[0-9a-f]{64}$/u

// --- Batches and certificates ---

/** The state a batch starts from, under a policy that asks for it (`SequencePolicy.stateBefore`). */
export interface BatchState {
  /** What the root is (`SequencePolicy.stateBefore`): a reader that does not know the format can prove nothing with it. */
  readonly format: string
  /** The application's own commitment to its state at height `height - 1` (32 bytes, hex): over everything the batches before settled, and nothing this one does. Opaque here. */
  readonly root: string
  /**
   * The number of the group key that hides what this batch writes, so the state after it (docs/STATE_TREE.md §8): 0 in
   * a public domain, at least 1 in a private one, and there never less than in the batch before.
   */
  readonly key: number
  /** The root of the authority's state at `authorityMs` (`authorityRoot`): the same signatures prove a right. */
  readonly authority: string
}

export interface SequenceBatch {
  /** 1 for a chain's first batch, then one more each. */
  readonly height: number
  /** The digest of the batch before it (`sequenceGenesisHead` at height 1). */
  readonly prev: string
  /** The log's last step it was made under (`SequenceBinding.step`). */
  readonly step: StepName
  /** The batch's time: later than that of the batch before it. */
  readonly atMs: number
  /** The authority domain's final cut its facts fold under: every fact it settles is dated at or before it. */
  readonly authorityMs: number
  /** The programs its facts run in, those bound at `authorityMs`: the root of topic → program hash (`programsRoot`). */
  readonly programs: string
  /** Fact ids, in the order they settle. */
  readonly ids: readonly string[]
  /** The state it starts from; the state after it is in the next one. Present exactly when the policy says so. */
  readonly stateBefore?: BatchState
}

/** What a batch's digest covers, and so what its members sign: the batch with its ids by their root. */
export interface SequenceHeader extends Omit<SequenceBatch, 'ids'> {
  /** How many ids the batch orders. */
  readonly count: number
  /** The root of their list (`sequenceIdsRoot`). */
  readonly ids: string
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

const idsTree = (ids: readonly string[]): Tree => Tree.of(ids.map(hexToBytes))

/** What a header names its batch's ids by: the root of the state tree over the list, an id an item of 32 bytes. */
export function sequenceIdsRoot(ids: readonly string[]): string {
  const list = idsTree(ids)
  try { return bytesToHex(list.root) } finally { list.release() }
}

/** Shows which id a batch has as number `index`. */
export function proveBatchId(ids: readonly string[], index: number): Uint8Array {
  const list = idsTree(ids)
  try { return list.prove([index]) } finally { list.release() }
}

/** The id a header has as number `index`, by its proof; null when the proof shows none. */
export function batchIdAt(header: SequenceHeader, index: number, proof: Uint8Array): string | null {
  try {
    const answer = checkTree(hexToBytes(header.ids), [index], proof)
    return answer.found === 'value' && answer.value instanceof Uint8Array && answer.value.length === 32 ? bytesToHex(answer.value) : null
  } catch (error) {
    if (error instanceof WitnessError) return null
    throw error
  }
}

export function sequenceHeader({ ids, ...batch }: SequenceBatch): SequenceHeader {
  return { ...batch, count: ids.length, ids: sequenceIdsRoot(ids) }
}

/** Whether `ids` are the ones `header` commits to, in their order. */
export function headerNamesIds(header: SequenceHeader, ids: readonly string[]): boolean {
  return ids.length === header.count && sequenceIdsRoot(ids) === header.ids
}

/** A state format as 32 bytes: its characters, then zeros. */
export function encodeStateFormat(format: string): Uint8Array {
  const out = new Uint8Array(32)
  out.set(utf8(format))
  return out
}

/** A header's one encoding (little-endian): 161 bytes, or 261 with a state. */
export function encodeSequenceHeader(h: SequenceHeader): Uint8Array {
  const w = new ByteWriter().u64(h.height).id(h.prev).u32(h.step.number).id(h.step.hash).time(h.atMs).time(h.authorityMs).id(h.programs).u32(h.count).id(h.ids), s = h.stateBefore
  return (s === undefined ? w.u8(0) : w.u8(1).raw(encodeStateFormat(s.format)).id(s.root).u32(s.key).id(s.authority)).done()
}

/** A batch's digest, from its header alone. What a certificate's proof signs, and the next batch's `prev`. */
export function sequenceHeaderDigest(logId: string, domain: string, header: SequenceHeader): string {
  return bytesToHex(sha256Sync(concatBytes(utf8('chronolog/sequence-header/v2'), hexToBytes(sequenceId(logId, domain)), encodeSequenceHeader(header))))
}

export function sequenceBatchDigest(logId: string, domain: string, batch: SequenceBatch): string {
  return sequenceHeaderDigest(logId, domain, sequenceHeader(batch))
}

/** A certificate as the verifier takes it (evidence bytes). */
export function encodeCertificateEvidence(c: SequenceCertificate): Uint8Array {
  const w = new ByteWriter().raw(encodeSequenceHeader(sequenceHeader(c.batch)))
  for (const id of c.batch.ids) w.id(id)
  return w.bytes(c.proof).done()
}

/** A certificate as the verifier takes it to check it alone: the header and the proof. */
export function encodeHeaderEvidence(header: SequenceHeader, proof: Uint8Array): Uint8Array {
  return new ByteWriter().raw(encodeSequenceHeader(header)).bytes(proof).done()
}

const isHash = (v: unknown): v is string => typeof v === 'string' && HASH.test(v)
const isU32 = (v: unknown): boolean => Number.isInteger(v) && (v as number) >= 0 && (v as number) < 2 ** 32

/** What a batch and its header both state, malformed; or null. */
function placeProblem(b: Omit<SequenceBatch, 'ids'>): string | null {
  if (!Number.isSafeInteger(b.height) || b.height < 1) return 'height'
  if (!isHash(b.prev)) return 'prev'
  for (const t of [b.atMs, b.authorityMs]) if (!Number.isSafeInteger(t) || t < 0 || t >= 1e15) return 'time'
  const step = b.step as StepName | null | undefined
  if (step === null || typeof step !== 'object' || Object.keys(step).length !== 2 || !isU32(step.number) || !isHash(step.hash) || (step.number === 0) !== (step.hash === NO_STEP.hash)) return 'step'
  if (!isHash(b.programs)) return 'programs'
  if (b.stateBefore !== undefined) {
    const s = b.stateBefore as BatchState | null
    if (s === null || typeof s !== 'object' || Object.keys(s).length !== 4 || !isStateFormat(s.format) || !isHash(s.root) || !isU32(s.key) || !isHash(s.authority)) return 'stateBefore'
  }
  return null
}

/** Why `h` is not a well-formed header, or null. */
export function sequenceHeaderProblem(h: unknown): string | null {
  if (h === null || typeof h !== 'object') return 'header'
  const header = h as SequenceHeader
  const problem = placeProblem(header)
  if (problem !== null) return problem
  if (!Number.isSafeInteger(header.count) || header.count < 0 || header.count > MAX_BATCH_FACTS) return 'count'
  return isHash(header.ids) ? null : 'ids'
}

/** Why `c` is not a well-formed certificate, or null (its proof is the verifier's to judge). */
export function certificateProblem(c: unknown): string | null {
  if (c === null || typeof c !== 'object') return 'certificate'
  const { v, logId, domain, batch, proof } = c as SequenceCertificate
  if (v !== 1) return 'version'
  if (typeof logId !== 'string' || !HASH.test(logId)) return 'logId'
  if (typeof domain !== 'string' || domain.length === 0 || domain.length > 256) return 'domain'
  if (batch === null || typeof batch !== 'object') return 'batch'
  const place = placeProblem(batch)
  if (place !== null) return place
  // The rules go by themselves
  if (domain === AUTHORITY_DOMAIN && batch.authorityMs !== batch.atMs) return 'authorityMs'
  if (!Array.isArray(batch.ids) || batch.ids.length > MAX_BATCH_FACTS || !batch.ids.every(id => typeof id === 'string' && HASH.test(id)) || new Set(batch.ids).size !== batch.ids.length) return 'ids'
  if (!(proof instanceof Uint8Array) || proof.length + 32 * batch.ids.length + 320 > MAX_CERTIFICATE_BYTES) return 'proof'
  return null
}

/** A certificate as it is sent: its ids as bytes, so the largest one still fits a message. Its log and domain go beside it. */
export interface PackedCertificate extends Omit<SequenceBatch, 'ids'> {
  /** 32 bytes an id, in order. */
  readonly ids: Uint8Array
  readonly proof: Uint8Array
}

export function packCertificate({ batch, proof }: SequenceCertificate): PackedCertificate {
  return { ...batch, ids: concatBytes(...batch.ids.map(hexToBytes)), proof }
}

/** The certificate a packed one stands for in `domain`; throws when it is malformed. */
export function unpackCertificate(logId: string, domain: string, packed: unknown): SequenceCertificate {
  if (packed === null || typeof packed !== 'object') throw new Error('SEQUENCE_CERTIFICATE_INVALID: packed')
  const { height, prev, step, atMs, authorityMs, programs, ids: bytes, stateBefore, proof } = packed as PackedCertificate
  if (!(bytes instanceof Uint8Array) || bytes.length % 32 !== 0 || bytes.length > 32 * MAX_BATCH_FACTS) throw new Error('SEQUENCE_CERTIFICATE_INVALID: ids')
  const ids = Array.from({ length: bytes.length / 32 }, (_, i) => bytesToHex(bytes.subarray(32 * i, 32 * (i + 1))))
  const certificate: SequenceCertificate = { v: 1, logId, domain, batch: { height, prev, step, atMs, authorityMs, programs, ids, ...(stateBefore !== undefined ? { stateBefore } : {}) }, proof }
  const problem = certificateProblem(certificate)
  if (problem !== null) throw new Error(`SEQUENCE_CERTIFICATE_INVALID: ${problem}`)
  return certificate
}

const KIND_BYTE: Record<SequenceKind, number> = { sequencer: 0, 'bft-qc': 1, 'crash-quorum': 2 }

/** A committee's id under one binding and the log's last step: what its votes name, so none counts anywhere else. */
export function sequenceCommitteeId(logId: string, domain: string, policy: SequencePolicy, step: StepName, epoch: number): string {
  const members = sequenceMembers(policy)
  const w = new ByteWriter().raw(utf8('chronolog/sequence-committee/v1')).u8(KIND_BYTE[policy.kind]).id(sequenceId(logId, domain)).id(step.hash).time(epoch).u32(members.length)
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
  /** The number of the key its last batch with a state wrote under (`BatchState.key`); 0 before the first and in a public domain. */
  readonly stateKey: number
}

export function sequenceGenesis(logId: string, domain: string): SequenceChain {
  return { height: 0, head: sequenceGenesisHead(logId, domain), atMs: Number.NEGATIVE_INFINITY, authorityMs: Number.NEGATIVE_INFINITY, floorMs: Number.NEGATIVE_INFINITY, stateKey: 0 }
}

const writeChain = (w: ByteWriter, c: SequenceChain): ByteWriter => w.u64(c.height).id(c.head).time(c.atMs).time(c.authorityMs).time(c.floorMs).u32(c.stateKey)

export function encodeSequenceState(chain: SequenceChain): Uint8Array {
  return writeChain(new ByteWriter().u8(1), chain).done()
}

/** Whether a batch that names entries goes by rules from too long ago: whoever orders can't go by old rights for as long as they like. */
export const rulesTooOld = ({ atMs, authorityMs }: Pick<SequenceBatch, 'atMs' | 'authorityMs'>, rulesMs: number): boolean => authorityMs < atMs - rulesMs

/** `rulesMs`: how far behind its own time a batch's rules can be (`TopicSettings.rulesMs`). */
export function encodeSequenceContext(logId: string, domain: string, policy: SequencePolicy, step: StepName, epoch: number, start: SequenceChain, rulesMs = policy.windowMs): Uint8Array {
  const members = sequenceMembers(policy)
  const form = new ByteWriter().u8(KIND_BYTE[policy.kind]).u8(policy.stateBefore === undefined ? 0 : 1)
  if (policy.stateBefore !== undefined) form.raw(encodeStateFormat(policy.stateBefore))
  const w = writeChain(form.id(sequenceId(logId, domain)).u32(step.number).id(step.hash).time(epoch).time(policy.windowMs).time(rulesMs), start).u32(members.length)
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
  const chain: SequenceChain = { height: readU64(r), head: r.id(), atMs: r.time(), authorityMs: r.time(), floorMs: r.time(), stateKey: r.u32() }
  const ids = (): string[] => Array.from({ length: r.count(32) }, () => r.id())
  const order = ids(), refused = ids()
  r.done()
  // The state is the chain, so the answer states it once more: both must agree
  if (bytesToHex(state) !== bytesToHex(encodeSequenceState(chain))) throw new Error('FINALITY_OUTPUT_INVALID: state')
  return { decision: { chain, order, refused } }
}
