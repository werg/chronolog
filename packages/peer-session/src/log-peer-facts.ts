/**
 * The peer fabric's fact protocol: what two members of a page log exchange over a link's reliable
 * `facts` lane (`log-peer-mesh.ts` runs one per link).
 *
 * On open, for each domain both sides may read (the authority domain included), the two reconcile
 * two sets with Negentropy: the entries each holds and the votes each holds, both keyed by date and copy
 * (docs/ENTRY_FORMAT.md). Negentropy finds the exact difference in
 * O(difference · log n) rounds whatever the holdings look like. Each side then sends what the other
 * lacks (`entries`, `votes`) and asks for what it lacks (`want`).
 *
 * After that, each side pushes new facts and votes as they arrive (its own, and what other links
 * gave it), at most once per link and item. A member who keys a
 * group hands the peer the lockboxes it sealed to it (`lockboxes`), so a member a link admitted
 * reads at once, with no service request.
 *
 * Program bodies (docs/SOVEREIGN_DOMAINS.md §4): a member asks a peer for a body a registry entry
 * names by ref (`body-want`); the peer answers with its bytes in chunks (`body`) or that it has none
 * (`body-none`). A peer serves only bodies its log's registry names and it holds itself (never one
 * it would fetch), within a byte budget per link; the asker checks the bytes against the ref before
 * anything uses them, and a wrong body is a violation.
 *
 * Checkpoints (docs/FINALITY.md, "Checkpoints from peers"): a device that holds nothing of a domain
 * asks a linked peer for the checkpoint it offers (`ckpt-want`); the peer answers with the claim, the
 * signers' votes for its root and where its bundle is (`ckpt`), then every content node the bundle's parts reach, in
 * slices (`ckpt-nodes`: a private domain's bundle as the ciphertext the service holds), or that it
 * offers none (`ckpt-none`). The asker stores each node only if it hashes to its name, reads the
 * bundle from its own store and installs it through the same checks as one from the service
 * (`LogSession.installCheckpoints`): votes for its root by enough of
 * those who sign the log's states, and the bundle hashing to it. A peer
 * is asked only for a domain both may read, and serves only a checkpoint it installed or published.
 *
 * Entries of a public domain can come with cached nodes they declare and immediate children. The receiver checks the
 * entry, reachability and node hashes before folding. Sealed ones never carry these attachments.
 *
 * Content nodes (docs/PERFORMANCE.md, "Shared content"): a device that misses a public content
 * node at the host (the host is down, or sent bytes that do not hash to the node's name) asks its
 * linked peers (`node-want`, at most `PEER_NODE_WANT_HASHES` hashes). A peer answers with the nodes
 * it holds in its own store (`nodes`) and names the rest (`node-none`), within the same byte budget
 * per link as bodies; it never fetches a node to serve it. The asker takes a node only if it asked
 * for it and it hashes to its name: any other answer is a violation, and the link closes.
 *
 * New entries and votes go out over all links as they come. Whoever had them all by another link says so (`enough`), and from then on
 * is only told which there are (`have`), until it asks for one that no other link brought. A device gives its own to every link in full.
 *
 * Nothing from a peer is trusted: entries need their author's signature, those of private domains travel
 * only sealed and are opened with the group's key, votes need their
 * voter's signature and chain. A member sends a domain only to a peer the log lets read it (a
 * private domain only to holders of its key group), or that votes on it: a voter without the key lists the sealed copies. Finality comes from the votes of the
 * domain's signers (docs/FINALITY.md), wherever they travel.
 *
 * Wire: each message is CBOR binary (`encodeKernelCbor`), `{ t, ... }`, at most `PEER_FACT_MAX_MESSAGE_BYTES`.
 * An entry or a certificate too large for that goes in parts (`part`). It names no version: a link opens only between two devices of one `CHRONOLOG_PROTOCOL` (`log-link.ts`).
 *
 * Keys: an entry names its signers by their ids. Their whole keys go beside the first of their entries a link carries
 * (`keys`), votes like all others, and are asked for where they are missing (`key-want`).
 */
import { MAX_SIGNERS } from '@chronolog/authority'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { MAX_INTEREST_TOPICS, MAX_INTEREST_TOPIC_CHARS, peerInterestsMatch } from './log-topic-affinity.js'
import { RESULT_BYTES, RESULT_COUNT, type ResultNode } from './log-result-nodes.js'
import { bytesToHex, isPrincipalId, type PrincipalId } from '@chronolog/canonical'
import { domainLabel } from './domain-records.js'
import { MAX_KEYS_ASKED, idOfKey, type WholeKey, wholeKeys } from './log-keys.js'
import { decodeKernelCbor, encodeKernelCbor, decodeAnyEntry } from '@chronolog/kernel'
import { NegentropyReconciler, type NegentropyMessage } from '@chronolog/kernel/negentropy'
import { hashCasNode, type PeerFrameLane } from '@chronolog/records'
import { programRef } from './program-bodies.js'
import { outerEntry } from './entry-log.js'
import type { ConfirmStatus, ConfirmVote, PairHalf, TagLink } from './log-session-tags.js'
import type { LogSession, OperationHint, PeerEarlier } from './log-session.js'
import { LOG_BATCH_BYTES } from './log-session-wire-limits.js'
import { reportFault } from './report-fault.js'
import { packCertificate, sequenceBatchDigest, unpackCertificate, type PackedCertificate, type SequenceCertificate } from './settled-sequence.js'
import type { GroupLockbox } from './log-session-identity.js'
import { NAMED_PARTS } from './log-session-checkpoint-format.js'
import type { LogCheckpoint, TransferredCasNode } from './log-session-types.js'

/** Largest message on the lane (below the framed lane's 1 MiB + 64 KiB frame bound). */
export const PEER_FACT_MAX_MESSAGE_BYTES = 1_048_576
/** The most that travels in parts: one entry as large as there can be (`LOG_BATCH_BYTES`) with its signers' keys, or one certificate. */
const MAX_WHOLE_BYTES = 2 * LOG_BATCH_BYTES
/** Batch bounds for one `entries` / `votes` message. */
const BATCH_ITEMS = 256
const BATCH_BYTES = 512 * 1024
const MAX_WANT_IDS = 4096
const MAX_PRESENCE_FRAMES = 512
const MAX_DOMAIN_CHARS = 128
/** Rounds one reconciliation runs at most; the next link open continues past it. */
const MAX_ROUNDS = 64
const FACT_ID = /^[0-9a-f]{64}$/u
/** How long a device gathers names of what it has before it tells them, how long whoever lacks one waits for another link to bring it, and how often it looks. */
const HAVES_MS = 40, HAVE_WAIT_MS = 250, HAVE_TRIES = 8
const BODY_REF = /^cas:sha256-[0-9a-f]{64}$/u
/** Largest program body a link carries (a pinned verifier or interpreter; the sequence verifier is ~1.5 MB). */
export const PEER_BODY_MAX_BYTES = 16 << 20
/** Bytes of a body per `body` message (base64 on the wire stays below the message bound). */
export const PEER_BODY_CHUNK_BYTES = 512 * 1024
/** Body bytes a link serves its peer per `PEER_BODY_WINDOW_MS`; past it the peer is told `body-none`. */
export const PEER_BODY_BUDGET_BYTES = 64 << 20
export const PEER_BODY_WINDOW_MS = 60_000
/** Bodies a link asks its peer for at once. */
const MAX_BODY_REQUESTS = 4
/** How long a link waits for a body before taking the peer's silence as `body-none`. */
export const PEER_BODY_TIMEOUT_MS = 10_000
/** Most content nodes one `node-want` asks for. */
export const PEER_NODE_WANT_HASHES = 64
/** Most bytes of one content node over a link (a 64 KiB chunk compressed or not, with its links). */
export const PEER_NODE_MAX_BYTES = 512 << 10
/** Most node asks of a link in flight at once; excess callers queue cleanly for a slot. */
const MAX_NODE_REQUESTS = 32
const NODE_HASH = /^[0-9a-f]{64}$/u

/** Most content bytes of one checkpoint a link carries (the bundle decoder's own bound). */
export const PEER_CHECKPOINT_MAX_BYTES = 128 << 20
/** Checkpoint bytes a link serves its peer per `PEER_BODY_WINDOW_MS`; past it the peer is told `ckpt-none`. */
export const PEER_CHECKPOINT_BUDGET_BYTES = 128 << 20
/** How long an asker waits for the next message of a checkpoint before taking the peer's silence as `ckpt-none`. */
export const PEER_CHECKPOINT_IDLE_MS = 10_000
/** Most content nodes and bundle parts of one checkpoint. */
const MAX_CHECKPOINT_NODES = 1 << 18
const MAX_CHECKPOINT_PARTS = 1024
/** Bytes of node slices per `ckpt-nodes` message. */
const CHECKPOINT_SLICE_BYTES = 512 * 1024

/** A slice of one content node of a checkpoint bundle: `bytes` from offset `at` of its `total`. */
export interface CheckpointNodeSlice {
  readonly hash: string
  readonly at: number
  readonly total: number
  readonly bytes: Uint8Array
}

/** `f`: entries; `v`: the votes on the domain. */
type ItemSet = 'f' | 'v'
const ITEM_SETS: readonly unknown[] = ['f', 'v'] satisfies ItemSet[]
/**
 * Two devices that wrote on a log for long hold the same past: they compare what is dated after `from`, which leaves out what neither can lack or one cannot
 * give (`LogSession.peerSpan`). The one that starts knows only its own side, so the other may say another `from` (`again`), and that one counts.
 */
interface PeerSpan { readonly from: number; readonly need: number; readonly reach: number; readonly again?: true }
const MAX_HINT_BYTES = 16 * 1024
/** Most domains a `seats` message names, and the length of a name. */
const MAX_SEATS = 256
const MAX_SEAT_CHARS = 128
export type PeerFactMessage =
  /** The next `bytes` of a message too large to go in one, of `total` in all. Its parts follow each other with nothing between. */
  | { readonly t: 'part'; readonly total: number; readonly bytes: Uint8Array }
  | { readonly t: 'hint'; readonly d: string; readonly request: string; readonly commands: OperationHint['commands']; readonly expects: OperationHint['expects'] }
  /** Advertised topic affinity filter (`'*'` for all topics, or the peer's active topic set). */
  | { readonly t: 'interests'; readonly topics: readonly string[] | '*' }
  /** A Negentropy round; `m: null` ends the reconciliation (the sender found nothing more to compare). The first one says what is compared (`PeerSpan`). */
  | { readonly t: 'neg'; readonly d: string; readonly s: ItemSet; readonly m: NegentropyMessage | null; readonly round: number; readonly span?: PeerSpan }
  | { readonly t: 'want'; readonly d: string; readonly s: ItemSet; readonly ids: readonly string[] }
  /** The sender has these, new, and doesn't send them: the receiver said it gets those of `d` from elsewhere first (`enough`). */
  | { readonly t: 'have'; readonly d: string; readonly s: ItemSet; readonly ids: readonly string[] }
  /** What the sender got live over this link had come over another one: from now on it is told what is new in `d` (`have`), until it asks for something. */
  | { readonly t: 'enough'; readonly d: string }
  /** Entries of `d` as they were signed, and sealed in a private domain. `keys`: whole keys of signers the link has not carried yet. */
  | { readonly t: 'entries'; readonly d: string; readonly entries: readonly Uint8Array[]; readonly live?: true; readonly keys?: readonly WholeKey[]; readonly results?: readonly ResultNode[] }
  /** Votes on `d`, each an entry as it was signed and sealed (docs/ENTRY_FORMAT.md). */
  | { readonly t: 'votes'; readonly d: string; readonly votes: readonly Uint8Array[]; readonly live?: true; readonly keys?: readonly WholeKey[] }
  /** How far the sender's certificates of `d` reach (docs/SOVEREIGN_DOMAINS.md §3): it wants those after. */
  | { readonly t: 'sequence'; readonly d: string; readonly height: number; readonly head: string }
  /** Certificates of `d`, by height; `more`: the sender holds others, for the asker to ask again. */
  | { readonly t: 'certificates'; readonly d: string; readonly certificates: readonly PackedCertificate[]; readonly more: boolean }
  /** The domains whose committee frames the sender takes, all of them each time. Unsigned: a frame proves its member itself, and says nothing a reader of the domain may not know. */
  | { readonly t: 'seats'; readonly domains: readonly string[] }
  /** A frame of `d`'s committee driver, opaque here. */
  | { readonly t: 'committee'; readonly d: string; readonly frame: Uint8Array }
  /** A vote on `d` with tags for some of its voters in place of a signature (`TaggedVote`). */
  | { readonly t: 'tagged'; readonly d: string; readonly entry: Uint8Array; readonly tags: Uint8Array }
  /** The last vote on `d` of `from` that only tags show, for `to` (`LastVote`). */
  | { readonly t: 'here'; readonly from: number; readonly said: Uint8Array }
  | { readonly t: 'last'; readonly d: string; readonly from: PrincipalId; readonly to: PrincipalId; readonly last: { readonly copy: Uint8Array; readonly tag: Uint8Array } | null; readonly waits: boolean }
  /** Cheap non-voter confirmation ask or tagged voter reply (`ConfirmVote`). */
  | { readonly t: 'confirm'; readonly d: string; readonly from: PrincipalId; readonly to: PrincipalId; readonly fact: Uint8Array; readonly reply: ConfirmVote['reply'] }
  /** Half of the key that two voters tag their votes with, on its way from one to the other (`PairHalf`). */
  | ({ readonly t: 'pair' } & PairHalf)
  | { readonly t: 'presence'; readonly frames: readonly Uint8Array[] }
  /** The sender waits until `through` is closed: who votes on `d` votes soon (`LogSession.heardAsk`). */
  | { readonly t: 'ask'; readonly d: string; readonly through: number }
  /** When this entry of the receiver reached the sender, who votes on `d`, by the sender's clock: said where its date is another (`LogSession.noteVoterClock`). */
  | { readonly t: 'clock'; readonly d: string; readonly copy: string; readonly at: number }
  /** Ask for the keys of these ids. */
  | { readonly t: 'key-want'; readonly ids: readonly PrincipalId[] }
  /** The keys asked for that the sender has. */
  | { readonly t: 'keys'; readonly keys: readonly WholeKey[] }
  /** Ask for public content nodes by hash. */
  | { readonly t: 'node-want'; readonly hashes: readonly string[] }
  /** Content nodes asked for, as their stored encodings. */
  | { readonly t: 'nodes'; readonly nodes: readonly { readonly hash: string; readonly bytes: Uint8Array }[] }
  /** Asked-for nodes the peer does not give (it holds none, or its budget is spent). */
  | { readonly t: 'node-none'; readonly hashes: readonly string[] }
  /** Ask for the program body `ref` names. */
  | { readonly t: 'body-want'; readonly ref: string }
  /** `bytes` of body `ref` from offset `at`, of `total` bytes in all. */
  | { readonly t: 'body'; readonly ref: string; readonly at: number; readonly total: number; readonly bytes: Uint8Array }
  /** The peer has no body `ref` to give (it holds none, the registry names none, or its budget is spent). */
  | { readonly t: 'body-none'; readonly ref: string }
  /** Group keys sealed to the receiving member (opened and checked against the log there). */
  | { readonly t: 'lockboxes'; readonly lockboxes: readonly GroupLockbox[] }
  /** Ask for the checkpoint the peer offers of domain `d`. */
  | { readonly t: 'ckpt-want'; readonly d: string }
  /** The checkpoint of `d`: its votes and bundle location, then `count` content nodes in `ckpt-nodes` messages. */
  | { readonly t: 'ckpt'; readonly d: string; readonly cp: LogCheckpoint; readonly count: number; readonly keys?: readonly WholeKey[] }
  | { readonly t: 'ckpt-nodes'; readonly d: string; readonly nodes: readonly CheckpointNodeSlice[] }
  /** The peer offers no checkpoint of `d` (none held, the domain is not one the asker may read, or the budget is spent). */
  | { readonly t: 'ckpt-none'; readonly d: string }

/** Thrown for a message that breaks the protocol: the link is closed. */
export class PeerFactProtocolError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'PeerFactProtocolError' }
}

function fail(code: string): never { throw new PeerFactProtocolError(code) }

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/** Decode and shape-check one message (content is checked again on ingest). */
export function decodePeerFactMessage(bytes: Uint8Array, maxBytes = PEER_FACT_MAX_MESSAGE_BYTES): PeerFactMessage {
  if (bytes.byteLength > maxBytes) fail('PEER_FACT_MESSAGE_TOO_LARGE')
  let value: unknown
  try { value = decodeKernelCbor(bytes, { maxBytes, maxBlobBytes: maxBytes }) } catch { fail('PEER_FACT_MESSAGE_MALFORMED') }
  if (!isRecord(value) || typeof value.t !== 'string') fail('PEER_FACT_MESSAGE_MALFORMED')
  const domain = (): string => {
    if (typeof value.d !== 'string' || value.d.length === 0 || value.d.length > MAX_DOMAIN_CHARS) fail('PEER_FACT_DOMAIN_INVALID')
    return value.d
  }
  const list = (key: string, max: number): unknown[] => {
    const items = value[key]
    if (!Array.isArray(items) || items.length > max) fail('PEER_FACT_LIST_INVALID')
    return items
  }
  const live = (): { readonly live?: true } => (value.live === true ? { live: true } : {})
  const beside = (): { readonly keys?: readonly WholeKey[] } => {
    const keys = value.keys === undefined ? [] : list('keys', MAX_KEYS_ASKED)
    if (!keys.every(k => idOfKey(k) !== null)) fail('PEER_FACT_KEY_INVALID')
    return keys.length === 0 ? {} : { keys: keys as unknown as WholeKey[] }
  }
  switch (value.t) {
    case 'neg': {
      const d = domain()
      if (!ITEM_SETS.includes(value.s) || !(value.m === null || isRecord(value.m)) || !Number.isSafeInteger(value.round) || (value.round as number) < 0) fail('PEER_FACT_NEG_INVALID')
      const { span } = value, time = (t: unknown): boolean => Number.isSafeInteger(t) && (t as number) >= -1
      if (value.round === 0 && value.m !== null ? !isRecord(span) || !time(span.from) || !time(span.need) || !time(span.reach) : span !== undefined) fail('PEER_FACT_NEG_INVALID')
      return { t: 'neg', d, s: value.s as ItemSet, m: value.m as unknown as NegentropyMessage | null, round: value.round as number, ...(span !== undefined ? { span: span as unknown as PeerSpan } : {}) }
    }
    case 'enough': return { t: 'enough', d: domain() }
    case 'have':
    case 'want': {
      const d = domain()
      if (!ITEM_SETS.includes(value.s)) fail('PEER_FACT_WANT_INVALID')
      const ids = list('ids', MAX_WANT_IDS)
      if (!ids.every(id => typeof id === 'string' && FACT_ID.test(id))) fail('PEER_FACT_WANT_INVALID')
      return { t: value.t, d, s: value.s as ItemSet, ids: ids as string[] }
    }
    case 'votes': {
      const d = domain(), votes = list('votes', BATCH_ITEMS)
      if (!votes.every(v => v instanceof Uint8Array)) fail('PEER_FACT_VOTE_INVALID')
      return { t: 'votes', d, votes, ...live(), ...beside() }
    }
    case 'sequence': {
      const d = domain()
      if (!Number.isSafeInteger(value.height) || (value.height as number) < 0 || typeof value.head !== 'string' || !FACT_ID.test(value.head)) fail('PEER_FACT_SEQUENCE_INVALID')
      return { t: 'sequence', d, height: value.height as number, head: value.head }
    }
    case 'certificates': {
      const d = domain()
      const certificates = list('certificates', BATCH_ITEMS)
      if (!certificates.every(isRecord) || typeof value.more !== 'boolean') fail('PEER_FACT_SEQUENCE_INVALID')
      return { t: 'certificates', d, certificates: certificates as unknown as PackedCertificate[], more: value.more }
    }
    case 'committee': {
      const d = domain()
      if (!(value.frame instanceof Uint8Array)) fail('PEER_FACT_SEQUENCE_INVALID')
      return { t: 'committee', d, frame: value.frame }
    }
    case 'tagged': {
      const d = domain(), { entry, tags } = value
      if (!(entry instanceof Uint8Array) || !(tags instanceof Uint8Array)) fail('PEER_FACT_TAGGED_INVALID')
      return { t: 'tagged', d, entry, tags }
    }
    case 'pair': {
      const { from, to, box, confirms, waits } = value
      if (!isPrincipalId(from) || !isPrincipalId(to) || !(box instanceof Uint8Array) || !(confirms === null || confirms instanceof Uint8Array) || typeof waits !== 'boolean') fail('PEER_FACT_PAIR_INVALID')
      return { t: 'pair', from, to, box, confirms, waits }
    }
    case 'here': {
      const { from, said } = value
      if (!Number.isSafeInteger(from) || !(said instanceof Uint8Array)) fail('PEER_FACT_HERE_INVALID')
      return { t: 'here', from: from as number, said }
    }
    case 'last': {
      const d = domain(), { from, to, last, waits } = value
      if (!isPrincipalId(from) || !isPrincipalId(to) || typeof waits !== 'boolean' || !(last === null || (isRecord(last) && last.copy instanceof Uint8Array && last.copy.length === 32 && last.tag instanceof Uint8Array))) fail('PEER_FACT_LAST_INVALID')
      return { t: 'last', d, from, to, last: last as { readonly copy: Uint8Array; readonly tag: Uint8Array } | null, waits }
    }
    case 'confirm': {
      const d = domain(), { from, to, fact, reply } = value
      const okReply = reply === null || (isRecord(reply) && (reply.status === 'accepted' || reply.status === 'final' || reply.status === 'refused') && reply.tag instanceof Uint8Array)
      if (!isPrincipalId(from) || !isPrincipalId(to) || !(fact instanceof Uint8Array) || fact.length !== 32 || !okReply) fail('PEER_FACT_LAST_INVALID')
      return { t: 'confirm', d, from, to, fact, reply: reply as { readonly status: ConfirmStatus; readonly tag: Uint8Array } | null }
    }
    case 'seats': {
      const domains = list('domains', MAX_SEATS)
      if (!domains.every(d => typeof d === 'string' && d.length > 0 && d.length <= MAX_SEAT_CHARS)) fail('PEER_FACT_SEQUENCE_INVALID')
      return { t: 'seats', domains: domains as string[] }
    }
    case 'hint': {
      const d = domain()
      const commands = list('commands', 16)
      const expects = list('expects', 64)
      if (bytes.length > MAX_HINT_BYTES || typeof value.request !== 'string' || value.request.length === 0 || value.request.length > 128 ||
        !commands.length || !commands.every(c => isRecord(c) && typeof c.topic === 'string' && typeof c.command === 'string') ||
        !expects.every(e => isRecord(e) && typeof e.topic === 'string' && (e.entry === null || (typeof e.entry === 'string' && NODE_HASH.test(e.entry))))) fail('PEER_HINT_INVALID')
      return { t: 'hint', d, request: value.request, commands: commands as OperationHint['commands'], expects: expects as unknown as OperationHint['expects'] }
    }
    case 'interests': {
      if (value.topics === '*') return { t: 'interests', topics: '*' }
      const topics = list('topics', MAX_INTEREST_TOPICS)
      if (!topics.every(t => typeof t === 'string' && t.length > 0 && t.length <= MAX_INTEREST_TOPIC_CHARS)) fail('PEER_FACT_INTERESTS_INVALID')
      return { t: 'interests', topics: topics as string[] }
    }
    case 'entries': {
      const d = domain(), entries = list('entries', BATCH_ITEMS)
      if (!entries.every(e => e instanceof Uint8Array)) fail('PEER_FACT_FACT_INVALID')
      const results = value.results === undefined ? [] : list('results', RESULT_COUNT)
      let left = RESULT_BYTES
      for (const n of results) {
        if (!isRecord(n) || typeof n.hash !== 'string' || !NODE_HASH.test(n.hash) ||
          !(n.bytes instanceof Uint8Array) || (left -= n.bytes.length) < 0) fail('PEER_FACT_NODE_INVALID')
      }
      return { t: 'entries', d, entries, ...live(), ...beside(), ...(results.length ? { results: results as ResultNode[] } : {}) }
    }
    case 'ask': {
      const d = domain(), { through } = value
      if (!Number.isSafeInteger(through) || (through as number) < 0) fail('PEER_FACT_ASK_INVALID')
      return { t: 'ask', d, through: through as number }
    }
    case 'clock': {
      const d = domain(), { copy, at } = value
      if (typeof copy !== 'string' || !FACT_ID.test(copy)) fail('PEER_FACT_CLOCK_INVALID')
      if (!Number.isSafeInteger(at) || (at as number) < 0) fail('PEER_FACT_CLOCK_INVALID')
      return { t: 'clock', d, copy, at: at as number }
    }
    case 'presence': {
      const frames = list('frames', MAX_PRESENCE_FRAMES)
      if (!frames.every(f => f instanceof Uint8Array)) fail('PEER_FACT_PRESENCE_INVALID')
      return { t: 'presence', frames }
    }
    case 'key-want': {
      const ids = list('ids', MAX_KEYS_ASKED)
      if (!ids.every(isPrincipalId)) fail('PEER_FACT_KEY_INVALID')
      return { t: 'key-want', ids }
    }
    case 'keys': {
      const keys = list('keys', MAX_KEYS_ASKED)
      if (!keys.every(k => idOfKey(k) !== null)) fail('PEER_FACT_KEY_INVALID')
      return { t: 'keys', keys: keys as unknown as WholeKey[] }
    }
    case 'node-want':
    case 'node-none': {
      const hashes = list('hashes', PEER_NODE_WANT_HASHES)
      if (hashes.length === 0 || !hashes.every(h => typeof h === 'string' && NODE_HASH.test(h))) fail('PEER_FACT_NODE_INVALID')
      return { t: value.t, hashes: hashes as string[] }
    }
    case 'nodes': {
      const nodes = list('nodes', PEER_NODE_WANT_HASHES)
      if (nodes.length === 0 || !nodes.every(n => isRecord(n) && typeof n.hash === 'string' && NODE_HASH.test(n.hash) &&
          n.bytes instanceof Uint8Array && n.bytes.byteLength > 0 && n.bytes.byteLength <= PEER_NODE_MAX_BYTES)) fail('PEER_FACT_NODE_INVALID')
      return { t: 'nodes', nodes: nodes as unknown as { hash: string; bytes: Uint8Array }[] }
    }
    case 'part': {
      const { total, bytes: part } = value
      if (!(part instanceof Uint8Array) || part.byteLength === 0 || !Number.isSafeInteger(total) || (total as number) > MAX_WHOLE_BYTES) fail('PEER_FACT_PART_INVALID')
      return { t: 'part', total: total as number, bytes: part }
    }
    case 'body-want':
    case 'body-none':
      if (typeof value.ref !== 'string' || !BODY_REF.test(value.ref)) fail('PEER_FACT_BODY_INVALID')
      return { t: value.t, ref: value.ref }
    case 'body': {
      const { ref, at, total, bytes } = value
      if (typeof ref !== 'string' || !BODY_REF.test(ref) || !(bytes instanceof Uint8Array) || !Number.isSafeInteger(at) || !Number.isSafeInteger(total)) fail('PEER_FACT_BODY_INVALID')
      const a = at as number, n = total as number
      if (n < 1 || n > PEER_BODY_MAX_BYTES || bytes.byteLength < 1 || bytes.byteLength > PEER_BODY_CHUNK_BYTES || a < 0 || a + bytes.byteLength > n) fail('PEER_FACT_BODY_INVALID')
      return { t: 'body', ref, at: a, total: n, bytes }
    }
    case 'lockboxes': {
      const lockboxes = list('lockboxes', BATCH_ITEMS)
      if (!lockboxes.every(lb => isRecord(lb) && lb.encapsulatedKey instanceof Uint8Array && lb.ciphertext instanceof Uint8Array)) fail('PEER_FACT_LOCKBOX_INVALID')
      return { t: 'lockboxes', lockboxes: lockboxes as unknown as GroupLockbox[] }
    }
    case 'ckpt-want':
    case 'ckpt-none':
      return { t: value.t, d: domain() }
    case 'ckpt': {
      const d = domain()
      const { cp, count } = value
      if (!Number.isSafeInteger(count) || (count as number) < 1 || (count as number) > MAX_CHECKPOINT_NODES || !isLogCheckpoint(cp)) fail('PEER_FACT_CHECKPOINT_INVALID')
      return { t: 'ckpt', d, cp, count: count as number, ...beside() }
    }
    case 'ckpt-nodes': {
      const d = domain()
      const nodes = list('nodes', BATCH_ITEMS)
      for (const n of nodes) {
        if (!isRecord(n) || typeof n.hash !== 'string' || !FACT_ID.test(n.hash) || !(n.bytes instanceof Uint8Array) || !Number.isSafeInteger(n.at) || !Number.isSafeInteger(n.total)) fail('PEER_FACT_CHECKPOINT_INVALID')
        const at = n.at as number, total = n.total as number
        if (total < 1 || total > PEER_CHECKPOINT_MAX_BYTES || n.bytes.byteLength < 1 || at < 0 || at + n.bytes.byteLength > total) fail('PEER_FACT_CHECKPOINT_INVALID')
      }
      return { t: 'ckpt-nodes', d, nodes: nodes as unknown as CheckpointNodeSlice[] }
    }
    default:
      return fail('PEER_FACT_MESSAGE_UNKNOWN')
  }
}

/** The shape of a checkpoint a peer sent (its content is checked on install). */
function isLogCheckpoint(cp: unknown): cp is LogCheckpoint {
  if (!isRecord(cp) || !Array.isArray(cp.votes) || cp.votes.length === 0 || cp.votes.length > MAX_SIGNERS || !cp.votes.every(isRecord) || !isRecord(cp.bundle) || !Number.isSafeInteger(cp.throughMs) || typeof cp.domain !== 'string') return false
  const { roots, refs, first = [], programs = [] } = cp.bundle
  return [first, programs].every(names => Array.isArray(names) && names.length <= NAMED_PARTS && names.every(name => typeof name === 'string' && FACT_ID.test(name))) && Array.isArray(roots) && Array.isArray(refs) && roots.length >= 1 && roots.length <= MAX_CHECKPOINT_PARTS && refs.length === roots.length &&
    roots.every(r => typeof r === 'string' && FACT_ID.test(r))
}

const tooLarge = (bytes: number, most: number): never => fail(`PEER_FACT_MESSAGE_TOO_LARGE:${bytes}>${most}`)

export function encodePeerFactMessage(message: PeerFactMessage): Uint8Array {
  const bytes = encodeKernelCbor(message), most = message.t === 'hint' ? MAX_HINT_BYTES : PEER_FACT_MAX_MESSAGE_BYTES
  if (bytes.byteLength > most) tooLarge(bytes.byteLength, most)
  return bytes
}

/** `message` as it goes over a lane: whole, or in parts where an entry or a certificate makes it too large for one. */
function framesOf(message: PeerFactMessage): Uint8Array[] {
  if (message.t !== 'entries' && message.t !== 'certificates') return [encodePeerFactMessage(message)]
  const whole = encodeKernelCbor(message), total = whole.byteLength
  if (total <= PEER_FACT_MAX_MESSAGE_BYTES) return [whole]
  // Results are a help, and never worth a part
  if (message.t === 'entries' && message.results !== undefined) { const { results: _left, ...rest } = message; return framesOf(rest) }
  if (total > MAX_WHOLE_BYTES) tooLarge(total, MAX_WHOLE_BYTES)
  return Array.from({ length: Math.ceil(total / BATCH_BYTES) }, (_, i) => encodePeerFactMessage({ t: 'part', total, bytes: whole.subarray(i * BATCH_BYTES, (i + 1) * BATCH_BYTES) }))
}

/** Counters of one link's fact traffic. */
export interface PeerFactStats {
  readonly sentMessages: number
  readonly receivedMessages: number
  /** Facts the peer gave this device that were new to it. */
  readonly factsReceived: number
  /** Facts this device sent the peer. */
  readonly factsSent: number
  /** Votes this device sent the peer. */
  readonly votesSent: number
  /** Facts or votes the peer sent that failed validation. */
  readonly rejected: number
  /** Program body bytes this device served the peer, and took from it (checked against their refs). */
  readonly bodyBytesSent: number
  readonly bodyBytesReceived: number
  /** Checkpoint content bytes this device served the peer, and took from it (each node checked against its hash). */
  readonly checkpointBytesSent: number
  readonly checkpointBytesReceived: number
}

export interface PeerFactLinkOptions {
  readonly session: LogSession
  readonly lane: Pick<PeerFrameLane, 'send' | 'frames'>
  /** Whether the peer may be sent this domain: a private one only if it holds the group's key, or votes on what it can't open. */
  readonly peerMayRead: (domain: string) => boolean
  /** Whether whoever is there reads this private domain, and may hear what is in it. */
  readonly peerReads?: (domain: string) => boolean
  /** Whether this device takes the domain: it reads it (a private one: it holds the group's key), or votes on it. */
  readonly selfReads: (domain: string) => boolean
  /** The lower key of the pair starts each reconciliation. */
  readonly initiator: boolean
  readonly signal: AbortSignal
  /** The linked peer, by its key's id, where a handshake named it (`LinkKeyIds`). */
  readonly peer?: PrincipalId
  /** Signed presence frames the peer sent on open. */
  readonly onPresence?: (frames: readonly Uint8Array[]) => void
  /** A protocol violation or invalid fact: the caller closes the link. */
  readonly onViolation?: (error: Error) => void
  /** The clock of the body budget (default `Date.now`). */
  readonly now?: () => number
  /** Body bytes served per window (default `PEER_BODY_BUDGET_BYTES`). */
  readonly bodyBudgetBytes?: number
}

/** A checkpoint being received: its claim, the nodes still to come, and who waits for it. */
interface CheckpointRequest {
  waiting: ((checkpoint: LogCheckpoint | null) => void) | null
  checkpoint: LogCheckpoint | null
  /** Nodes announced, and taken (stored, checked against their hashes). */
  count: number
  taken: number
  bytes: number
  /** The node being received: its slices in order. */
  partial: { hash: string; total: number; received: number; chunks: Uint8Array[] } | null
  /** Restart the idle timer (a message of this checkpoint arrived). */
  alive: () => void
}

/** A node ask: the hashes not answered yet, the nodes taken, and who waits for them. */
interface NodeRequest {
  readonly left: Set<string>
  readonly got: { hash: string; encoded: Uint8Array }[]
  finish: () => void
}

/** A body being received: its chunks in order, and who waits for it. */
interface BodyRequest {
  /**
   * Who waits for it: null once the asker gave up (another source won, or the peer was slow). The
   * peer still owes its answer, which is then taken and dropped (a later ask of the ref waits for it).
   */
  waiting: ((bytes: Uint8Array | null) => void) | null
  chunks: Uint8Array[]
  received: number
  total: number | null
}

/**
 * One link's fact protocol. `start()` reads the lane and begins reconciling; `push()` sends new
 * entries, by copy; `settled()` resolves once no reconciliation or send is outstanding.
 */
export class PeerFactLink {
  readonly #o: PeerFactLinkOptions
  /** What the peer holds as far as this device knows: `f:<copy>`, `v:<copy>`. */
  readonly #peerHas = new Set<string>()
  /** Bounded set of public CAS node hashes already exchanged with this peer (prunes CoW subtrees on `packResults`). */
  readonly #peerHasNodes = new Set<string>()
  readonly #reconcilers = new Map<string, NegentropyReconciler>()
  /** What this device gives from its store alone in the comparison under way. */
  readonly #earlier = new Map<string, PeerEarlier>()
  readonly #stopChecked: () => void
  #sendTail: Promise<void> = Promise.resolve()
  #pending = 0
  readonly #idle = new Set<() => void>()
  #sentMessages = 0
  #receivedMessages = 0
  #factsReceived = 0
  #factsSent = 0
  #votesSent = 0
  #rejected = 0
  #closed = false
  readonly #bodies = new Map<string, BodyRequest>()
  readonly #nodeAsks = new Set<NodeRequest>()
  readonly #queuedNodes = new Set<NodeRequest>()
  /** In-flight `node-want` replies still owed by the peer on the ordered lane, by hash. */
  readonly #owedNodes = new Set<string>()
  #bodyBytesSent = 0
  #bodyBytesReceived = 0
  #checkpointBytesSent = 0
  #checkpointBytesReceived = 0
  /** Body bytes served in the current budget window, and when it started. */
  #budgetUsed = 0
  #budgetSince = Number.NEGATIVE_INFINITY
  readonly #checkpoints = new Map<string, CheckpointRequest>()
  /** Checkpoint bytes served in the current budget window, and when it started. */
  #checkpointBudgetUsed = 0
  #checkpointBudgetSince = Number.NEGATIVE_INFINITY
  /** Remote peer's active topic interests (`'*'` until it narrows them). */
  #peerInterests: ReadonlySet<string> | '*' = '*'
  /** Non-interested facts queued for sparing background trickle per domain. */
  readonly #backgroundQueue = new Map<string, Set<string>>()
  #backgroundTimer: ReturnType<typeof setTimeout> | null = null

  /** Signers whose whole keys this link has brought the peer beside an entry, or that it has anyway. */
  readonly #keysSent = new Set<string>()

  constructor(options: PeerFactLinkOptions) {
    this.#o = options
    // Both ends know who the other is only from a handshake: without one, nothing is assumed
    if (options.peer !== undefined) this.#keysSent.add(options.peer)
    // What this device could not judge without the authority's history was passed over: the peer sends it again
    this.#stopChecked = options.session.onAuthorityHistory(() => this.reconcileShared())
    const stopKeys = options.session.askForKeys(ids => { if (!this.#closed) this.#send({ t: 'key-want', ids }) })
    options.signal.addEventListener('abort', () => { this.#closed = true; this.#stopChecked(); stopKeys(); this.#clearBackground(); this.#endBodies(); this.#wakeIdle() }, { once: true })
  }

  /**
   * Ask the peer for the checkpoint it offers of `domain`: its claim and bundle location once every
   * content node the bundle reaches is in this device's CAS (each checked against its hash), or
   * null at once when the peer offers none, the link closes, one is already being asked for,
   * `signal` aborts, or the peer stays silent `idleMs` between messages. Never throws. The
   * checkpoint itself is not checked here: install it with `LogSession.installCheckpoints`.
   */
  fetchCheckpoint(domain: string, options: { readonly idleMs?: number; readonly timeoutMs?: number; readonly signal?: AbortSignal } = {}): Promise<LogCheckpoint | null> {
    if (this.#closed || options.signal?.aborted === true || this.#checkpoints.has(domain) || this.#o.session.peerDomain(domain) === undefined) return Promise.resolve(null)
    return new Promise<LogCheckpoint | null>(resolve => {
      const idleMs = options.idleMs ?? options.timeoutMs ?? PEER_CHECKPOINT_IDLE_MS
      let timer: ReturnType<typeof setTimeout> | null = null
      const giveUp = () => {
        // The peer may still answer: what it sends then is taken and dropped
        if (request.waiting === finish) request.waiting = null
        finish(null)
      }
      const alive = () => {
        if (timer !== null) clearTimeout(timer)
        timer = setTimeout(giveUp, idleMs)
        ;(timer as { unref?: () => void }).unref?.()
      }
      let done = false
      const finish = (checkpoint: LogCheckpoint | null) => {
        if (done) return
        done = true
        if (timer !== null) clearTimeout(timer)
        options.signal?.removeEventListener('abort', giveUp)
        resolve(checkpoint)
      }
      const request: CheckpointRequest = { waiting: finish, checkpoint: null, count: 0, taken: 0, bytes: 0, partial: null, alive }
      options.signal?.addEventListener('abort', giveUp, { once: true })
      alive()
      this.#checkpoints.set(domain, request)
      this.#send({ t: 'ckpt-want', d: domain })
    })
  }

  get stats(): PeerFactStats {
    return {
      sentMessages: this.#sentMessages, receivedMessages: this.#receivedMessages, factsReceived: this.#factsReceived, factsSent: this.#factsSent, votesSent: this.#votesSent,
      rejected: this.#rejected, bodyBytesSent: this.#bodyBytesSent, bodyBytesReceived: this.#bodyBytesReceived,
      checkpointBytesSent: this.#checkpointBytesSent, checkpointBytesReceived: this.#checkpointBytesReceived,
    }
  }

  /**
   * Ask the peer for the program body `ref` names: its bytes (checked against `ref`), or null at
   * once when the peer has none, the link closes, too many bodies are asked for, `signal` aborts (a
   * body arrived from elsewhere), or the peer stays silent `timeoutMs`. Never throws.
   */
  fetchBody(ref: string, options: { readonly timeoutMs?: number; readonly signal?: AbortSignal } = {}): Promise<Uint8Array | null> {
    const owed = this.#bodies.get(ref)
    if (this.#closed || options.signal?.aborted === true || !BODY_REF.test(ref) || (owed?.waiting ?? null) !== null) return Promise.resolve(null)
    if (owed === undefined && this.#bodies.size >= MAX_BODY_REQUESTS) return Promise.resolve(null)
    return new Promise<Uint8Array | null>(resolve => {
      const request: BodyRequest = owed ?? { waiting: null, chunks: [], received: 0, total: null }
      const giveUp = () => {
        if (request.waiting === finish) request.waiting = null
        finish(null)
      }
      const timer = setTimeout(giveUp, options.timeoutMs ?? PEER_BODY_TIMEOUT_MS)
      ;(timer as { unref?: () => void }).unref?.()
      options.signal?.addEventListener('abort', giveUp, { once: true })
      let done = false
      const finish = (bytes: Uint8Array | null) => {
        if (done) return
        done = true
        clearTimeout(timer)
        options.signal?.removeEventListener('abort', giveUp)
        resolve(bytes)
      }
      request.waiting = finish
      // An answer the peer still owes to an earlier ask serves this one
      if (owed === undefined) {
        this.#bodies.set(ref, request)
        this.#send({ t: 'body-want', ref })
      }
    })
  }

  readsAll(): boolean { return this.#o.session.privateDomains().every(domain => this.#o.peerReads?.(domain) === true) }

  /**
   * Ask the peer for public content nodes: those it gives, each checked against its hash, once it
   * has answered every hash, the link closes, `signal` aborts or it stays silent `timeoutMs`.
   * Queue time counts toward the same timeout as the transfer. Never throws.
   */
  fetchNodes(hashes: readonly string[], options: { readonly timeoutMs?: number; readonly signal?: AbortSignal } = {}): Promise<{ hash: string; encoded: Uint8Array }[]> {
    const wanted = [...new Set(hashes)].filter(h => NODE_HASH.test(h)).slice(0, PEER_NODE_WANT_HASHES)
    if (this.#closed || wanted.length === 0 || options.signal?.aborted === true) return Promise.resolve([])
    return new Promise(resolve => {
      const request: NodeRequest = { left: new Set(wanted), got: [], finish: () => {} }
      const cancel = () => {
        request.finish()
        this.#drainNodeQueue()
      }
      const timer = setTimeout(cancel, options.timeoutMs ?? PEER_BODY_TIMEOUT_MS)
      ;(timer as { unref?: () => void }).unref?.()
      options.signal?.addEventListener('abort', cancel, { once: true })
      request.finish = () => {
        clearTimeout(timer)
        options.signal?.removeEventListener('abort', cancel)
        this.#queuedNodes.delete(request)
        this.#nodeAsks.delete(request)
        resolve(request.got)
      }
      if (!this.#startNodeAsk(request)) this.#queuedNodes.add(request)
    })
  }

  #startNodeAsk(request: NodeRequest): boolean {
    if (this.#nodeAsks.size >= MAX_NODE_REQUESTS) return false
    // A cancelled caller releases its waiter, but the ordered reply can still arrive.
    // Count only new hashes so demand reads can join prefetches even at capacity.
    const fresh = [...request.left].filter(h => !this.#owedNodes.has(h))
    if (this.#owedNodes.size + fresh.length > MAX_NODE_REQUESTS * PEER_NODE_WANT_HASHES) return false
    this.#nodeAsks.add(request)
    if (fresh.length > 0) {
      for (const h of fresh) this.#owedNodes.add(h)
      this.#send({ t: 'node-want', hashes: fresh })
    }
    return true
  }

  #drainNodeQueue(): void {
    if (this.#closed) return
    // A single late batch may free space for many smaller reads.
    for (const request of this.#queuedNodes) {
      if (this.#nodeAsks.size >= MAX_NODE_REQUESTS) break
      if (this.#startNodeAsk(request)) this.#queuedNodes.delete(request)
    }
  }

  #remainingBudget(): number {
    const now = (this.#o.now ?? Date.now)()
    if (now - this.#budgetSince >= PEER_BODY_WINDOW_MS) {
      this.#budgetSince = now
      this.#budgetUsed = 0
    }
    return (this.#o.bodyBudgetBytes ?? PEER_BODY_BUDGET_BYTES) - this.#budgetUsed
  }

  /** Serve the public nodes this device holds, within the link's byte budget; name the rest. */
  async #serveNodes(hashes: readonly string[]): Promise<void> {
    const none: string[] = []
    let batch: { hash: string; bytes: Uint8Array }[] = []
    let bytes = 0
    const loaded = await Promise.all(hashes.map(hash => this.#o.session.peerContentNode(hash)))
    for (let i = 0; i < hashes.length; i++) {
      const hash = hashes[i]!
      const encoded = loaded[i] ?? null
      if (encoded === null || encoded.byteLength > PEER_NODE_MAX_BYTES || encoded.byteLength > this.#remainingBudget()) { none.push(hash); continue }
      if (bytes + encoded.byteLength > PEER_FACT_MAX_MESSAGE_BYTES / 2 && batch.length > 0) {
        this.#send({ t: 'nodes', nodes: batch })
        batch = []
        bytes = 0
      }
      this.#budgetUsed += encoded.byteLength
      this.#bodyBytesSent += encoded.byteLength
      this.#notePeerNode(hash)
      batch.push({ hash, bytes: encoded })
      bytes += encoded.byteLength
    }
    if (batch.length > 0) this.#send({ t: 'nodes', nodes: batch })
    if (none.length > 0) this.#send({ t: 'node-none', hashes: none })
  }

  /** Nodes or refusals for asks of this device: anything not asked for, or not hashing to its name, is a violation. */
  #receiveNodes(replies: readonly (string | { readonly hash: string; readonly bytes: Uint8Array })[]): void {
    for (const reply of replies) {
      const node = typeof reply === 'string' ? null : reply
      const hash = typeof reply === 'string' ? reply : reply.hash
      if (!this.#owedNodes.delete(hash)) fail('PEER_FACT_NODE_UNASKED')
      const asks = [...this.#nodeAsks].filter(request => request.left.has(hash))
      if (node !== null && hashCasNode(node.bytes) !== hash) {
        this.#rejected += 1
        for (const request of asks) request.finish()
        fail('PEER_FACT_NODE_MISMATCH')
      }
      if (node !== null) {
        this.#bodyBytesReceived += node.bytes.byteLength
        this.#notePeerNode(hash)
      }
      for (const request of asks) {
        request.left.delete(hash)
        if (node !== null) request.got.push({ hash, encoded: node.bytes })
        if (request.left.size === 0) request.finish()
      }
    }
    this.#drainNodeQueue()
  }

  #endBodies(): void {
    this.#owedNodes.clear()
    for (const request of this.#queuedNodes) request.finish()
    for (const request of [...this.#nodeAsks]) request.finish()
    const requests = [...this.#bodies.values()]
    this.#bodies.clear()
    for (const request of requests) request.waiting?.(null)
    const checkpoints = [...this.#checkpoints.values()]
    this.#checkpoints.clear()
    for (const request of checkpoints) request.waiting?.(null)
  }

  /** Domains both sides of the link read. */
  #shared(): string[] {
    const out: string[] = []
    for (const spec of this.#o.session.peerDomains()) {
      if (this.#o.selfReads(spec.domain) && this.#o.peerMayRead(spec.domain)) out.push(spec.domain)
    }
    return out
  }

  /** Read the lane, offer the peer as a source of program bodies, and (the initiator) reconcile every shared domain. */
  start(): void {
    const detachBody = this.#o.session.attachBodyPeer(this)
    const sendInterests = (): void => {
      this.#send({ t: 'interests', topics: this.#o.session.interests.wireTopics() })
    }
    const detachInterests = this.#o.session.interests.onChange(sendInterests)
    const detachHint = this.#o.session.onOperationHint(({ source, domain, request, commands, expects }) => {
      if (source !== 'author' || !this.#accepts(domain) || domainLabel(this.#o.session.peerDomain(domain)) !== 'public') return
      if (!peerInterestsMatch(this.#peerInterests, commands.map(c => c.topic))) return
      this.#send({ t: 'hint', d: domain, request, commands, expects })
    })
    const detachAsk = this.#o.session.onAsk((domain, through, own) => { if (own && this.#accepts(domain)) this.#send({ t: 'ask', d: domain, through }) })
    const detachCommittee = this.#o.session.attachCommitteeLink(this), { peer } = this.#o
    const tags = this.#tags = peer === undefined ? null : {
      peer, sendTagged: ({ domain, entry, tags }) => { if (!this.#closed && this.#accepts(domain)) this.#send({ t: 'tagged', d: domain, entry, tags }) },
      sendPair: half => { if (!this.#closed) this.#send({ t: 'pair', ...half }) },
      sendLast: ({ domain, ...said }) => { if (!this.#closed && this.#accepts(domain)) this.#send({ t: 'last', d: domain, ...said }) },
      sendConfirm: ({ domain, ...msg }) => { if (!this.#closed && this.#accepts(domain)) this.#send({ t: 'confirm', d: domain, ...msg }) },
      sendHere: here => { if (!this.#closed) this.#send({ t: 'here', ...here }) },
      want: (domain, copies) => { if (!this.#closed && this.#accepts(domain)) this.#send({ t: 'want', d: domain, s: 'v', ids: [...copies] }) },
    }
    if (tags !== null) { this.#o.session.tagLinks.add(tags); this.#o.session.hereLinks?.tell() }
    const detach = () => { detachBody(); detachAsk(); detachHint(); detachInterests(); detachCommittee(); if (tags !== null) this.#o.session.tagLinks.delete(tags) }
    this.#o.signal.addEventListener('abort', detach, { once: true })
    void this.#read().finally(detach)
    if (this.#o.session.interests.mode === 'focused') sendInterests()
    for (const domain of this.#shared()) {
      if (this.#o.initiator) this.reconcile(domain)
      // Each end asks for what it lacks: only one may know yet that the domain is on the lane
      else this.#askCertificates(domain)
    }
  }

  /** The reach each domain's certificates were last asked past, and the domains the peer has more of. */
  readonly #asked = new Map<string, string>()
  readonly #askedPast = new Map<string, number>()
  readonly #owed = new Set<string>()
  /** How far the peer's certificates reach, as it last said. */
  readonly #peerReach = new Map<string, { readonly height: number; readonly head: string }>()

  /** Tell the peer how far this device's certificates reach, unless it was told so already. */
  #askCertificates(domain: string, again = false, from = this.#o.session.certificateReach(domain)): void {
    const { session } = this.#o
    if (domain === AUTHORITY_DOMAIN || (!again && !session.onSequenceLane(domain))) return
    const { height, head } = from
    const reach = `${height}:${head}`
    if (this.#asked.get(domain) === reach) return
    this.#asked.set(domain, reach)
    this.#askedPast.set(domain, height)
    this.#owed.delete(domain)
    this.#send({ t: 'sequence', d: domain, height, head })
  }

  /** Ask for the rest of the peer's chain, further down each time, where it branches off below this device's. */
  #askBelow(domain: string): void {
    const theirs = this.#peerReach.get(domain), asked = this.#askedPast.get(domain)
    if (theirs === undefined || asked === undefined) return
    const from = this.#o.session.certificatesLacked(domain, theirs, asked)
    if (from !== null && from.height < asked) this.#askCertificates(domain, true, from)
  }

  /** Send the peer a page of the certificates it lacks, once it said how far its own reach. */
  #pushCertificates(domain: string): void {
    const from = this.#peerReach.get(domain)
    if (from === undefined) return
    const lacks = this.#o.session.certificatesAfter(domain, from).filter(c => !this.#peerHas.has(`s:${c.digest}`))
    const page: SequenceCertificate[] = []
    let bytes = 0
    for (const { certificate, digest } of lacks) {
      const size = certificate.proof.length + 32 * certificate.batch.ids.length + 256
      if (page.length > 0 && (page.length >= BATCH_ITEMS || bytes + size > BATCH_BYTES)) break
      this.#peerHas.add(`s:${digest}`)
      page.push(certificate)
      bytes += size
    }
    if (page.length > 0) this.#send({ t: 'certificates', d: domain, certificates: page.map(packCertificate), more: page.length < lacks.length })
  }

  /** This link as votes by tag use it, while it runs. */
  #tags: TagLink | null = null
  /** Votes this device asked the peer for since it lacks them. */
  readonly #missed = new Set<string>()

  /** The domains whose committee frames the peer takes, as it last said. */
  #peerSeats: ReadonlySet<string> = new Set()

  sendSeats(domains: readonly string[]): void {
    if (!this.#closed) this.#send({ t: 'seats', domains: domains.slice(0, MAX_SEATS) })
  }

  /** Send the peer a frame of `domain`'s committee, if it takes them. */
  sendCommitteeFrame(domain: string, frame: Uint8Array): void {
    if (this.#closed || !this.#accepts(domain) || !this.#peerSeats.has(domain)) return
    this.#send({ t: 'committee', d: domain, frame })
  }

  /** Ask the peer for these copies of entries. */
  askEntries(domain: string, copies: readonly string[]): void {
    if (this.#closed || !this.#accepts(domain)) return
    for (let at = 0; at < copies.length; at += MAX_WANT_IDS) this.#send({ t: 'want', d: domain, s: 'f', ids: copies.slice(at, at + MAX_WANT_IDS) })
  }

  /** Start reconciling `domain` (the initiator calls it on open; either side may call it again). */
  reconcile(domain: string): void {
    if (!this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    for (const set of ['f', 'v'] as const) {
      const { need, reach } = this.#o.session.peerSpan(domain, set)
      this.#compare(domain, set, { from: need, need, reach })
    }
    this.#wantItems(domain, 'v', this.#o.session.peerVotesBefore(domain))
    this.#asked.delete(domain)
    this.#askCertificates(domain)
  }

  // --- Each new item once: over the link that is first, and over the others only its name ---

  /** The domains of which the peer gets what is new from elsewhere first. */
  readonly #told = new Set<string>()
  /** The domains of which this device said so to the peer. */
  readonly #enough = new Set<string>()
  /** What the peer has to be told that this device has, for a moment: often more is about to come. */
  readonly #haves = new Map<string, string[]>()
  #tellHaves(domain: string, set: ItemSet, ids: readonly string[]): void {
    const key = `${set}:${domain}`, waits = this.#haves.get(key)
    if (waits !== undefined) { waits.push(...ids); return }
    const all = [...ids]
    this.#haves.set(key, all)
    void this.#track(this.#pause(HAVES_MS).then(() => {
      this.#haves.delete(key)
      this.#wantItems(domain, set, all, 'have')
    }))
  }
  /** The peer has these. What no other link brings in time is asked for here. */
  async #heardHave(domain: string, set: ItemSet, ids: readonly string[]): Promise<void> {
    for (const id of ids) this.#peerHas.add(`${set}:${id}`)
    const { session } = this.#o
    for (let left = ids, mine: string[] = [], tries = 0; ; tries++) {
      for (const id of mine) session.peerAsked.delete(id)
      left = session.peerMisses(domain, set, left)
      if (left.length === 0 || tries > HAVE_TRIES || this.#closed) return
      mine = tries === 0 ? [] : left.filter(id => !session.peerAsked.has(id))
      for (const id of mine) { session.peerAsked.add(id); this.#enough.delete(domain) }
      this.#wantItems(domain, set, mine)
      await this.#pause(HAVE_WAIT_MS)
    }
  }
  /** Something new came live. If all of it was here by way of another link, the peer needn't send it any more. */
  #cameTwice(domain: string, set: ItemSet, { accepted, added }: { readonly accepted: readonly string[]; readonly added: readonly string[] }): void {
    if (accepted.length === 0 || added.length > 0 || this.#enough.has(domain) || !this.#o.session.cameByLinks(domain, set, accepted, this.#o.peer)) return
    this.#enough.add(domain)
    this.#send({ t: 'enough', d: domain })
  }
  #pause(ms: number): Promise<void> {
    return new Promise(resolve => {
      const timer = setTimeout(done, ms), { signal } = this.#o
      function done(): void { clearTimeout(timer); signal.removeEventListener('abort', done); resolve() }
      signal.addEventListener('abort', done, { once: true })
    })
  }

  #wantItems(domain: string, set: ItemSet, ids: readonly string[], t: 'want' | 'have' = 'want'): void {
    for (let at = 0; at < ids.length; at += MAX_WANT_IDS) this.#send({ t, d: domain, s: set, ids: ids.slice(at, at + MAX_WANT_IDS) })
  }

  /** Begin to compare `set` after `span.from`. */
  #compare(domain: string, set: ItemSet, span: PeerSpan): void {
    const rec = this.#reconciler(domain, set, span.from)
    this.#send({ t: 'neg', d: domain, s: set, m: rec.initiate(), round: 0, span })
  }

  /** This device's side of a comparison, from its session and what was read of its store (`#earlier`). */
  #reconciler(domain: string, set: ItemSet, from: number): NegentropyReconciler {
    const { session } = this.#o, key = `${set}:${domain}`, earlier = this.#earlier.get(key)
    const items = set === 'v' ? [...[...earlier?.votes ?? []].map(([id, v]) => ({ timestamp: v.at, id })), ...session.peerVoteItems(domain, from)] : [...earlier?.items ?? [], ...session.peerItems(domain, from)]
    // One can be in both while the session moves on
    const rec = new NegentropyReconciler([...new Map(items.map(item => [item.id, item])).values()])
    this.#reconcilers.set(key, rec)
    return rec
  }

  #endComparison(key: string): void {
    this.#reconcilers.delete(key)
    this.#earlier.delete(key)
  }

  /** The other's first message: this device's side of it, or null where the two begin again at another time. */
  async #answerSpan(domain: string, set: ItemSet, span: PeerSpan): Promise<NegentropyReconciler | null> {
    const { session } = this.#o, key = `${set}:${domain}`, mine = session.peerSpan(domain, set)
    const from = Math.max(span.again === true ? span.from : Math.min(mine.need, span.need), mine.reach, span.reach)
    if (set === 'v' && span.again !== true) this.#wantItems(domain, 'v', session.peerVotesBefore(domain))
    this.#earlier.delete(key)
    const earlier = await session.peerEarlier(domain, from)
    if (earlier !== null) this.#earlier.set(key, earlier)
    if (span.again === true || from === span.from) return this.#reconciler(domain, set, from)
    this.#compare(domain, set, { from, ...mine, again: true })
    return null
  }

  /** Send the peer facts it is not known to hold (fast-exchanged when matching its topic interests, else queued for sparing background trickle). */
  push(domain: string, copies: readonly string[]): void {
    if (this.#closed || !this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    const ids = copies.filter(id => !this.#peerHas.has(`f:${id}`))
    if (ids.length === 0) return
    if (domain === AUTHORITY_DOMAIN || this.#peerInterests === '*') {
      void this.#sendItems(domain, 'f', ids, true)
      return
    }
    const fast: string[] = []
    const slow: string[] = []
    let lastBucket: 'fast' | 'slow' = 'fast'
    for (const id of ids) {
      const topics = this.#o.session.peerEntryTopics(domain, id)
      if (topics === null) {
        // Of a private domain or unknown: send immediately (topics are hidden).
        fast.push(id)
        lastBucket = 'fast'
      } else if (topics.length === 0) {
        // Without commands (claims alone): follows the entry it came after in the batch.
        if (lastBucket === 'fast') fast.push(id)
        else slow.push(id)
      } else if (peerInterestsMatch(this.#peerInterests, topics)) {
        fast.push(id)
        lastBucket = 'fast'
      } else {
        slow.push(id)
        lastBucket = 'slow'
      }
    }
    if (fast.length > 0) void this.#sendItems(domain, 'f', fast, true)
    if (slow.length > 0) this.#enqueueBackground(domain, slow)
  }

  #enqueueBackground(domain: string, ids: readonly string[]): void {
    let set = this.#backgroundQueue.get(domain)
    if (set === undefined) this.#backgroundQueue.set(domain, set = new Set())
    for (const id of ids) if (!this.#peerHas.has(`f:${id}`)) set.add(id)
    if (set.size === 0) { this.#backgroundQueue.delete(domain); return }
    if (this.#backgroundTimer !== null || this.#closed) return
    const delay = this.#o.session.interests.backgroundFlushMs
    this.#backgroundTimer = setTimeout(() => {
      this.#backgroundTimer = null
      this.flushBackground()
    }, delay)
    ;(this.#backgroundTimer as { unref?: () => void }).unref?.()
  }

  /** Flush all queued non-interested background facts now (or only those matching `onlyMatching`). */
  flushBackground(onlyMatching?: ReadonlySet<string> | '*'): void {
    if (this.#closed || this.#backgroundQueue.size === 0) return
    for (const [domain, set] of [...this.#backgroundQueue]) {
      const send: string[] = []
      if (onlyMatching === undefined || onlyMatching === '*') {
        for (const id of set) if (!this.#peerHas.has(`f:${id}`)) send.push(id)
        this.#backgroundQueue.delete(domain)
      } else {
        let lastMatched = false
        for (const id of [...set]) {
          if (this.#peerHas.has(`f:${id}`)) { set.delete(id); continue }
          const topics = this.#o.session.peerEntryTopics(domain, id)
          const matches = topics === null ? true : topics.length === 0 ? lastMatched : peerInterestsMatch(onlyMatching, topics)
          if (matches) {
            send.push(id)
            set.delete(id)
            lastMatched = true
          } else {
            lastMatched = false
          }
        }
        if (set.size === 0) this.#backgroundQueue.delete(domain)
      }
      if (send.length > 0) void this.#sendItems(domain, 'f', send, true)
    }
    if (this.#backgroundQueue.size === 0 && this.#backgroundTimer !== null) {
      clearTimeout(this.#backgroundTimer)
      this.#backgroundTimer = null
    }
  }

  #clearBackground(): void {
    if (this.#backgroundTimer !== null) {
      clearTimeout(this.#backgroundTimer)
      this.#backgroundTimer = null
    }
    this.#backgroundQueue.clear()
  }

  /** The last thing a link says to a peer the log no longer lets read: the entries by which it stopped (`copies`). Nothing it sends is answered any more. */
  sayLast(copies: readonly string[]): void {
    this.#over = true
    const lacks = copies.filter(copy => !this.#peerHas.has(`f:${copy}`))
    if (lacks.length > 0) void this.#sendItems(AUTHORITY_DOMAIN, 'f', lacks)
  }
  #over = false

  /** Send the peer the domain's certificates it is not known to hold. */
  pushEvidence(domain: string): void {
    if (this.#closed || !this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    this.#pushCertificates(domain)
    // This device's chain moved: what the peer still has is wanted now
    if (this.#owed.has(domain)) this.#askCertificates(domain, true)
  }

  /** Send the peer votes on `domain` it is not known to hold. */
  pushVotes(domain: string, copies: readonly string[]): void {
    if (this.#closed || !this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    const lacks = (this.#o.session.tags?.lacks(domain, copies, this.#o.peer) ?? copies).filter(copy => !this.#peerHas.has(`v:${copy}`))
    if (lacks.length > 0) void this.#sendItems(domain, 'v', lacks, true)
  }

  /** Hand the peer group keys sealed to it (the caller picks those whose recipient is the peer). */
  sendLockboxes(lockboxes: readonly GroupLockbox[]): void {
    if (this.#closed) return
    for (const batch of batches(lockboxes)) this.#send({ t: 'lockboxes', lockboxes: batch })
  }

  /** Reconcile every domain both sides read again (this device just gained a group's key). */
  reconcileShared(): void {
    if (this.#closed) return
    for (const domain of this.#shared()) this.reconcile(domain)
  }

  /** Send signed presence frames (on open: the current set). */
  sendPresence(frames: readonly Uint8Array[]): void {
    for (let at = 0; at < frames.length; at += MAX_PRESENCE_FRAMES) this.#send({ t: 'presence', frames: frames.slice(at, at + MAX_PRESENCE_FRAMES) })
  }

  /** Whether a reconciliation, ingest or send is outstanding. */
  get busy(): boolean {
    return !this.#closed && (this.#pending > 0 || this.#reconcilers.size > 0)
  }

  /** Resolves when nothing is being reconciled, ingested or sent. */
  settled(): Promise<void> {
    if (this.#pending === 0 && this.#reconcilers.size === 0) return Promise.resolve()
    return new Promise(resolve => { this.#idle.add(resolve) })
  }

  #wakeIdle(): void {
    if (!this.#closed && (this.#pending > 0 || this.#reconcilers.size > 0)) return
    for (const w of [...this.#idle]) w()
    this.#idle.clear()
  }

  #track<T>(work: Promise<T>): Promise<T> {
    this.#pending += 1
    return work.finally(() => { this.#pending -= 1; this.#wakeIdle() })
  }

  /** What this link couldn't carry, each said once. */
  readonly #notCarried = new Set<string>()

  /** Whether it goes. What the link can't carry is said here with its size (`reportFault`): the other device can't know of it. */
  #send(message: PeerFactMessage): boolean {
    if (this.#closed) return false
    let frames: Uint8Array[]
    try { frames = framesOf(message) } catch (error) {
      // A hint only tells sooner what an entry says anyway
      if (message.t === 'hint') return false
      const why = `${(error as Error).message}: '${message.t}'${'d' in message ? ` of the domain ${message.d}` : ''} can't go to ${this.#o.peer ?? 'the other device'} over their link`
      if (!this.#notCarried.has(why)) { this.#notCarried.add(why); reportFault(new Error(why)) }
      return false
    }
    if (message.t === 'entries') for (const node of message.results ?? []) {
      this.#budgetUsed += node.bytes.length
      this.#bodyBytesSent += node.bytes.length
    }
    this.#sendTail = this.#track(this.#sendTail.then(async () => {
      for (const bytes of frames) {
        if (this.#closed) return
        await this.#o.lane.send(bytes, { signal: this.#o.signal })
        this.#sentMessages += 1
      }
    })).catch(() => undefined)
    return true
  }

  /** The whole keys of who signed `entries` that this link hasn't carried yet. */
  #keysBeside(entries: readonly Uint8Array[]): { readonly keys?: readonly WholeKey[] } {
    const keys = this.#o.session.signersKeys(entries).filter(key => !this.#keysSent.has(idOfKey(key)!))
    for (const key of keys) this.#keysSent.add(idOfKey(key)!)
    return keys.length === 0 ? {} : { keys }
  }

  /** The peer gave these, so it needn't get them. */
  #noteKeys(keys: readonly WholeKey[] | undefined): void { for (const key of keys ?? []) this.#keysSent.add(idOfKey(key)!) }

  /** Whether the peer is only told of these. This device's own goes out over every link at once: nobody can have had it before. */
  #byName(domain: string, entries: readonly Uint8Array[]): boolean { return this.#told.has(domain) && !entries.some(entry => bytesToHex(decodeAnyEntry(entry).head.by) === this.#o.session.identity.id) }
  async #sendItems(domain: string, set: ItemSet, ids: readonly string[], live = false): Promise<void> {
    await this.#track((async () => {
      const session = this.#o.session
      if (set === 'v') {
        const earlier = this.#earlier.get(`v:${domain}`)?.votes
        const votes = [...ids.flatMap(id => earlier?.get(id)?.entry ?? []), ...session.peerVotes(domain, ids, live ? undefined : this.#o.peer)]
          .filter(vote => !live || this.#o.peer === undefined || bytesToHex(decodeAnyEntry(vote).head.by) !== this.#o.peer)
        for (const copy of ids) this.#peerHas.add(`v:${copy}`)
        // Those that are signed by one on the authority need that one
        const signing = session.peerVotesSigning(domain, ids).filter(copy => !this.#peerHas.has(`v:${copy}`))
        if (signing.length > 0) await this.#sendItems(AUTHORITY_DOMAIN, 'v', signing, live)
        if (live && this.#byName(domain, votes)) return this.#tellHaves(domain, 'v', votes.map(vote => bytesToHex(outerEntry(vote).copy)))
        this.#votesSent += votes.length
        for (const batch of batches(votes)) this.#send({ t: 'votes', d: domain, votes: batch, ...live ? { live } : {}, ...this.#keysBeside(batch) })
        return
      }
      const { entries: held, keptBack } = await session.peerEntries(domain, ids), earlier = this.#earlier.get(`f:${domain}`)
      const all = [...held, ...earlier === undefined ? [] : ids.flatMap(copy => { const entry = earlier.held.get(copy); return entry === undefined ? [] : [{ copy, entry }] })]
      // On unsolicited live push, never echo a peer's own entry (nor its vote, above) back to it (e.g. learned via
      // host `$log` notice). Explicit `neg`/`want` reconciliation still restores a peer's own.
      const entries = live && this.#o.peer !== undefined ? all.filter(({ entry }) => bytesToHex(decodeAnyEntry(entry).head.by) !== this.#o.peer) : all
      for (const id of ids) if (!keptBack.has(id)) this.#peerHas.add(`f:${id}`)
      if (live && this.#byName(domain, entries.map(({ entry }) => entry))) return this.#tellHaves(domain, 'f', entries.map(({ copy }) => copy))
      for (const batch of batches(entries)) {
        const copies = batch.map(({ copy }) => copy), bytes = batch.map(({ entry }) => entry), results = session.peerResults(domain, copies, this.#remainingBudget(), this.#peerHasNodes)
        for (const node of results) this.#notePeerNode(node.hash)
        if (this.#send({ t: 'entries', d: domain, entries: bytes, ...live ? { live } : {}, ...this.#keysBeside(bytes), ...(results.length ? { results } : {}) })) {
          session.noteSent(copies)
          this.#factsSent += copies.length
        } else for (const copy of copies) this.#peerHas.delete(`f:${copy}`)
      }
    })())
  }

  async #read(): Promise<void> {
    // A fold can demand a node from this very link. Keep control frames flowing
    // while serializing the ordered stream. Bound decoded work by bytes and count.
    const stop = new AbortController()
    const signal = AbortSignal.any([this.#o.signal, stop.signal])
    let ordered = Promise.resolve()
    let queued = 0, queuedBytes = 0
    /** What came of a message in parts. */
    let parts: Uint8Array[] = [], came = 0
    const failed = (error: unknown) => {
      if (signal.aborted) return
      stop.abort()
      this.#o.onViolation?.(error instanceof Error ? error : new Error(String(error)))
    }
    try {
      for await (const frame of this.#o.lane.frames(signal)) {
        if (signal.aborted) break
        if (this.#over) continue
        this.#receivedMessages += 1
        let bytes = frame, message = decodePeerFactMessage(frame)
        if (message.t === 'part') {
          const { total } = message
          parts.push(message.bytes)
          came += message.bytes.byteLength
          if (came < total) continue
          bytes = concat(parts, came)
          parts = []
          came = 0
          message = decodePeerFactMessage(bytes, MAX_WHOLE_BYTES)
        } else if (came > 0) fail('PEER_FACT_PART_INVALID')
        if (message.t === 'nodes' || message.t === 'node-none' || message.t === 'node-want' ||
            message.t === 'body' || message.t === 'body-none' || message.t === 'body-want') {
          await this.#track(this.#handle(message))
          continue
        }
        // Stream large checkpoint transfers directly when no fold is in flight.
        if (queued === 0 && message.t !== 'entries' && message.t !== 'votes' && message.t !== 'certificates' && message.t !== 'lockboxes') {
          await this.#track(this.#handle(message))
          continue
        }
        const size = bytes.byteLength
        if (++queued > 256 || (queuedBytes += size) > 8 * PEER_FACT_MAX_MESSAGE_BYTES) fail('PEER_FACT_BACKLOG')
        ordered = this.#track(ordered.then(async () => {
          if (!signal.aborted) await this.#handle(message)
        }).catch(failed).finally(() => { queued--; queuedBytes -= size }))
      }
    } catch (error) {
      failed(error)
    } finally {
      this.#closed = true
      this.#stopChecked()
      this.#reconcilers.clear()
      this.#earlier.clear()
      this.#endBodies()
      await ordered
      this.#wakeIdle()
    }
  }

  /** A domain the peer may legitimately send here: one this device reads that the log lets the peer read. */
  #accepts(domain: string): boolean {
    return this.#o.session.peerDomain(domain) !== undefined && this.#o.selfReads(domain) && this.#o.peerMayRead(domain)
  }

  async #handle(message: PeerFactMessage): Promise<void> {
    const session = this.#o.session
    session.heardFrom()
    switch (message.t) {
      case 'hint':
        if (this.#accepts(message.d)) session.receiveOperationHint({ domain: message.d, request: message.request, commands: message.commands, expects: message.expects })
        return
      case 'interests': {
        this.#peerInterests = message.topics === '*' ? '*' : new Set(message.topics)
        // Instant catch-up for any previously deferred facts touching the peer's newly focused topics.
        this.flushBackground(this.#peerInterests)
        return
      }
      case 'ask':
        if (this.#o.peer !== undefined && this.#accepts(message.d)) session.heardAsk(message.d, message.through, this.#o.peer)
        return
      case 'clock': {
        if (this.#o.peer !== undefined) session.noteVoterClock(this.#o.peer, message.copy, message.at)
        return
      }
      case 'presence':
        this.#o.onPresence?.(message.frames)
        return
      case 'key-want': {
        const found = wholeKeys(message.ids, this.#o.session.keyOf)
        if (found.length > 0) this.#send({ t: 'keys', keys: found })
        return
      }
      case 'keys':
        this.#o.session.takeKeys(message.keys)
        return
      case 'node-want':
        await this.#serveNodes(message.hashes)
        return
      case 'nodes':
        this.#receiveNodes(message.nodes)
        return
      case 'node-none':
        this.#receiveNodes(message.hashes)
        return
      case 'body-want':
        await this.#serveBody(message.ref)
        return
      case 'body-none': {
        // An answer only to a body this device asked for
        const request = this.#bodies.get(message.ref)
        if (request === undefined) fail('PEER_FACT_BODY_UNASKED')
        this.#bodies.delete(message.ref)
        request.waiting?.(null)
        return
      }
      case 'body':
        this.#receiveBody(message)
        return
      case 'ckpt-want':
        await this.#serveCheckpoint(message.d)
        return
      case 'ckpt-none': {
        const request = this.#checkpoints.get(message.d)
        if (request === undefined || request.checkpoint !== null) fail('PEER_FACT_CHECKPOINT_UNASKED')
        this.#checkpoints.delete(message.d)
        request.waiting?.(null)
        return
      }
      case 'ckpt': {
        const request = this.#checkpoints.get(message.d)
        if (request === undefined || request.checkpoint !== null) fail('PEER_FACT_CHECKPOINT_UNASKED')
        if (message.cp.domain !== message.d) {
          this.#checkpoints.delete(message.d)
          request.waiting?.(null)
          fail('PEER_FACT_CHECKPOINT_INVALID')
        }
        this.#o.session.passKeys(message.keys ?? [])
        request.checkpoint = message.cp
        request.count = message.count
        request.alive()
        return
      }
      case 'ckpt-nodes':
        await this.#receiveCheckpointNodes(message)
        return
      case 'neg': {
        if (!this.#accepts(message.d)) {
          // Whoever asks would else wait for good
          if (message.m !== null) this.#send({ t: 'neg', d: message.d, s: message.s, m: null, round: message.round + 1 })
          return
        }
        const key = `${message.s}:${message.d}`
        if (message.m === null) {
          this.#endComparison(key)
          return
        }
        // The peer started this reconciliation: answer from this device's set as it is now
        const rec = message.span !== undefined ? await this.#answerSpan(message.d, message.s, message.span) : this.#reconcilers.get(key)
        if (rec === null) return
        // One that ended here, or that a link opened anew
        if (rec === undefined) { this.#send({ t: 'neg', d: message.d, s: message.s, m: null, round: message.round + 1 }); return }
        let result: ReturnType<NegentropyReconciler['reconcile']>
        try { result = rec.reconcile(message.m) } catch { fail('PEER_FACT_NEG_INVALID') }
        if (result.haveIds.length > 0) await this.#sendItems(message.d, message.s, result.haveIds)
        this.#wantItems(message.d, message.s, result.needIds)
        if (result.nextMessage === null || message.round + 1 >= MAX_ROUNDS) {
          // Done (or out of rounds: the next link open continues): tell the peer, which holds its side open
          this.#endComparison(key)
          this.#send({ t: 'neg', d: message.d, s: message.s, m: null, round: message.round + 1 })
        } else {
          this.#send({ t: 'neg', d: message.d, s: message.s, m: result.nextMessage, round: message.round + 1 })
        }
        return
      }
      case 'want':
        if (!this.#accepts(message.d)) return
        this.#told.delete(message.d)
        for (const id of message.ids) this.#peerHas.delete(`${message.s}:${id}`)
        await this.#sendItems(message.d, message.s, message.ids)
        return
      case 'have':
        // Not waited for: what comes meanwhile is what it waits for
        if (this.#accepts(message.d)) void this.#track(this.#heardHave(message.d, message.s, message.ids))
        return
      case 'enough':
        if (this.#accepts(message.d)) this.#told.add(message.d)
        return
      case 'votes': {
        if (!this.#accepts(message.d)) return
        this.#noteKeys(message.keys)
        const result = await session.ingestPeerVotes(message.d, message.votes, { from: this, ...(message.keys === undefined ? {} : { keys: message.keys }) })
        for (const copy of result.accepted) this.#peerHas.add(`v:${copy}`)
        if (message.live === true) this.#cameTwice(message.d, 'v', result)
        // Those before the state this device starts from may have become votes that anybody can check only now
        const before = result.accepted.length === 0 ? [] : session.peerVotesBefore(message.d), next = before.length === 0 ? null : new Set(session.votesAfter(message.d, result.accepted))
        const missed = [...session.tags?.missed(message.d, result.accepted) ?? [], ...before.filter(copy => next!.has(copy))].filter(copy => !this.#missed.has(copy))
        for (const copy of missed) this.#missed.add(copy)
        if (missed.length > 0) this.#send({ t: 'want', d: message.d, s: 'v', ids: missed })
        this.askEntries(message.d, session.peerListedAgain(message.d))
        this.#reject(result.rejected)
        return
      }
      case 'sequence': {
        const { d, height, head } = message
        if (!this.#accepts(d) || d === AUTHORITY_DOMAIN) return
        this.#peerReach.set(d, { height, head })
        // It asks for everything past here, so whatever went before did not arrive or did not stand
        for (const { digest } of session.certificatesAfter(d, { height, head })) this.#peerHas.delete(`s:${digest}`)
        this.#pushCertificates(d)
        if (height > session.certificateReach(d).height) this.#askCertificates(d, true)
        else {
          if (!this.#askedPast.has(d)) this.#askCertificates(d, true)
          this.#askBelow(d)
        }
        return
      }
      case 'certificates': {
        const { d } = message
        if (!this.#accepts(d) || d === AUTHORITY_DOMAIN) return
        const certificates: SequenceCertificate[] = []
        for (const c of message.certificates) {
          try { certificates.push(unpackCertificate(session.logId, d, c)) } catch { this.#reject(1) }
        }
        const result = await session.ingestCertificates(certificates, this)
        for (const digest of result.accepted) this.#peerHas.add(`s:${digest}`)
        this.#reject(result.rejected)
        // Asked again once this device's chain moved past the last ask: now, or when a rotation it waits for is in
        if (message.more) {
          this.#owed.add(d)
          const last = certificates.at(-1), head = last === undefined ? '' : sequenceBatchDigest(session.logId, d, last.batch)
          this.#askCertificates(d, true, result.accepted.includes(head) ? { height: last!.batch.height, head } : undefined)
        }
        else this.#askBelow(d)
        return
      }
      case 'seats':
        this.#peerSeats = new Set(message.domains)
        return
      case 'tagged':
        if (this.#tags !== null && this.#accepts(message.d)) session.tags?.receive(this.#tags, { domain: message.d, entry: message.entry, tags: message.tags })
        return
      case 'pair':
        if (this.#tags !== null) await session.tags?.receiveHalf(this.#tags, message)
        return
      case 'here':
        if (this.#tags !== null) session.hereLinks?.take(this.#tags, message.from, message.said)
        return
      case 'last':
        if (this.#tags !== null && this.#accepts(message.d)) await session.tags?.receiveLast(this.#tags, { domain: message.d, from: message.from, to: message.to, last: message.last, waits: message.waits })
        return
      case 'confirm':
        if (this.#tags !== null && this.#accepts(message.d)) await session.tags?.receiveConfirm(this.#tags, { domain: message.d, from: message.from, to: message.to, fact: message.fact, reply: message.reply })
        return
      case 'committee':
        if (this.#accepts(message.d)) session.receiveCommitteeFrame(message.d, message.frame, this)
        return
      case 'entries': {
        if (!this.#accepts(message.d)) return
        for (const node of message.results ?? []) {
          this.#bodyBytesReceived += node.bytes.length
          this.#notePeerNode(node.hash)
        }
        const { keys, results } = message
        this.#noteKeys(keys)
        const result = await session.ingestPeerEntries(message.d, message.entries, { from: this, ...(keys === undefined ? {} : { keys }), ...(results === undefined ? {} : { results }) })
        for (const id of result.accepted) this.#peerHas.add(`f:${id}`)
        if (message.live === true) this.#cameTwice(message.d, 'f', result)
        this.#factsReceived += result.added.length
        this.#reject(result.rejected - result.broken)
        const apart = this.#o.peer === undefined ? null : session.clockApart(message.d, result.accepted, this.#o.peer)
        if (apart !== null) this.#send({ t: 'clock', d: message.d, ...apart })
        return
      }
      case 'lockboxes': {
        const result = await session.ingestPeerLockboxes(message.lockboxes)
        this.#reject(result.rejected)
        return
      }
    }
  }

  /** Serve body `ref` if the log's registry names it, this device holds it, and the budget allows. */
  async #serveBody(ref: string): Promise<void> {
    const bytes = await this.#o.session.peerProgramBody(ref)
    if (bytes === null || bytes.byteLength > PEER_BODY_MAX_BYTES || bytes.byteLength > this.#remainingBudget()) {
      this.#send({ t: 'body-none', ref })
      return
    }
    this.#budgetUsed += bytes.byteLength
    this.#bodyBytesSent += bytes.byteLength
    for (let at = 0; at < bytes.byteLength; at += PEER_BODY_CHUNK_BYTES) {
      this.#send({ t: 'body', ref, at, total: bytes.byteLength, bytes: bytes.subarray(at, at + PEER_BODY_CHUNK_BYTES) })
    }
  }

  /** Serve the checkpoint this device offers of `domain`, to a peer that may read the domain, within the budget. */
  async #serveCheckpoint(domain: string): Promise<void> {
    const offered = this.#o.session.peerDomain(domain) !== undefined && this.#o.selfReads(domain) && this.#o.peerMayRead(domain)
      ? await this.#o.session.peerCheckpoint(domain, PEER_CHECKPOINT_MAX_BYTES)
      : null
    const now = (this.#o.now ?? Date.now)()
    if (now - this.#checkpointBudgetSince >= PEER_BODY_WINDOW_MS) {
      this.#checkpointBudgetSince = now
      this.#checkpointBudgetUsed = 0
    }
    const bytes = offered?.nodes.reduce((n, node) => n + node.encoded.byteLength, 0) ?? 0
    if (offered === null || offered.nodes.length === 0 || offered.nodes.length > MAX_CHECKPOINT_NODES || this.#checkpointBudgetUsed + bytes > PEER_CHECKPOINT_BUDGET_BYTES) {
      this.#send({ t: 'ckpt-none', d: domain })
      return
    }
    this.#checkpointBudgetUsed += bytes
    this.#checkpointBytesSent += bytes
    this.#send({ t: 'ckpt', d: domain, cp: offered.checkpoint, count: offered.nodes.length, keys: offered.keys })
    let batch: CheckpointNodeSlice[] = []
    let batchBytes = 0
    const flush = () => {
      if (batch.length > 0) this.#send({ t: 'ckpt-nodes', d: domain, nodes: batch })
      batch = []
      batchBytes = 0
    }
    for (const node of offered.nodes) {
      const total = node.encoded.byteLength
      for (let at = 0; at < total; at += CHECKPOINT_SLICE_BYTES) {
        const slice = node.encoded.subarray(at, Math.min(total, at + CHECKPOINT_SLICE_BYTES))
        if (batch.length >= BATCH_ITEMS || (batch.length > 0 && batchBytes + slice.byteLength > CHECKPOINT_SLICE_BYTES)) flush()
        batch.push({ hash: node.hash, at, total, bytes: slice })
        batchBytes += slice.byteLength
      }
    }
    flush()
  }

  /** Slices of the nodes of a checkpoint this device asked for, in order; each node is stored only if it hashes to its name. */
  async #receiveCheckpointNodes(message: Extract<PeerFactMessage, { readonly t: 'ckpt-nodes' }>): Promise<void> {
    const request = this.#checkpoints.get(message.d)
    if (request === undefined || request.checkpoint === null) fail('PEER_FACT_CHECKPOINT_UNASKED')
    const refuse = (code: string): never => {
      this.#checkpoints.delete(message.d)
      request.waiting?.(null)
      this.#rejected += 1
      return fail(code)
    }
    request.alive()
    const complete: TransferredCasNode[] = []
    for (const slice of message.nodes) {
      if (request.taken + complete.length >= request.count) refuse('PEER_FACT_CHECKPOINT_INVALID')
      let partial = request.partial
      if (partial === null) {
        if (slice.at !== 0) refuse('PEER_FACT_CHECKPOINT_INVALID')
        partial = request.partial = { hash: slice.hash, total: slice.total, received: 0, chunks: [] }
      } else if (partial.hash !== slice.hash || partial.total !== slice.total || partial.received !== slice.at) refuse('PEER_FACT_CHECKPOINT_INVALID')
      request.bytes += slice.bytes.byteLength
      if (request.bytes > PEER_CHECKPOINT_MAX_BYTES) refuse('PEER_FACT_CHECKPOINT_TOO_LARGE')
      partial.chunks.push(slice.bytes)
      partial.received += slice.bytes.byteLength
      if (partial.received < partial.total) continue
      const encoded = partial.chunks.length === 1 ? partial.chunks[0]! : concat(partial.chunks, partial.total)
      complete.push({ hash: partial.hash, encoded, partition: 'public' })
      request.partial = null
    }
    // Checked against their hashes before anything reads them; a wrong node is a violation
    try { await this.#o.session.takeCheckpointContent(complete) } catch { refuse('PEER_FACT_CHECKPOINT_MISMATCH') }
    request.taken += complete.length
    this.#checkpointBytesReceived += complete.reduce((n, node) => n + node.encoded.byteLength, 0)
    if (request.taken < request.count) return
    this.#checkpoints.delete(message.d)
    request.waiting?.(request.checkpoint)
  }

  /** A chunk of a body this device asked for, in order; the whole body must hash to its ref. */
  #receiveBody(message: Extract<PeerFactMessage, { readonly t: 'body' }>): void {
    const request = this.#bodies.get(message.ref)
    if (request === undefined) fail('PEER_FACT_BODY_UNASKED')
    if ((request.total !== null && request.total !== message.total) || message.at !== request.received) {
      this.#bodies.delete(message.ref)
      request.waiting?.(null)
      fail('PEER_FACT_BODY_INVALID')
    }
    request.total = message.total
    request.chunks.push(message.bytes)
    request.received += message.bytes.byteLength
    if (request.received < message.total) return
    this.#bodies.delete(message.ref)
    const bytes = new Uint8Array(message.total)
    let offset = 0
    for (const chunk of request.chunks) {
      bytes.set(chunk, offset)
      offset += chunk.byteLength
    }
    if (programRef(bytes) !== message.ref) {
      request.waiting?.(null)
      this.#rejected += 1
      fail('PEER_FACT_BODY_MISMATCH')
    }
    this.#bodyBytesReceived += bytes.byteLength
    request.waiting?.(bytes)
  }

  #notePeerNode(hash: string): void {
    if (this.#peerHasNodes.has(hash)) return
    if (this.#peerHasNodes.size >= 4096) {
      const oldest = this.#peerHasNodes.values().next().value
      if (oldest !== undefined) this.#peerHasNodes.delete(oldest)
    }
    this.#peerHasNodes.add(hash)
  }

  #reject(count: number): void {
    if (count === 0) return
    this.#rejected += count
    fail('PEER_FACT_INVALID')
  }
}

function concat(chunks: readonly Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.byteLength
  }
  return out
}

function batches<T>(items: readonly T[]): T[][] {
  const out: T[][] = []
  let current: T[] = []
  let bytes = 0
  for (const item of items) {
    const size = item instanceof Uint8Array ? item.byteLength + 5 : encodeKernelCbor(item).byteLength
    if (current.length > 0 && (current.length >= BATCH_ITEMS || bytes + size > BATCH_BYTES)) {
      out.push(current)
      current = []
      bytes = 0
    }
    current.push(item)
    bytes += size
  }
  if (current.length > 0) out.push(current)
  return out
}

/**
 * Reconcile two sessions in one process over the fact protocol (an in-memory lane pair), as two
 * linked members would: each ends holding the facts of every domain both read. Tests and tools.
 */
export async function reconcilePeerSessions(a: LogSession, b: LogSession, options: { readonly signal?: AbortSignal } = {}): Promise<{ readonly a: PeerFactStats; readonly b: PeerFactStats }> {
  const [left, right] = memoryFrameLanePair()
  const stop = new AbortController()
  const signal = options.signal === undefined ? stop.signal : AbortSignal.any([stop.signal, options.signal])
  const reads = (session: LogSession) => (domain: string) => {
    const spec = session.peerDomain(domain)
    return spec !== undefined && (domainLabel(spec) === 'public' || session.getGroupKey(domainLabel(spec)) !== null || session.votesOnDomain(domain))
  }
  const shows = (from: LogSession, to: LogSession) => (domain: string) => reads(to)(domain) && (domain !== AUTHORITY_DOMAIN || from.showsRightsTo(to.identity.id))
  // A link that one of them cut brought only a part
  let broken: Error | null = null
  const onViolation = (error: Error) => { broken ??= error }
  const aLower = a.identity.id < b.identity.id
  const readers = (to: LogSession) => (domain: string) => {
    const label = domainLabel(to.peerDomain(domain))
    return label !== undefined && to.getGroupKey(label) !== null
  }
  const la = new PeerFactLink({ peerReads: readers(b), session: a, lane: left, peerMayRead: shows(a, b), selfReads: reads(a), initiator: aLower, signal, onViolation, peer: b.identity.id })
  const lb = new PeerFactLink({ peerReads: readers(a), session: b, lane: right, peerMayRead: shows(b, a), selfReads: reads(b), initiator: !aLower, signal, onViolation, peer: a.identity.id })
  la.start()
  lb.start()
  try {
    // Settled on both sides with nothing in flight between them
    for (;;) {
      await Promise.all([la.settled(), lb.settled()])
      await new Promise(resolve => setTimeout(resolve, 0))
      if (broken !== null) throw broken as Error
      if (!la.busy && !lb.busy && left.queued() + right.queued() === 0) break
    }
    return { a: la.stats, b: lb.stats }
  } finally {
    stop.abort()
  }
}

/** Two ends of an in-memory reliable lane (tests: a peer speaking the fact protocol by hand). */
export function memoryFrameLanePair(): [MemoryLane, MemoryLane] {
  const a = new MemoryLane()
  const b = new MemoryLane()
  a.remote = b
  b.remote = a
  return [a, b]
}

class MemoryLane implements Pick<PeerFrameLane, 'send' | 'frames'> {
  remote: MemoryLane | null = null
  readonly #queue: Uint8Array[] = []
  #wake: (() => void) | null = null
  queued(): number { return this.#queue.length }
  send(frame: Uint8Array): Promise<void> {
    const remote = this.remote!
    remote.#queue.push(frame.slice())
    remote.#wake?.()
    return Promise.resolve()
  }

  async *frames(signal?: AbortSignal): AsyncIterable<Uint8Array> {
    const stop = () => this.#wake?.()
    signal?.addEventListener('abort', stop, { once: true })
    try {
      for (;;) {
        if (signal?.aborted === true) return
        const next = this.#queue.shift()
        if (next !== undefined) { yield next; continue }
        await new Promise<void>(resolve => { this.#wake = resolve })
        this.#wake = null
      }
    } finally { signal?.removeEventListener('abort', stop) }
  }
}
