import type { ContentHost } from './content-host.js'
import { isJoined } from './authority-asked.js'
import { guestContentStanding } from './authority-credentials.js'
import { domainLabel } from './domain-records.js'
import { isLogHost } from './log-hosts.js'
import type { ServiceAdmission } from './log-service-admission.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import { heldWhole, NO_CONTENT, type NodeRead } from './log-service-content-marks.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import type { ServiceContentReads } from './log-service-content-reads.js'
import type { ServiceEntries } from './log-service-entries.js'
import type { ServiceLogs } from './log-service-logs.js'
import { idOf, writesIn } from './log-service-state.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { type ContentMark, contentNamer, ContentState, LogStoreKeys } from './log-session-storage.js'
import type { ContentUnavailable, PutContentRequest, TransferredCasNode } from './log-session-types.js'
import { LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_SERVICE_HOLDS_CONTENT_HASHES, SUBMIT_BATCH_ENTRIES } from './log-session-wire-limits.js'
import { MAX_ENTRY_CONTENT } from '@chronolog/kernel'
import { casNodeView, plainCasTransferBody } from '@chronolog/records'

/** Nodes looked up together while a declared graph is gone through. */
const CONTENT_WALK_PARALLEL = 128

/** Missing nodes named in one refusal. */
const MAX_ABSENT_NAMED = LOG_SERVICE_HOLDS_CONTENT_HASHES

/** Of `hashes`, the public nodes `cas` has, each checked against its hash. */
async function readNodes(from: ContentHost['read'] | undefined, hashes: readonly string[]): Promise<ReadonlyMap<string, NodeRead>> {
  const out = new Map<string, NodeRead>(), read = from === undefined || hashes.length === 0 ? [] : await from(hashes, 'deflate-raw', { links: true })
  for (const [i, node] of read.entries()) {
    if (!node.ok) throw node.error
    if (node.value !== null) out.set(hashes[i]!, { links: node.value.links!, bytes: node.value.bytes! })
  }
  return out
}

/** A node the log lacks: the root it lies under, and the node that links it (null for a root). `vouched`: shared content says it has it. */
interface AbsentNode { readonly hash: string; readonly root: string; readonly linkedBy: string | null; readonly inLog: string; readonly vouched: boolean }

/** What `ServiceContentUploads` works with. */
export interface ServiceContentUploadsParts {
  readonly now: () => number
  readonly shared: ContentHost | null
  readonly calls: ServiceCallQueue
  readonly admission: Pick<ServiceAdmission, 'countGuest_'>
  readonly callers: Pick<ServiceCallers, 'checkRequest_'>
  readonly content: Pick<ServiceContentReads, 'readOwn_'>
  readonly entries: Pick<ServiceEntries, 'storedCopy_'>
  readonly logs: Pick<ServiceLogs, 'getLog_'>
  readonly names: Pick<ServiceContentNames, 'foundContent_' | 'keepRoots_' | 'lacksNoMore_' | 'lost_' | 'markWhole_' | 'nameContent_' | 'sharedManyWhole_'>
}

/** Content that comes in, and the check that what an entry names is there. */
export class ServiceContentUploads {
  readonly #parts: ServiceContentUploadsParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceContentUploadsParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * Store public content for a log (program modules, packages, public assets): CAS nodes whose
   * hashes are checked, retained for the log, and served by `getContent`. Needs `write`. Private
   * content never comes here in plaintext; it travels sealed.
   */
  putContent(request: PutContentRequest): Promise<{ readonly stored: number }> {
    return this.#calls.run_(async () => {
      const { stored, refused } = await this.ingestContent_(request)
      return { stored, refused: refused ?? await this.nameResults_(request) }
    }).then(({ stored, refused }) => {
      if (refused !== null) throw new Error(refused)
      return { stored }
    })
  }

  /**
   * Roots that go with the claims of stored entries (`PutContentBody.results`): each is kept as long as the contents of its entry are. The answer is why not,
   * where one lacks a node. Of an entry that isn't here, or whose contents are gone, nothing is kept.
   */
  async nameResults_({ logId, body: { results = [] } }: PutContentRequest): Promise<string | null> {
    if (!Array.isArray(results) || results.length > SUBMIT_BATCH_ENTRIES) throw new Error('CONTENT_INVALID')
    for (const result of results as readonly unknown[]) {
      const [domain, copy, roots] = Array.isArray(result) ? result as unknown[] : []
      if (typeof domain !== 'string' || typeof copy !== 'string' || !Array.isArray(roots) || roots.length > MAX_ENTRY_CONTENT || ![copy, ...roots as unknown[]].every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash))) throw new Error('CONTENT_INVALID')
      if ((await this.#parts.entries.storedCopy_(logId, domain, copy))?.entry === undefined) continue
      const absent = await this.absentContent_(logId, roots as string[])
      if (absent !== null) return `CONTENT_UNAVAILABLE:${absent.map(({ hash }) => hash).join(',')}: ${await this.#tellAbsent(absent)}`
      const namer = contentNamer.results(copy), all = [...new Set([...await this.#calls.get_<readonly string[]>(LogStoreKeys.contentNames(logId, namer)) ?? [], ...roots as string[]])]
      if (all.length <= MAX_ENTRY_CONTENT) await this.#parts.names.nameContent_(logId, namer, all)
    }
    return null
  }

  /**
   * Validate, authorize, meter, store and retain a `put_content` request inside the active service transaction. `refused`: a root
   * lacks a node. Then no root is kept, but the nodes that came stay, loose like any without a root, so nobody sends them twice.
   */
  async ingestContent_(request: PutContentRequest): Promise<{ readonly stored: number; readonly plainNodes: ReadonlyMap<string, Uint8Array>; readonly refused: string | null }> {
    const log = await this.#parts.logs.getLog_(request.logId, idOf(request.signer))
    const checked = await this.#parts.callers.checkRequest_(log, request, 'put_content', null)
    if (!checked.ok) throw new Error(`CONTENT_UNAUTHORIZED:${checked.reason}`)
    const body: unknown = request.body
    const rawCredential: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['credential'] : undefined
    let guest: { readonly account: string | null } | undefined
    if (!isLogHost(log.authority.hosts, checked.signerHex) && (!isJoined(log.authority, checked.signerHex) || !writesIn(log, log.authority, checked.signerHex, this.#parts.now()))) {
      guest = guestContentStanding(authorityGenesisOf(log.genesis), log.authority, checked.signerHex, rawCredential, this.#parts.now())
      if (guest === undefined) throw new Error('CONTENT_UNAUTHORIZED:REQUEST_UNAUTHORIZED:write')
    }
    const rawNodes: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['nodes'] : undefined
    const rawRoots: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['roots'] : undefined
    if (!Array.isArray(rawNodes) || !Array.isArray(rawRoots) || rawRoots.length > 4096) throw new Error('CONTENT_INVALID')
    const nodes: TransferredCasNode[] = []
    const plainNodes = new Map<string, Uint8Array>()
    let bytes = 0
    // A compressed node body (`encodeCasBody`) is inflated and hash-checked like a plain one.
    // The batch limit counts the bytes sent; what they inflate to has its own, larger bound.
    const inflate = { inflated: 0, max: LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES }
    for (const raw of rawNodes as unknown[]) {
      const n = raw as Partial<TransferredCasNode> | null
      if (n === null || typeof n !== 'object' || typeof n.hash !== 'string' || !/^[0-9a-f]{64}$/u.test(n.hash) || !(n.encoded instanceof Uint8Array)) {
        throw new Error('CONTENT_INVALID')
      }
      if (n.partition !== 'public') throw new Error('CONTENT_NOT_PUBLIC: private content travels sealed')
      let encoded: Uint8Array
      try { encoded = plainCasTransferBody(n.hash, n.encoded, this.#calls.callCas_.maxChunkBytes + 65_536, inflate) } catch { throw new Error('CONTENT_BATCH_TOO_LARGE') }
      bytes += n.encoded.byteLength
      nodes.push({ hash: n.hash, encoded, partition: 'public' })
      plainNodes.set(n.hash, encoded)
    }
    const roots = rawRoots as unknown[]
    // Match publishContent and getContent: a valid node cannot be split across batches.
    const limit = nodes.length === 1 ? this.#calls.callCas_.maxChunkBytes + 65_536 : LOG_SERVICE_CONTENT_BATCH_BYTES
    if (bytes > limit) throw new Error('CONTENT_BATCH_TOO_LARGE')
    const rootHashes: string[] = []
    for (const r of roots) {
      if (typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) throw new Error('CONTENT_INVALID')
      rootHashes.push(r)
    }
    // A guest's upload counts like a guest's entry: without it, anyone a log lets write as a guest could store and retain content without bound
    if (guest !== undefined && (nodes.length > 0 || rootHashes.length > 0)) {
      const domains = log.authority.began.records.filter(d => domainLabel(d) === 'public').map(d => d.domain)
      const refused = this.#parts.admission.countGuest_(log, domains, { key: checked.signerHex, account: guest.account, bytes: 0 })
      if (refused !== null && !refused.ok) throw new Error(`CONTENT_RATE_LIMITED:${refused.code}`)
    }
    // What of them is no node the store refuses next
    const sent = new Map(nodes.map(n => [n.hash, casNodeView(n.encoded)] as const))
    if (nodes.length > 0) await this.#calls.callCas_.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))
    await this.#parts.names.foundContent_(request.logId, nodes.map(n => n.hash))
    this.#parts.names.lacksNoMore_(request.logId, nodes.flatMap(n => (sent.get(n.hash)!.links.length === 0 ? [n.hash] : [])))
    // A leaf is whole at once; an internal node once its graph is checked, under a root.
    const marks = await this.#calls.getMany_<ContentMark>(nodes.map(n => LogStoreKeys.content(request.logId, n.hash)))
    for (const [i, { hash }] of nodes.entries()) {
      const [state, uses, kept] = marks[i] ?? NO_CONTENT
      if (state === ContentState.NONE) this.#calls.put_(LogStoreKeys.content(request.logId, hash), [sent.get(hash)!.links.length === 0 ? ContentState.LEAF : ContentState.NODE, uses, kept] satisfies ContentMark)
    }
    // Each root must have its full graph here, sent now or held before: it is then marked whole,
    // so `holdsContent` and future CoW deltas recognize it in O(1). Roots missing a
    // node are refused (`CONTENT_UNAVAILABLE:<hash>,…`): kept, they would be named held while a reader
    // finds the node missing.
    const absent = await this.absentContent_(request.logId, rootHashes, sent)
    if (absent === null) await this.#parts.names.keepRoots_(request.logId, rootHashes)
    // The rest is loose until a root takes it in
    const loose = (await this.#calls.getMany_<ContentMark>(nodes.map(n => LogStoreKeys.content(request.logId, n.hash)))).flatMap((m, i) => (m !== null && m[1] === 0 && m[2] === 0 ? [nodes[i]!.hash] : []))
    if (loose.length > 0) this.#calls.put_(LogStoreKeys.looseContent(this.#parts.now(), request.logId, loose[0]!), loose)
    return { stored: nodes.length, plainNodes, refused: absent === null ? null : `CONTENT_UNAVAILABLE:${absent.map(({ hash }) => hash).join(',')}: ${await this.#tellAbsent(absent)}` }
  }

  /**
   * The nodes under `roots` that the log lacks and shared content doesn't vouch for (at most `MAX_ABSENT_NAMED`, the upper
   * ones first), or null when all of it is held. The one rule for every request that names roots: `putContent`, and each entry
   * that declares some. Whoever is told of a node here sends it (`NamedContent`), and fetches it first where it only knows the
   * link: `getContent` also serves shared nodes that nobody vouches for yet, as of an image that is still being put there.
   *
   * Leaf nodes (0 links) are marked on upload, and verified roots and their internal subtrees are marked `WHOLE` in
   * `LogStoreKeys.content`, so incremental CoW updates (e.g. a few dirty 4 KiB pages of a Merkle RAM tree) never re-read
   * unchanged leaves or already-complete subtrees. Shared content (`content`) is asked in batch before the log's own
   * marks, so OS images, kits, and public parent lineage nodes skip per-key miss I/O.
   */
  async absentContent_(logId: string, roots: readonly string[], sent?: ReadonlyMap<string, NodeRead>): Promise<readonly [AbsentNode, ...AbsentNode[]] | null> {
    const todo = [...new Set(roots)], linkedBy = new Map<string, string | null>(todo.map(root => [root, null])), absent: AbsentNode[] = []
    if (todo.length === 0) return null
    const lost = await this.#parts.names.lost_(logId), wrong = await this.vouchedWrongly_(lost)
    const whole = new Map<string, NodeRead>(), back: string[] = []
    for (let at = 0; at < todo.length && absent.length < MAX_ABSENT_NAMED;) {
      const frontier = todo.slice(at, at + CONTENT_WALK_PARALLEL)
      at += frontier.length
      const read = new Map<string, NodeRead>()
      const asked = frontier.filter(hash => { const node = sent?.get(hash); if (node !== undefined) read.set(hash, node); return node === undefined })
      const flags = await this.#parts.names.sharedManyWhole_(asked), vouched = new Set(asked.filter((_, i) => flags[i]))
      const rest = wrong ? asked : asked.filter(hash => !vouched.has(hash))
      const marks = await this.#calls.getMany_<ContentMark>(rest.map(hash => LogStoreKeys.content(logId, hash)))
      const open = rest.map((hash, i) => ({ hash, state: marks[i]?.[0] ?? ContentState.NONE })).filter(({ hash, state }) => !heldWhole(state, hash, lost))
      for (const [hash, node] of await readNodes(this.#parts.content.readOwn_, open.filter(({ hash, state }) => state !== ContentState.NONE && !lost.has(hash)).map(({ hash }) => hash))) read.set(hash, node)
      const elsewhere = open.filter(({ hash }) => !read.has(hash))
      // Vouched for one by one, but not as a graph any more (`wrong`): these are gone through where they are
      for (const [hash, node] of await readNodes(this.#parts.shared?.read, elsewhere.filter(({ hash }) => vouched.has(hash)).map(({ hash }) => hash))) {
        read.set(hash, node)
        if (lost.has(hash)) back.push(hash)
      }
      for (const { hash, state } of elsewhere) {
        if (read.has(hash) || absent.length >= MAX_ABSENT_NAMED) continue
        let root = hash
        for (let above = linkedBy.get(root); above != null; above = linkedBy.get(root)) root = above
        absent.push({ hash, root, linkedBy: linkedBy.get(hash) ?? null, inLog: state === ContentState.NONE ? 'never stored' : 'stored once, its bytes are gone', vouched: vouched.has(hash) })
      }
      for (const hash of frontier) {
        const node = read.get(hash)
        if (node === undefined || node.links.length === 0) continue
        whole.set(hash, node)
        for (const link of node.links) if (!linkedBy.has(link)) { linkedBy.set(link, hash); todo.push(link) }
      }
    }
    if (absent.length > 0) return absent as [AbsentNode, ...AbsentNode[]]
    await this.#parts.names.foundContent_(logId, back)
    await this.#parts.names.markWhole_(logId, whole)
    return null
  }

  /** What is missing and where this host looked, in words for whoever has to find out why. */
  async #tellAbsent([{ hash, root, linkedBy, inLog, vouched }, ...more]: readonly [AbsentNode, ...AbsentNode[]]): Promise<string> {
    const shared = this.#parts.shared === null ? 'there is none' : vouched ? 'vouched for and not there'
      : (await readNodes(this.#parts.shared.read, [hash])).size > 0 ? 'there, but not vouched for with all it links' : 'not there'
    return `${hash}${linkedBy === null ? '' : `, linked by ${linkedBy === root ? '' : `${linkedBy} under `}${root}`}, is missing (in the log: ${inLog}; in shared content: ${shared})${more.length > 0 ? `, and ${more.length} more` : ''}`
  }

  async contentUnavailable_(id: string, absent: readonly [AbsentNode, ...AbsentNode[]]): Promise<ContentUnavailable> {
    return { ok: false, code: 'CONTENT_UNAVAILABLE', missing: absent.map(({ hash }) => hash), reason: `entry ${id} declares content ${absent[0].root}: ${await this.#tellAbsent(absent)}` }
  }

  /**
   * Shared content vouched for a node it couldn't give (`ServiceContentNames.loseContent_`): what it says of whole graphs doesn't hold here.
   * Until that node is back it counts for nothing, and the graphs are gone through.
   */
  async vouchedWrongly_(lost: ReadonlySet<string>): Promise<boolean> {
    return lost.size > 0 && (await this.#parts.names.sharedManyWhole_([...lost])).includes(true)
  }
}

/** What of it is called on a `LogService`. */
export type ServiceContentUploadsCalls = Pick<ServiceContentUploads, 'putContent'>
