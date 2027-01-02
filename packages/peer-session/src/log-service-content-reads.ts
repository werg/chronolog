import type { ContentHost } from './content-host.js'
import type { SignedHostRequest } from './datalog-authority.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import { CONTENT_DROP_PARALLEL, heldWhole, lostIn } from './log-service-content-marks.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import type { ServiceContentUploads } from './log-service-content-uploads.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceStore } from './log-service-options.js'
import { type ContentMark, ContentState, decodeRecord, LogStoreKeys } from './log-session-storage.js'
import type { TransferredCasNode } from './log-session-types.js'
import { acceptsDeflate, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_SERVICE_CONTENT_CLOSURE_NODES, LOG_SERVICE_CONTENT_READ_AHEAD, LOG_SERVICE_CONTENT_READ_AHEAD_MAX, LOG_SERVICE_HOLDS_CONTENT_HASHES } from './log-session-wire-limits.js'
import { contentNamedIn } from '@chronolog/materializer/named-content'
import { decodeCasNode, readBytesMany, type TransferOutcome } from '@chronolog/records'

/** What a copy of a log takes (`LogService.copySize`). */
export interface CopySize {
  readonly bytes: number
  readonly named: readonly { readonly hash: string; readonly bytes: number | null }[]
}

const TRANSFER_CACHE_MAX_BYTES = 16 * 1024 * 1024

/** What `ServiceContentReads` works with. */
export interface ServiceContentReadsParts {
  readonly store: ServiceStore
  readonly shared: ContentHost | null
  readonly sharedWithAll: ContentHost | null
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'checkRequest_'>
  readonly logs: Pick<ServiceLogs, 'getLog_' | 'loaded_'>
  readonly names: Pick<ServiceContentNames, 'loseContent_' | 'sharedManyWhole_'>
  readonly uploads: Pick<ServiceContentUploads, 'vouchedWrongly_'>
}

/** Content given out. */
export class ServiceContentReads {
  readonly #parts: ServiceContentReadsParts
  readonly #calls: ServiceCallQueue
  /** Bounded LRU cache of immutable public CAS transfer bodies (deflated/plain + links) served by `getContent`. */
  readonly #transferCache = new Map<string, { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] }>()
  #transferCacheBytes = 0
  #transferGeneration = 0
  #transferIdentity: object | undefined
  #transferEpoch = -1n
  readonly #pendingTransfers = new Map<string, Promise<TransferOutcome>>()
  readonly readOwn_: ContentHost['read'] = (...asked) => this.#calls.callCas_.getTransferBodies(...asked)

  constructor(parts: ServiceContentReadsParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  invalidateTransfers_(): void {
    this.#transferGeneration++
    this.#transferCache.clear()
    this.#transferCacheBytes = 0
  }

  #transferCacheGet(key: string): { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] } | undefined {
    const hit = this.#transferCache.get(key)
    if (hit === undefined) return undefined
    this.#transferCache.delete(key)
    this.#transferCache.set(key, hit)
    return hit
  }

  #transferCacheSet(key: string, entry: { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] }): void {
    const size = entry.body.byteLength + 128 + entry.links.length * 64
    if (size > TRANSFER_CACHE_MAX_BYTES / 2) return
    const existing = this.#transferCache.get(key)
    if (existing !== undefined) {
      this.#transferCacheBytes -= existing.body.byteLength + 128 + existing.links.length * 64
      this.#transferCache.delete(key)
    }
    while (this.#transferCacheBytes + size > TRANSFER_CACHE_MAX_BYTES && this.#transferCache.size > 0) {
      const oldestKey = this.#transferCache.keys().next().value!
      const oldest = this.#transferCache.get(oldestKey)!
      this.#transferCacheBytes -= oldest.body.byteLength + 128 + oldest.links.length * 64
      this.#transferCache.delete(oldestKey)
    }
    this.#transferCache.set(key, entry)
    this.#transferCacheBytes += size
  }

  /**
   * What another copy of the log would take (signed `copy_size` request by whoever governs): `bytes` of its own, and apart from it the images
   * that its programs name and that it doesn't keep itself, each with its size where that is known. It reads all of the log's content once.
   */
  async copySize(request: SignedHostRequest<Record<string, never>>): Promise<CopySize> {
    const { logId } = request, hashes = await this.#calls.run_(async () => {
      const checked = await this.#parts.callers.checkRequest_(await this.#parts.logs.getLog_(logId), request, 'copy_size', 'govern')
      if (!checked.ok) throw new Error(checked.reason)
      return (await this.#calls.keysUnder_('content/')).flatMap(key => { const [, hash, holder] = key.split('/') as [string, string, string]; return holder === logId ? [hash] : [] })
    })
    const kept = new Set<string>(), named = new Set<string>()
    let bytes = 0
    for await (const { value } of this.#parts.store.iteratePrefix(LogStoreKeys.log(logId))) bytes += value.length
    for (let i = 0; i < hashes.length; i += CONTENT_DROP_PARALLEL) for (const [j, raw] of (await Promise.all(hashes.slice(i, i + CONTENT_DROP_PARALLEL).map(hash => this.#calls.callCas_.getRaw(hash, 'public')))).entries()) {
      if (raw === null) continue
      kept.add(hashes[i + j]!)
      bytes += raw.length
      for (const hash of contentNamedIn(decodeCasNode(raw).bytes)) named.add(hash)
    }
    const apart = [...named].filter(hash => !kept.has(hash)).sort(), sizes: (number | null)[] = []
    for (let i = 0; i < apart.length; i += LOG_SERVICE_HOLDS_CONTENT_HASHES) sizes.push(...await this.#sizes(this.#parts.shared, apart.slice(i, i + LOG_SERVICE_HOLDS_CONTENT_HASHES)))
    return { bytes, named: apart.map((hash, i) => ({ hash, bytes: sizes[i]! })) }
  }

  async #sizes(from: ContentHost | null, hashes: readonly string[]): Promise<readonly (number | null)[]> {
    return hashes.length === 0 ? [] : await from?.size?.(hashes) ?? hashes.map(() => null)
  }

  /** How many bytes the content that is given to anybody takes under each of `hashes`, or null where that isn't known. */
  async contentSize(hashes: readonly string[]): Promise<readonly (number | null)[]> {
    if (!Array.isArray(hashes) || hashes.length > LOG_SERVICE_HOLDS_CONTENT_HASHES || !hashes.every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash))) throw new Error('CONTENT_INVALID')
    return this.#sizes(this.#parts.sharedWithAll, hashes)
  }

  /**
   * Of `hashes`, the ones whose whole graph the log holds as content: a root or internal subtree
   * whose graph the log was found to hold (`contentComplete`), or one shared content holds whole.
   * A writer asks before it publishes (`LogSession.publishContent`) and sends nothing under a held
   * node. Read-only: runs concurrently outside `ServiceCallQueue.#queue` with parallel lookups.
   * Checks shared content (`content`) first so OS images, kits, and public parent lineage nodes resolve in
   * batch before querying per-log CAS storage for remaining hashes.
   */
  holdsContent(logId: string | null, hashes: readonly string[]): Promise<{ readonly held: readonly string[] }> {
    if (!Array.isArray(hashes) || hashes.length > LOG_SERVICE_HOLDS_CONTENT_HASHES) {
      return Promise.reject(new Error('CONTENT_INVALID'))
    }
    const unique: string[] = []
    const seen = new Set<string>()
    for (const hash of hashes) {
      if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash)) return Promise.reject(new Error('CONTENT_INVALID'))
      if (!seen.has(hash)) { seen.add(hash); unique.push(hash) }
    }
    return (async () => {
      if (logId === null) { const flags = await this.#parts.names.sharedManyWhole_(unique, this.#parts.sharedWithAll); return { held: unique.filter((_, i) => flags[i]) } }
      await this.#calls.awaitCommitted_()
      // Also of a log that another host is still filling
      if (!['open', 'filling'].includes(this.#parts.logs.loaded_.get(logId)?.state ?? '')) await this.#calls.run_(() => this.#parts.logs.getLog_(logId))
      if (unique.length === 0) return { held: [] }
      const lost = lostIn((await readBytesMany(this.#parts.store, [LogStoreKeys.lostContent(logId)]))[0] ?? null)
      const flags = await this.#parts.uploads.vouchedWrongly_(lost) ? [] : await this.#parts.names.sharedManyWhole_(unique), held = new Set(unique.filter((_, i) => flags[i]))
      const rest = unique.filter(hash => !held.has(hash))
      const marks = rest.length === 0 ? [] : await readBytesMany(this.#parts.store, rest.map(hash => LogStoreKeys.content(logId, hash)))
      for (const [i, hash] of rest.entries()) {
        const raw = marks[i] ?? null
        if (raw !== null && heldWhole(decodeRecord<ContentMark>(raw)[0], hash, lost)) held.add(hash)
      }
      return { held: unique.filter(hash => held.has(hash)) }
    })()
  }

  /**
   * Public content of a log by hash: the nodes held, and the hashes it does not hold. With
   * `encodings: ['deflate-raw']` a node stored compressed comes back as its compressed body
   * (`encodeCasBody`), which the caller inflates and hash-checks; the answer's byte budget counts
   * plain bytes either way. With `closure: true` the answer goes on, while its byte budget lasts,
   * with what the answered nodes link, breadth first (a node after the one linking it), so a
   * reader fetching a whole tree gets it in about one answer per budget; a linked node the log
   * does not hold is left out, never reported absent. With `links: true` each node says what it links,
   * for a caller that passes its body on without opening it.
   */
  getContent(
    logId: string | null,
    hashes: readonly string[],
    options?: { readonly encodings?: readonly string[]; readonly closure?: boolean; readonly links?: boolean; readonly maxBytes?: number; readonly signal?: AbortSignal },
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    return this.contentOf_(logId, hashes, options)
  }

  contentOf_(
    logId: string | null,
    hashes: readonly string[],
    options?: { readonly encodings?: readonly string[]; readonly closure?: boolean; readonly links?: boolean; readonly maxBytes?: number; readonly signal?: AbortSignal },
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    options?.signal?.throwIfAborted()
    return (async () => {
      await this.#calls.awaitCommitted_()
      options?.signal?.throwIfAborted()
      if (logId !== null && this.#parts.logs.loaded_.get(logId)?.state !== 'open') await this.#calls.run_(() => this.#parts.logs.getLog_(logId))
      if (!Array.isArray(hashes) || hashes.length > 4096) throw new Error('CONTENT_INVALID')
      const compression = acceptsDeflate(options) ? 'deflate-raw' : 'none', shared = logId === null ? this.#parts.sharedWithAll : this.#parts.shared
      const nodes: TransferredCasNode[] = []
      const absent: string[] = []
      const sent = new Set<string>()
      const linked: string[] = []
      let bytes = 0, plainBytes = 0
      // The log's own content first, then content shared beyond it (an admitted image)
      // With a closure, the node's links come with its body, from the one read that checks it
      type Got = { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] } | null
      const withLinks = (value: { readonly body: Uint8Array; readonly plainByteLength: number; readonly links?: readonly string[] } | null): Got =>
        value === null ? null : { body: value.body, plainByteLength: value.plainByteLength, links: value.links ?? [] }
      const outcome = (o: TransferOutcome): Got => { if (!o.ok) throw o.error; return withLinks(o.value) }
      const wantsLinks = options?.closure === true || options?.links === true
      const transferOptions = wantsLinks ? { links: true } : {}
      // The external image store has no revision signal. Share pending reads there,
      // but never use a log's private grant as evidence that the image contains a hash.
      const readTransfer = async (from: ContentHost['read'], batch: readonly string[]): Promise<readonly TransferOutcome[]> => {
        if (batch.length === 0) return []
        const local = from === this.readOwn_, cas = this.#calls.callCas_
        if (local && (cas.readCacheIdentity !== this.#transferIdentity || cas.sweepEpoch !== this.#transferEpoch)) {
          this.invalidateTransfers_()
          this.#transferIdentity = cas.readCacheIdentity
          this.#transferEpoch = cas.sweepEpoch
        }
        const generation = this.#transferGeneration
        const prefix = `${local ? generation : logId === null ? 'all' : 'shared'}:${compression}:${wantsLinks ? 1 : 0}:`
        const out = new Array<Promise<TransferOutcome>>(batch.length)
        const missing: string[] = []
        const indices: number[] = []
        for (const [i, hash] of batch.entries()) {
          const key = prefix + hash
          const hit = local ? this.#transferCacheGet(key) : undefined
          const pending = this.#pendingTransfers.get(key)
          if (hit !== undefined) out[i] = Promise.resolve({ ok: true, value: hit })
          else if (pending) out[i] = pending
          else { missing.push(hash); indices.push(i) }
        }
        if (missing.length) {
          const fresh = from(missing, compression, transferOptions)
          for (const [j, hash] of missing.entries()) {
            const key = prefix + hash
            const read = fresh.then(results => {
              const result = results[j]!
              if (local && generation === this.#transferGeneration && result.ok && result.value !== null) {
                this.#transferCacheSet(key, withLinks(result.value)!)
              }
              return result
            }).finally(() => { this.#pendingTransfers.delete(key) })
            this.#pendingTransfers.set(key, read)
            out[indices[j]!] = read
          }
        }
        return Promise.all(out)
      }
      /**
       * Read `batch` in one go: shared immutable content first (zero child-store 404 misses on
       * forks and host-admitted images), then one batched grant check (`getMany`) and batch read
       * from this log's own store for whatever remains. Each hash has its own outcome.
       */
      const lookupMany = (batch: readonly string[]): Map<string, Promise<Got>> => {
        const resolved = (async () => {
          options?.signal?.throwIfAborted()
          const sharedOut = new Map<string, TransferOutcome>()
          if (shared !== null) {
            const theirs = await readTransfer(shared.read, batch)
            batch.forEach((hash, i) => {
              const item = theirs[i]!
              if (!item.ok || item.value !== null) sharedOut.set(hash, item)
            })
          }
          options?.signal?.throwIfAborted()
          const unshared = shared === null ? batch : batch.filter(hash => sharedOut.get(hash)?.ok !== true)
          const own = new Map<string, TransferOutcome>()
          if (unshared.length > 0 && logId !== null) {
            const marks = await readBytesMany(this.#parts.store, unshared.map(hash => LogStoreKeys.content(logId, hash)))
            options?.signal?.throwIfAborted()
            const owned = unshared.filter((_, i) => marks[i] !== null && decodeRecord<ContentMark>(marks[i]!)[0] !== ContentState.NONE)
            if (owned.length > 0) {
              const mine = await readTransfer(this.readOwn_, owned)
              owned.forEach((hash, i) => own.set(hash, mine[i]!))
              const gone = owned.filter((_, i) => { const item = mine[i]!; return item.ok && item.value === null })
              if (gone.length > 0) await this.#calls.run_(() => this.#parts.names.loseContent_(logId, gone)).catch(() => undefined)
            }
            // Shared content that vouches for a node and doesn't have it: then the word on what lies above it is wrong too
            const strange = shared === null ? [] : unshared.filter(hash => !owned.includes(hash)), vouched = await this.#parts.names.sharedManyWhole_(strange)
            const gaps = strange.filter((_, i) => vouched[i])
            if (gaps.length > 0) await this.#calls.run_(() => this.#parts.names.loseContent_(logId, gaps, true)).catch(() => undefined)
          }
          return { sharedOut, own }
        })()
        const out = new Map<string, Promise<Got>>()
        for (const hash of batch) {
          const got = resolved.then(({ sharedOut, own }) => {
            const theirs = sharedOut.get(hash), item = own.get(hash) ?? theirs
            // Where shared content fails, the log may have the node itself
            return item === undefined ? null : outcome(item.ok && item.value === null && theirs !== undefined ? theirs : item)
          })
          got.catch(() => {})
          out.set(hash, got)
        }
        return out
      }
      // Reads go out in batches from the node the answer takes next when it is not read yet: a
      // store a round trip away (a host's object store) is read in a few round trips, a batch in
      // one call (`getMany`), while the answer is still made one node after another, so it is the
      // same nodes in the same order with the same cut-off. A batch is LOG_SERVICE_CONTENT_READ_AHEAD
      // nodes until the answer has taken that many; then what the budget has left, by the nodes
      // taken so far, and half as much again (at most LOG_SERVICE_CONTENT_READ_AHEAD_MAX), so a
      // 2 MiB answer of nodes of varied sizes is mostly two batches (the margin is what a third
      // round trip would cost). A read the answer never reaches (past its budget) is dropped, its
      // failure too.
      const reads = new Map<string, Promise<Got>>()
      const budgetBytes = options?.maxBytes !== undefined && Number.isFinite(options.maxBytes) && options.maxBytes > 0
        ? Math.min(LOG_SERVICE_CONTENT_BATCH_BYTES, Math.floor(options.maxBytes))
        : LOG_SERVICE_CONTENT_BATCH_BYTES
      const readAhead = (upcoming: readonly string[], from: number) => {
        if (reads.has(upcoming[from]!)) return
        const left = nodes.length < LOG_SERVICE_CONTENT_READ_AHEAD ? LOG_SERVICE_CONTENT_READ_AHEAD
          : Math.ceil(Math.min((budgetBytes - bytes) / bytes, (LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES - plainBytes) / plainBytes) * nodes.length * 3 / 2)
        const size = Math.min(LOG_SERVICE_CONTENT_READ_AHEAD_MAX, Math.max(LOG_SERVICE_CONTENT_READ_AHEAD, left))
        const batch: string[] = []
        for (let at = from; at < upcoming.length && batch.length < size; at++) {
          const hash = upcoming[at]!
          if (sent.has(hash) || reads.has(hash) || batch.includes(hash) || typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash)) continue
          batch.push(hash)
        }
        if (batch.length > 0) for (const [hash, got] of lookupMany(batch)) reads.set(hash, got)
      }
      const add = async (hash: string): Promise<'added' | 'absent' | 'full'> => {
        if (!reads.has(hash)) for (const [h, got] of lookupMany([hash])) reads.set(h, got)
        const got = await reads.get(hash)!
        options?.signal?.throwIfAborted()
        if (got === null) return 'absent'
        if (nodes.length > 0 && (bytes + got.body.byteLength > budgetBytes ||
          plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES)) return 'full'
        // The transport may mutate or transfer the returned buffer.
        nodes.push({ hash, encoded: new Uint8Array(got.body), partition: 'public', ...(options?.links === true ? { links: got.links } : {}) })
        sent.add(hash)
        bytes += got.body.byteLength
        plainBytes += got.plainByteLength
        if (options?.closure === true) for (const link of got.links) if (linked.length < 16 * LOG_SERVICE_CONTENT_CLOSURE_NODES) linked.push(link)
        return 'added'
      }
      for (const [index, hash] of hashes.entries()) {
        if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash)) throw new Error('CONTENT_INVALID')
        if (sent.has(hash)) continue
        readAhead(hashes, index)
        const added = await add(hash)
        if (added === 'absent') absent.push(hash)
        if (added === 'full') return { nodes, absent }
      }
      // Bounded by the byte budget, and by the node count a 2 MiB answer of small nodes reaches.
      for (let at = 0; at < linked.length && nodes.length < hashes.length + LOG_SERVICE_CONTENT_CLOSURE_NODES; at++) {
        const hash = linked[at]!
        if (sent.has(hash)) continue
        readAhead(linked, at)
        if (await add(hash) === 'full') break
      }
      return { nodes, absent }
    })()
  }

  hasCasNode(hash: string): Promise<boolean> {
    return this.#calls.run_(async () => (await this.#parts.store.get(`cas/pub/${hash}`)) !== null)
  }
}

/** What of it is called on a `LogService`. */
export type ServiceContentReadsCalls = Pick<ServiceContentReads, 'copySize' | 'contentSize' | 'holdsContent' | 'getContent' | 'hasCasNode'>
