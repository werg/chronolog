import type { CasMirrorClient } from './cas-mirror.js'
import { normalizeVerifiedCasNode, type MirrorCasNode } from './cas-node-normalize.js'
import { ContentBrokenError, contentRootOf, isPrivateContentReference, type BlobReference, type ContentPutInput, type ContentPutOptions } from './content-bytes.js'
import type { ApplicationContent, ContentGetOptions } from './content.js'
import { domainLabel } from './domain-records.js'
import type { LogBoot } from './log-application-boot.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { LogLife } from './log-application-life.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogRights } from './log-application-rights.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { DomainLogGenesis, LogPrincipalIdentity, LogServiceApi, LogSession } from './log-session.js'
import { ROOT_TOPIC, throwHostFault } from '@chronolog/canonical'
import { importSigningPrivateKey } from '@chronolog/protocol'
import { readBlobDag, type BytesStore, type ContentAddressedStore } from '@chronolog/records'

/** Roots per `publishContent` when a sync sends content that waited (a service takes up to 4096). */
const PUBLISH_ROOTS_PER_REQUEST = 1_024

/**
 * A content mirror over the log service's public content (`getContent`, asked through `request`:
 * the session's shared requests): ciphertext for private content.
 */
function logContentMirror(request: (hashes: readonly string[]) => ReturnType<LogServiceApi['getContent']>, logId: string): CasMirrorClient {
  const MAX_BATCH = 8
  type Read = { hash: string; resolve(node: MirrorCasNode | null): void; reject(error: unknown): void }
  const inFlight = new Map<string, Promise<MirrorCasNode | null>>()
  let pending: Read[] = []

  const fetchBatch = async (batch: Read[]) => {
    try {
      while (batch.length > 0) {
        const { nodes, absent } = await request(batch.map(r => r.hash))
        const budget = { inflated: 0 }
        const remaining: Read[] = []
        for (const read of batch) {
          const node = nodes.find(n => n.hash === read.hash)
          if (node !== undefined) {
            const bytes = normalizeVerifiedCasNode(read.hash, node.encoded, undefined, budget)
            read.resolve(bytes === null ? null : { hash: read.hash, bytes })
          } else if (absent.includes(read.hash)) read.resolve(null)
          else remaining.push(read) // The byte cap stopped this answer before this hash.
        }
        if (remaining.length === batch.length) throw new Error('CONTENT_FETCH_NO_PROGRESS')
        batch = remaining
      }
    } catch (error) {
      for (const read of batch) read.reject(error)
    }
  }
  const flush = () => {
    const reads = pending
    pending = []
    // Sort before splitting so the same set of reads gives the same cache keys in any arrival order.
    reads.sort((a, b) => a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0)
    for (let i = 0; i < reads.length; i += MAX_BATCH) void fetchBatch(reads.slice(i, i + MAX_BATCH))
  }
  const unsupported = () => Promise.reject(new Error('LOG_CONTENT_MIRROR_READ_ONLY'))
  return {
    baseUrl: `log:${logId}`,
    fetchNode(hash) {
      const existing = inFlight.get(hash)
      if (existing !== undefined) return existing
      const read = new Promise<MirrorCasNode | null>((resolve, reject) => {
        pending.push({ hash, resolve, reject })
        if (pending.length === 1) queueMicrotask(flush)
      }).finally(() => inFlight.delete(hash))
      inFlight.set(hash, read)
      return read
    },
    async fetchSubgraph(hash) {
      const got = await request([hash])
      const budget = { inflated: 0 }
      return got.nodes.flatMap(n => {
        const bytes = normalizeVerifiedCasNode(n.hash, n.encoded, undefined, budget)
        return bytes === null ? [] : [{ hash: n.hash, bytes }]
      })
    },
    pushNode: unsupported,
    pushSubgraph: unsupported,
  }
}

export const rootOf = (ref: BlobReference | string): string => (typeof ref === 'string' ? ref : contentRootOf(ref))

export interface LogContentGetOptions extends ContentGetOptions {
  /** First byte to read (public blobs). */
  readonly offset?: number
  /** Bytes to read from `offset` (public blobs). */
  readonly length?: number
}

export interface LogContentPutOptions extends ContentPutOptions {
  /**
   * The topic it is for: without a `visibility` it is as public as what is written there, and private content is for the readers of that topic's domain
   * (unless `group` names others). Without a topic it is private, for the readers of the log's first private domain.
   */
  readonly topic?: string
}

/** The content store and where it finds what this device lacks: what a session uses once it stores or reads content. */
export const contentCode = () => Promise.all([import('./content.js'), import('./content-mirror.js')])

/** Content of a log: put here and on the log service (ciphertext for private content), read from either. */
export interface LogContent {
  put(input: ContentPutInput, options?: LogContentPutOptions): Promise<BlobReference>
  /** Resolve the default content visibility (`'public'` | `'private'`) of what is written to `topic` (by default the root). */
  visibilityFor(topic?: string): 'public' | 'private'
  /**
   * The bytes of public or private content. With `offset` or `length` (public blobs only), just
   * those bytes, fetching only the nodes on their path: a file's header costs a few small nodes,
   * not the file. A range past the end returns fewer bytes.
   */
  get(target: BlobReference | string, options?: LogContentGetOptions): Promise<Uint8Array | null>
  /** Whether the content is here or on the log service; asks the service for its root node only. */
  has(target: BlobReference | string): Promise<boolean>
  pin(target: BlobReference | string): Promise<void>
  unpin(target: BlobReference | string): Promise<void>
  isPinned(target: BlobReference | string): Promise<boolean>
  /** Content put here and not yet on the log service (retried on every sync). */
  readonly unpublished: number
  /** The content store of this device. Its code loads after the session opened, or with its first use. */
  store(): Promise<ApplicationContent>
}

/** What `LogContentStore` works with. */
export interface LogContentStoreParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly cas: ContentAddressedStore
  readonly options: Pick<OpenLogApplicationOptions, 'host'>
  readonly life: LogLife
  readonly boot: Pick<LogBoot, 'needed_'>
  readonly rights: Pick<LogRights, 'can'>
  readonly starts: Pick<LogCheckpointStarts, 'installing_' | 'reading_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly sync: Pick<LogSync, 'caughtUp' | 'running_'>
}

/** The content of a log for an application: kept on this device and on the service, where what could not be sent waits. */
export class LogContentStore {
  readonly #parts: LogContentStoreParts
  readonly #session: LogSession

  constructor(parts: LogContentStoreParts) {
    this.#parts = parts
    this.#session = parts.session
    this.api_ = this.#makeApi()
    parts.session.setPrivateContentBridge({
      get: async ref => {
        const target = ref as unknown as Parameters<LogContent['get']>[0]
        // Nothing a reference can be: the same on every device
        if (target === null || typeof target !== 'object' || !/^[0-9a-f]{64}$/u.test(String(rootOf(target)))) throw new ContentBrokenError(new Error('CONTENT_REFERENCE_INVALID'))
        return this.#get(target)
      },
    })
  }

  readonly api_: LogContent
  /** The store of this device, once it was used first (`store`). */
  #made: ApplicationContent | null = null
  #making: Promise<ApplicationContent> | null = null
  #closed = false
  /** Roots put here that the service does not have yet. */
  readonly #unpublished = new Set<string>()
  #publishError: string | null = null

  /** Why content put here last failed to reach the service, while some still waits. */
  get error_(): string | null { return this.#publishError }

  /** The content store of this device. Its code loads after the session opened, or with its first use. */
  store_(): Promise<ApplicationContent> {
    if (this.#making !== null) return this.#making
    if (this.#closed) return Promise.reject(new Error('CONTENT_CLOSED'))
    const making = this.#make().then(content => this.#made = content)
    this.#making = making
    // Its code could not be loaded: the next use asks for it again
    making.catch(() => { if (this.#making === making) this.#making = null })
    return making
  }

  async #make(): Promise<ApplicationContent> {
    const session = this.#session, cas = this.#parts.cas, store = this.#parts.store, identity = this.#parts.identity, host = this.#parts.options.host, logId = this.#parts.genesis.logId
    const [[{ ApplicationContent: Content }, { casMirrorContentSource }], contentKey] = await Promise.all([contentCode(), importSigningPrivateKey(identity.signingSeed, false)])
    const content = new Content({
      store,
      cas,
      identity: { publicKey: identity.publicKeyHex, privateKey: contentKey },
      storageId: `log:${logId}`,
      authority: {
        applicationId: logId,
        // A log with public domains is readable by anyone (a signed-out visitor reads its public
        // content, a public checkpoint among it); private content still needs the group's key.
        // While starting from checkpoints the authority is not pulled yet: the group key the boot
        // answer's lockbox gave is what opens a private bundle
        isReader: pk => this.#parts.rights.can('read', { who: pk }) || this.#parts.starts.reading_ || session.domains.some(d => domainLabel(d) === 'public'),
        currentEpoch: group => {
          const g = group ?? this.#defaultGroup()
          return g === undefined ? null : session.authority?.latest().registers.groups.get(g)?.currentEpoch ?? null
        },
        epochKey: (epoch, group) => {
          const g = group ?? this.#defaultGroup()
          return g === undefined ? null : session.getGroupKey(g, epoch)?.key ?? null
        },
      },
    })
    content.attachSource('log', casMirrorContentSource([logContentMirror(hashes => session.host !== null
      ? session.requestContent(hashes)
      : host != null
        ? session.askable(hashes).then(names => host.getContent(logId, names, { encodings: ['deflate-raw'] }))
        : Promise.resolve({ nodes: [], absent: [...hashes] }), logId)]))
    return content
  }

  #defaultGroup(): string | undefined {
    return domainLabel(this.#session.domains.find(d => domainLabel(d) !== 'public')) ?? this.#session.authority?.latest().registers.groups.keys().next().value
  }

  /** Directly once it is there: a caller may use its buffer again as soon as `put` returned. */
  #inStore<T>(work: (store: ApplicationContent) => Promise<T>): Promise<T> {
    return this.#made === null ? this.store_().then(work) : work(this.#made)
  }

  async #publish(root: string): Promise<void> {
    this.#unpublished.add(root)
    try {
      await this.#session.publishContent([root])
      this.#unpublished.delete(root)
    } catch (error) {
      // Keep the durable local write and retry on sync. A concurrent sync
      // may already have published this root while the upload was pending.
      if (this.#parts.life.closed || !this.#unpublished.has(root)) return
      const message = error instanceof Error ? error.message : String(error)
      if (this.#publishError === message) return
      this.#publishError = message
      this.#parts.status.emit_()
      return
    }
    if (!this.#parts.life.closed && !this.#unpublished.size && this.#publishError !== null) {
      this.#publishError = null
      this.#parts.status.emit_()
    }
  }

  /** What waited (put offline, or refused) goes in few requests, not one per root. */
  async publishWaiting_(): Promise<void> {
    const waiting = [...this.#unpublished]
    for (let i = 0; i < waiting.length; i += PUBLISH_ROOTS_PER_REQUEST) {
      const roots = waiting.slice(i, i + PUBLISH_ROOTS_PER_REQUEST)
      await this.#session.publishContent(roots)
      for (const root of roots) this.#unpublished.delete(root)
    }
    if (!this.#unpublished.size) this.#publishError = null
  }

  #visibilityFor(name = ROOT_TOPIC): 'public' | 'private' {
    return domainLabel(this.#session.peerDomain(this.#session.domainOf(name))) === 'public' ? 'public' : 'private'
  }

  /** A new device has no state yet that says where the content lies: that comes with the first sync. */
  async #whenNamed<T>(ask: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    try { return await ask() } catch (error) {
      if ((error as { readonly code?: unknown } | null)?.code !== 'CONTENT_MISSING' || !(this.#parts.boot.needed_ || this.#parts.sync.running_ !== null || this.#parts.starts.installing_ !== null)) throw error
      await (await import('./private-content.js')).unlessEnded(this.#parts.sync.caughtUp(), [this.#parts.life.signal, ...signal === undefined ? [] : [signal]])
      return ask()
    }
  }

  #makeApi(): LogContent {
    const count = (): number => this.#unpublished.size
    return {
      visibilityFor: name => this.#visibilityFor(name),
      put: (input, options) => this.#put(input, options),
      get: (target, options) => this.#get(target, options),
      has: target => this.#has(target),
      pin: target => this.#inStore(store => store.pin(target)),
      unpin: target => this.#inStore(store => store.unpin(target)),
      isPinned: target => this.#inStore(store => store.isPinned(target)),
      get unpublished() { return count() },
      store: () => this.store_(),
    }
  }

  async #put(input: ContentPutInput, putOptions?: LogContentPutOptions): Promise<BlobReference> {
    const { topic, ...given } = putOptions ?? {}, visibility = given.visibility ?? (topic === undefined ? 'private' : this.#visibilityFor(topic))
    const label = topic === undefined || visibility === 'public' || given.group !== undefined ? undefined : domainLabel(this.#session.peerDomain(this.#session.domainOf(topic)))
    const resolved = { ...given, visibility, ...(label === undefined || label === 'public' || label === this.#defaultGroup() ? {} : { group: label }) }
    const bytes = this.#made === null && input instanceof Uint8Array ? input.slice() : input
    const ref = await this.#inStore(store => store.put(bytes, resolved))
    if (putOptions?.publish === 'background') {
      void this.#publish(rootOf(ref))
    } else {
      await this.#publish(rootOf(ref))
    }
    return ref
  }

  async #get(target: BlobReference | string, getOptions?: LogContentGetOptions): Promise<Uint8Array | null> {
    if (target && typeof target === 'object' && !('id' in target) && (target as { visibility?: unknown }).visibility === 'private' && typeof (target as { hash?: unknown }).hash === 'string') {
      // What a program of a private domain wrote: its states say where that lies for their readers
      const { hash } = target as { hash: string }
      const cut = (bytes: Uint8Array) => bytes.subarray(getOptions?.offset ?? 0, getOptions?.length === undefined ? undefined : (getOptions.offset ?? 0) + getOptions.length)
      const local = await readBlobDag(this.#parts.cas, hash, 'private').catch((error: unknown) => { throwHostFault(error); return null })
      if (local !== null) return cut(local)
      if (getOptions?.localOnly === true) return null
      await this.#whenNamed(() => this.#session.fetchContent([hash]), getOptions?.signal)
      const read = await readBlobDag(this.#parts.cas, hash, 'private')
      return read === null ? null : cut(read)
    }
    if (getOptions?.offset !== undefined || getOptions?.length !== undefined) {
      if (isPrivateContentReference(target)) throw new Error('CONTENT_RANGE_PUBLIC_ONLY')
      const offset = getOptions.offset ?? 0
      // Without `length`, to the end (at most `maxBytes`)
      const length = getOptions.length ?? getOptions.maxBytes ?? Number.MAX_SAFE_INTEGER
      try {
        return await this.#whenNamed(() => this.#session.readContentRange(rootOf(target), offset, length, getOptions.localOnly, typeof target === 'object'), getOptions.signal)
      } catch (error) {
        if (getOptions.localOnly && error instanceof Error && error.message.startsWith('CONTENT_MISSING:')) return null
        throw error
      }
    }
    const local = await this.#inStore(store => store.get(target, { ...(getOptions ?? {}), localOnly: true }))
    if (local !== null || getOptions?.localOnly) return local
    // Fetch the content's nodes (and everything they link) from the log service, then read here;
    // a public blob's reference declares its size, so its progress has a total
    const total = typeof target === 'object' && target.profile === 'chronolog-blob-v2' ? target.bytes : undefined
    try {
      await this.#whenNamed(() => this.#session.fetchContent([rootOf(target)], undefined, { isPublic: typeof target === 'object', ...(total !== undefined ? { total } : {}) }), getOptions?.signal)
    } catch (error) {
      getOptions?.signal?.throwIfAborted()
      // The content store can have another source. A transport failure
      // is not evidence that the object is absent.
      const recovered = await this.#inStore(store => store.get(target, getOptions ?? {})).catch((other: unknown) => {
        // What the log answered says more than that this device lacks the content
        throw other instanceof ContentBrokenError || (error instanceof Error && error.message.startsWith('CONTENT_MISSING:')) ? other : error
      })
      if (recovered !== null || (error instanceof Error && error.message.startsWith('CONTENT_MISSING:'))) return recovered
      throw error
    }
    return this.#inStore(store => store.get(target, getOptions ?? {}))
  }

  /** Whether the log holds it: its root node alone answers, never what the root links. */
  async #has(target: BlobReference | string): Promise<boolean> {
    if (await this.#inStore(store => store.has(target))) return true
    try {
      await this.#whenNamed(() => this.#session.fetchContent([rootOf(target)], undefined, { links: false, isPublic: typeof target === 'object' }))
    } catch (error) {
      if (!(error instanceof Error && error.message.startsWith('CONTENT_MISSING:'))) throw error
    }
    // A private manifest is read here to answer; a public blob's root is enough
    return isPrivateContentReference(target) ? this.#inStore(store => store.has(target)) : (await this.#parts.cas.get(rootOf(target), 'public')) !== null
  }

  async close_(): Promise<void> {
    this.#closed = true
    await (await this.#making?.catch(() => null))?.close()
  }
}
