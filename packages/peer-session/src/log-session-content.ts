import { type ContentAddressedStore, decodeCasNode, encodeCasNode, openBlobDagSync, plainCasTransferBodies, plainCasTransferBody, streamDecodeCasPack, trustedCasNodeLinks } from '@chronolog/records'
import { casNodeNamed, type ContentFetchLimits } from './content-limits.js'
import { UnnamedContent } from './content-unnamed.js'
import { type ContentProgress, ContentProgressEmitter, ContentReadProgress } from './log-content-progress.js'
import type { LogHost } from './log-hosts.js'
import type { ContentAnswer, LogServiceApi } from './log-service-runtime.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { BlobAsked } from './process-prefetch.js'
import { type PublicName, publicNames } from './public-name.js'
import { SharedRequest } from './shared-request.js'

const CAS_HEX = /^[0-9a-f]{64}$/u

/** Hashes per ask of a fallback content source (a peer's `node-want` takes 64). */
const CONTENT_SOURCE_HASHES = 64

/** What a pack brought (`#tryFetchPackInto`). */
interface PackFetched {
  readonly complete: boolean
  readonly fetchedCount: number
  readonly allHashes: readonly string[]
  readonly frontier: readonly string[]
}

/** Nodes of a pack that came and are stored: of how many bytes were new here, and what each holds and links. */
interface PackArrived { readonly newBytes: number; readonly nodes: readonly { readonly hash: string; readonly size: number; readonly links: readonly string[] }[] }

/** A pack on its way into `cas`. */
interface PackComing { readonly cas: ContentAddressedStore; readonly host: LogServiceApi; readonly request: SharedRequest<PackFetched | null, PackArrived> }

/** Packs that one read has under way at once: connections to a host over HTTP/1 are few, and other reads need theirs. */
const PACKS_AT_ONCE = 3

/** How `LogSession` fetches the nodes under some hashes. */
interface NodeFetchOptions {
  readonly onBytes?: (bytes: number) => void
  readonly signal?: AbortSignal
  /** Once it aborts, the requests in flight end and no other is sent (`IdlePrefetcher.preempt`). */
  readonly yielded?: AbortSignal
  readonly links?: false
  readonly closure?: false | 'adaptive'
  /** Idle prefetch's own: no demand read, so it does not preempt idle prefetch. */
  readonly idle?: true
  /** Priority of the idle prefetch job: `active`/`explicit` jobs use bounded parallelism. */
  readonly idlePriority?: 'active' | 'explicit' | 'advice' | 'image' | 'programs' | 'content'
  /** Best-effort batch (e.g. read-ahead): store every available node without throwing on unavailable neighbours. */
  readonly bestEffort?: true
  /** Cap a single closure fetch to this many encoded bytes and stop after one round (cold SQLite root fault). */
  readonly maxBytes?: number
}

/** What `SessionContent` uses of the session. */
export interface SessionContentParts extends Pick<SessionBase, 'logId' | 'modulePrograms' | 'now' | 'states'> {
  readonly host: Pick<SessionHost, 'alsoHosts_' | 'at_' | 'firstHost_' | 'host' | 'metered_' | 'noteHostFault_' | 'watch_'>
  readonly idle: Pick<SessionIdle, 'idleRequests_' | 'reading_'>
  readonly programs: Pick<SessionPrograms, 'takeStandardPrograms'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly work: Pick<SessionFoldWork, 'privateDomains'>
  readonly peers: Pick<SessionPeerAccess, 'bodyPeers_'>
  readonly domains: Pick<SessionDomains, 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_'>
}

/** Fetching content by its hash: from the host, other hosts, and peers. */
export class SessionContent {
  readonly #parts: SessionContentParts

  constructor(parts: SessionContentParts) {
    this.#parts = parts
  }

  readonly contentProgress_ = new ContentProgressEmitter()

  /**
   * Hear how far each cold content read is (`ContentProgress`): a blob read whole
   * (`fetchContent`, `app.content.get`) or a tree a run reads whole (a package a fold fetches).
   * Reports come at most every 100 ms per read, and once more when it ends (`done`). Reads of
   * single nodes (a page, a range) and reads of held content report nothing. Display only: no
   * fold, hash or replay sees it. Returns the unsubscribe.
   */
  onContentProgress(listener: (progress: ContentProgress) => void): () => void {
    return this.contentProgress_.on(listener)
  }

  /** Asks the service for those of `hashes` whose names it knows. The others count as absent. */
  #askContentNamed(hashes: readonly string[]): Promise<ContentAnswer> {
    return this.#parts.states.askNamed(hashes, names => this.#getContentOnce(names))
  }

  /**
   * Fetch public content of the log (and everything it links) into the module store. Throws
   * `CONTENT_MISSING` when the host does not hold a node. With explicit limits, validates the
   * entire reachable graph, including cached roots with missing descendants, and checks each
   * fetched batch before storing or following it. Limits do not establish retention ownership.
   */
  async fetchContent(hashes: readonly string[], limits?: ContentFetchLimits, progress?: {
    /** Bytes of the nodes each answer brought (a prefetch's progress). */
    readonly onBytes?: (bytes: number) => void
    /** Stop between local reads and host requests when a prefetch is cancelled. */
    readonly signal?: AbortSignal
    /** `false`: fetch the named nodes alone, not what they link (pages of a working set). */
    readonly links?: false
    /** Control server-side closure expansion (`'adaptive'` probes headers and stops on warm CoW deltas). */
    readonly closure?: false | 'adaptive'
    /** The data bytes of the one root, when its reference declares them (`ContentProgress.total`). */
    readonly total?: number
    /** Somebody says that this content is public. Without that, in a log with private domains, only what the log itself says so of is asked for by name. */
    readonly isPublic?: boolean
    /** Cap a single closure fetch to this many encoded bytes and stop after one round. */
    readonly maxBytes?: number
  }): Promise<number> {
    this.#parts.life.assertOpen_()
    const cas = this.#parts.modulePrograms?.options.cas
    if (limits !== undefined) {
      if (cas === undefined) throw new Error('CONTENT_FETCH_UNAVAILABLE')
      const host = this.#parts.host.host
      // As asked now: what the caller changes while the code loads changes nothing
      const roots: readonly string[] = Array.isArray(hashes) ? (hashes as readonly string[]).slice() : hashes, within = { ...limits }
      return import('./content-fetch.js').then(({ fetchBoundedContent }) => fetchBoundedContent(cas, roots, within, host === null ? undefined : requested => this.#askContentNamed(requested)))
    }
    return cas === undefined ? 0 : this.fetchContentInto_(cas, hashes, progress)
  }

  /** Fetches nodes that are called so in the clear, such as sealed copies. */
  async fetchOpen_(cas: ContentAddressedStore, hashes: readonly string[], links: boolean, maxBytes?: number): Promise<void> {
    if (this.#parts.host.host !== null || this.hasContentFallback_()) {
      await this.fetchNodesInto_(cas, this.#parts.host.host, publicNames(hashes), null, {
        ...(links ? {} : { links: false as const }),
        ...(maxBytes !== undefined ? { maxBytes } : {}),
      })
    }
  }

  async fetchContentInto_(cas: ContentAddressedStore, hashes: readonly string[], progress?: {
    readonly onBytes?: (bytes: number) => void
    readonly signal?: AbortSignal
    readonly links?: false
    readonly closure?: false | 'adaptive'
    readonly total?: number
    readonly isPublic?: boolean
    readonly maxBytes?: number
  }): Promise<number> {
    const alone = progress?.links === false
    // A standard program comes from this build's own code, and links nothing
    hashes = await this.#parts.programs.takeStandardPrograms(hashes)
    if (hashes.length === 0) return 0
    let names: readonly PublicName[]
    if (progress?.isPublic === true) names = publicNames(hashes)
    else {
      hashes = await this.#parts.states.openInto(cas, hashes, !alone, progress?.maxBytes)
      if (this.#parts.host.host === null && !this.hasContentFallback_()) return 0
      names = await this.#parts.states.askable(hashes)
      if (names.length < hashes.length) {
        await this.#parts.states.fetchUnknown(cas, hashes, names, !alone, unknown => this.#contentFromPeers(cas, unknown, progress?.signal, true), more => this.fetchContentInto_(cas, more, progress))
        return hashes.length
      }
    }
    if (names.length === 0) return 0
    const host = this.#parts.host.host
    if (host === null && !this.hasContentFallback_()) return 0
    // A whole read (what the roots link too) reports its progress; a node read alone does not
    const shown = progress?.links !== false && this.contentProgress_.active
      ? new ContentReadProgress(this.contentProgress_, [...new Set(hashes)], progress?.total) : null
    let completed = false
    try {
      const fetched = await this.fetchNodesInto_(cas, host, names, shown, progress)
      completed = true
      if (alone && this.#parts.work.privateDomains().length > 0) await this.#parts.states.heard((await cas.getMany(hashes, 'public')).flatMap(node => node?.links ?? []))
      return fetched
    } finally {
      shown?.flush(true, completed)
    }
  }

  /**
   * Stream and verify an entire immutable CAS subgraph rooted at `rootHash` via `GET /getBlob?...&t=pack`,
   * persisting only nodes not already held in `cas`, each as the host has it stored, recording all verified hashes in `AtHost.holds`,
   * and returning `null` cleanly on 404/unsupported/corrupt streams so `fetchNodesInto` falls back
   * transparently to chunked `getContent` + peers. Whoever asks for the same root meanwhile takes part in the one request.
   */
  async #tryFetchPackInto(cas: ContentAddressedStore, host: LogServiceApi, rootHash: PublicName, shown: ContentReadProgress | null, progress?: NodeFetchOptions): Promise<PackFetched | null> {
    if (host.fetchBlob === undefined) return null
    progress?.signal?.throwIfAborted()
    // What comes into the device's store a branch over it reads too
    const own = this.#parts.modulePrograms?.options.cas, under = this.#packsComing.get(rootHash)
    let coming = under
    if (coming === undefined || coming.host !== host || coming.request.left || (coming.cas !== cas && coming.cas !== own)) {
      const pack: PackComing = { cas, host, request: new SharedRequest((signal, tell) => this.#fetchPack(cas, host, rootHash, signal, tell)
        .finally(() => { if (this.#packsComing.get(rootHash) === pack) this.#packsComing.delete(rootHash) })) }
      coming = pack
      if (under === undefined || under.request.left || cas === own) this.#packsComing.set(rootHash, pack)
    }
    const arrived = coming.request.join(progress?.signal, ({ newBytes, nodes }) => {
      for (const node of nodes) shown?.node(node.hash, node.size, node.links, true)
      if (newBytes > 0) progress?.onBytes?.(newBytes)
      shown?.flush()
    })
    if (progress?.idle === true) return arrived
    // Somebody waits for it: what is only fetched ahead steps aside, unless it is this very pack
    const done = this.#parts.idle.reading_()
    try { return await arrived } finally { done() }
  }

  /** The packs on their way, by root. */
  readonly #packsComing = new Map<string, PackComing>()

  async #fetchPack(cas: ContentAddressedStore, host: LogServiceApi, rootHash: PublicName, signal: AbortSignal, tell: (arrived: PackArrived) => void): Promise<PackFetched | null> {
    try {
      const response = await host.fetchBlob!(this.unnamed_.has(rootHash) && this.#parts.host.at_.givesContent ? null : this.#parts.logId, rootHash, { mediaType: 'pack', signal })
      if (response === null) return null
      const bodyStream = response.body ?? new Response(await response.arrayBuffer()).body
      if (bodyStream === null) return null
      let fetchedCount = 0
      const decoded = await streamDecodeCasPack(bodyStream, {
        rootHash,
        maxBytes: 64 * 1024 * 1024,
        maxNodes: 32_768,
        maxNodeBytes: cas.maxChunkBytes + 65_536,
        signal,
        onBatch: async batch => {
          const existing = await cas.getMany(batch.map(n => n.hash), 'public', { view: true })
          const fresh: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
          const nodes: PackArrived['nodes'][number][] = []
          let newBytes = 0
          for (let i = 0; i < batch.length; i++) {
            const node = batch[i]!
            this.#parts.host.at_.holds.add(node.hash)
            this.unnamed_.learn(node.hash, node.links)
            if (existing[i] !== null) continue
            fresh.push({ hash: node.hash, bytes: node.encoded, partition: 'public' })
            newBytes += node.encoded.byteLength
            nodes.push({ hash: node.hash, size: node.payloadBytes, links: node.links })
          }
          if (fresh.length > 0) {
            await cas.putManyVerified(fresh, { soon: true })
            fetchedCount += fresh.length
          }
          tell({ newBytes, nodes })
        },
      })
      return {
        complete: decoded.complete,
        fetchedCount,
        allHashes: decoded.allHashes,
        frontier: decoded.frontier,
      }
    } catch (err) {
      if (signal.aborted) throw err
      return null
    }
  }

  /** `#tryFetchPackInto` of each root, side by side: each holds one batch of nodes at most. What is only fetched ahead takes one connection. */
  async fetchPacks_(cas: ContentAddressedStore, host: LogServiceApi, roots: readonly string[], shown: ContentReadProgress | null, progress?: NodeFetchOptions): Promise<readonly (PackFetched | null)[]> {
    const packs: (PackFetched | null)[] = roots.map(() => null)
    let next = 0
    await Promise.all(Array.from({ length: Math.min(progress?.idle === true ? 1 : PACKS_AT_ONCE, roots.length) }, async () => {
      while (next < roots.length) {
        progress?.signal?.throwIfAborted()
        progress?.yielded?.throwIfAborted()
        const at = next++
        packs[at] = await this.#tryFetchPackInto(cas, host, roots[at] as PublicName, shown, progress)
      }
    }))
    return packs
  }

  async fetchNodesInto_(cas: ContentAddressedStore, host: LogServiceApi | null, hashes: readonly PublicName[], shown: ContentReadProgress | null, progress?: NodeFetchOptions): Promise<number> {
    // Nodes that came and are not stored yet: whoever asks for one of them meanwhile joins its request (`#getContentOnce`)
    const coming: (() => void)[] = []
    const stored = (): void => { for (const release of coming.splice(0)) release() }
    let over = false
    try {
      return await this.#fetchRounds(cas, host, hashes, shown, progress, release => { if (over) release(); else coming.push(release) }, stored)
    } finally {
      over = true
      stored()
    }
  }

  async #fetchRounds(cas: ContentAddressedStore, host: LogServiceApi | null, hashes: readonly PublicName[], shown: ContentReadProgress | null, progress: NodeFetchOptions | undefined,
    untilStored: (release: () => void) => void, stored: () => void): Promise<number> {
    const goOn = (): void => { progress?.signal?.throwIfAborted(); progress?.yielded?.throwIfAborted() }
    const initialRoots = new Set<string>(hashes)
    // What public content names is public too, so all that is found from here on may be asked for
    const want = [...initialRoots]
    const seen = new Set<string>()
    const trackComplete = progress?.links !== false && progress?.bestEffort !== true && progress?.maxBytes === undefined
    // What is here whole isn't read again, also where an earlier page of this device found it so
    const loading = trackComplete ? cas.loadWhole() : null
    if (loading !== null) await loading.catch(() => {})
    const began = cas.readCacheIdentity, isWhole = (hash: string): boolean => trackComplete && cas.isWhole(hash)
    const packEligible = host !== null && host.fetchBlob !== undefined
      && progress?.links !== false
      && progress?.closure !== false
      && progress?.bestEffort !== true
      && progress?.maxBytes === undefined
      // A pack starts again from its root after a preemption, and does not stop at a limit
      && progress?.idlePriority !== 'content'
      && initialRoots.size > 0
      && initialRoots.size <= 4
    const packAttempted = new Set<string>()
    const rootCandidateLinks = new Map<string, readonly string[]>()
    // A fully warm root produces no progress. Inside a cold root the listener
    // still needs cached leaf sizes to account for a resumed transfer.
    const walkedInterior: string[] = []
    let hadIncomplete = false
    let fetched = 0
    let round = 0
    /** Stores nodes that somebody sent, and goes on to what they link. */
    const keep = async (nodes: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: 'public' }[]): Promise<void> => {
      if (nodes.length === 0) return
      // Whoever waits for it reads it before it is stored; what names it to others waits for the store (`assertStored`)
      await cas.putManyVerified(nodes, { soon: true })
      // Plain bytes, as a builtin's expected size counts them
      progress?.onBytes?.(nodes.reduce((n, node) => n + node.bytes.byteLength, 0))
      fetched += nodes.length
      if (progress?.links !== false && progress?.maxBytes === undefined) for (const n of nodes) {
        const links = trustedCasNodeLinks(n.bytes)
        if (links.length > 0 && walkedInterior.length < 4096) walkedInterior.push(n.hash)
        for (const link of links) if (!seen.has(link)) want.push(link)
      }
    }
    const applyPackedRoots = async (candidates: readonly string[], todo: string[]): Promise<void> => {
      if (host === null) return
      const receivedSet = new Set<string>()
      const roots = candidates.filter(rootHash => !packAttempted.has(rootHash))
      for (const rootHash of roots) packAttempted.add(rootHash)
      const packs = await this.fetchPacks_(cas, host, roots, shown, progress)
      for (const [at, rootHash] of roots.entries()) {
        const packed = packs[at] ?? null
        if (packed === null) continue
        fetched += packed.fetchedCount
        for (const h of packed.allHashes) {
          seen.add(h)
          receivedSet.add(h)
        }
        if (packed.complete) {
          if (trackComplete) cas.noteWhole([rootHash], began)
        } else {
          for (const h of packed.frontier) if (!seen.has(h)) want.push(h)
        }
      }
      if (receivedSet.size > 0) {
        let write = 0
        for (let i = 0; i < todo.length; i++) {
          if (!receivedSet.has(todo[i]!)) todo[write++] = todo[i]!
        }
        todo.length = write
        let wWrite = 0
        for (let i = 0; i < want.length; i++) {
          if (!receivedSet.has(want[i]!)) want[wWrite++] = want[i]!
        }
        want.length = wWrite
      }
    }
    while (want.length > 0) {
      goOn()
      const todo: string[] = []
      let roundHits = 0
      const batch: string[] = []
      for (const h of want.splice(0, 4096)) {
        if (seen.has(h)) continue
        seen.add(h)
        if ((shown === null || initialRoots.has(h)) && isWhole(h)) {
          roundHits++
          continue
        }
        const size = cas.leafSize(h, 'public')
        if (size !== null) {
          roundHits++
          shown?.node(h, size, [], false)
          continue
        }
        batch.push(h)
      }
      for (let at = 0; at < batch.length; at += 128) {
        goOn()
        const chunk = batch.slice(at, at + 128)
        const nodes = await cas.getMany(chunk, 'public', { view: true })
        goOn()
        for (let i = 0; i < chunk.length; i++) {
          const h = chunk[i]!
          const node = nodes[i] ?? null
          if (node === null) todo.push(h)
          else {
            roundHits++
            shown?.node(h, node.bytes.byteLength, node.links, false)
            if (progress?.links !== false) {
              if (packEligible && round === 0 && initialRoots.has(h) && node.links.length >= 6 && !packAttempted.has(h)) {
                rootCandidateLinks.set(h, node.links)
              }
              if (node.links.length > 0 && walkedInterior.length < 4096) walkedInterior.push(h)
              for (const link of node.links) if (!seen.has(link)) want.push(link)
            }
          }
        }
      }
      const preferPeersNow = progress?.idle !== true && this.hasPeerNodes_() && this.#parts.now() < this.#peerPreferredUntil
      // Trigger A: Pre-indexed cold root (e.g. a package library `chronolog-tree/v1` whose root
      // node was already fetched alone, now faulted whole with `[fileHash, treeRoot]` or `[treeRoot]`).
      if (packEligible && !preferPeersNow && rootCandidateLinks.size > 0) {
        const coldRoots: string[] = []
        for (const [rootHash, links] of rootCandidateLinks) {
          if (packAttempted.has(rootHash) || isWhole(rootHash)) continue
          const sampleCount = Math.min(8, links.length)
          const step = Math.max(1, Math.floor(links.length / sampleCount))
          const sample: string[] = []
          for (let i = 0; i < links.length && sample.length < sampleCount; i += step) sample.push(links[i]!)
          const held = await cas.getMany(sample, 'public', { view: true })
          const hitCount = held.reduce((n, item) => n + (item !== null ? 1 : 0), 0)
          if (hitCount * 4 < sample.length) coldRoots.push(rootHash)
        }
        rootCandidateLinks.clear()
        if (coldRoots.length > 0) {
          await applyPackedRoots(coldRoots, todo)
        }
      }
      if (todo.length === 0) continue
      // Trigger B: Multi-node cold subgraph discovered after round 0 (e.g. cold > 2 MiB package,
      // `/www` bundle, `chronolog-blob/v1`, `linkRoot`, machine ROM, or VFS snapshot).
      if (packEligible && !preferPeersNow && todo.length >= 6 && roundHits * 4 <= todo.length) {
        const remainingRoots = [...initialRoots].filter(r => !packAttempted.has(r) && !isWhole(r))
        if (remainingRoots.length > 0) {
          await applyPackedRoots(remainingRoots, todo)
          if (todo.length === 0) continue
        }
      }
      const currentRound = round++
      // Split large missing-hash sets into deterministic slices and fetch in parallel
      // for demand reads so every chunk hits edge/CDN immutable caches with zero Durable Object reads.
      // Idle prefetch runs strictly serial (concurrency 1, smaller 8-hash slices) and forwards its
      // AbortSignal to the HTTP client so any foreground read/write/sync preempts and cancels it
      // immediately instead of fighting 6 background streams for WAN bandwidth.
      todo.sort()
      const isIdle = progress?.idle === true
      const fallback = this.hasContentFallback_()
      const nodes: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
      const answered = new Set<string>()
      // Asked for and not taken from the host: absent there, or its bytes do not hash to the name
      const missing = new Set<string>()
      const state: { refused: string | null } = { refused: null }
      /** Nodes whose bytes are known to be what they are called. */
      const take = (found: readonly { readonly hash: string; readonly bytes: Uint8Array }[]): void => {
        for (const { hash, bytes } of found) {
          if (answered.has(hash)) continue
          answered.add(hash)
          seen.add(hash)
          missing.delete(hash)
          nodes.push({ hash, bytes, partition: 'public' })
        }
      }
      // A host that fails leaves its slices to the fallback sources (peers, other hosts), if any
      let hostError: Error | null = null
      let hostTodo = todo
      let askedPeersFirst = false
      // When a connected peer recently served nodes absent at the host (e.g. a peer-pushed entry
      // whose background R2 upload is still in flight), ask peers first on demand reads to stream
      // the remaining pages directly over WebRTC without paying a host `absent` RTT per round.
      if (!isIdle && this.hasPeerNodes_() && this.#parts.now() < this.#peerPreferredUntil) {
        askedPeersFirst = true
        const fromPeers = await this.#contentFromPeers(cas, todo, progress?.signal)
        take(fromPeers)
        hostTodo = todo.filter(h => !answered.has(h))
        if (fromPeers.length > 0 && hostTodo.length === 0) {
          this.#peerPreferredUntil = this.#parts.now() + 4_000
        } else if (fromPeers.length === 0) {
          // Peers did not hold this tree (e.g. a cold CDN asset); resume host-first immediately.
          this.#peerPreferredUntil = 0
        }
      }
      const activePrefetch = isIdle && progress?.idlePriority === 'active'
      const explicitPrefetch = isIdle && progress?.idlePriority === 'explicit'
      const FETCH_SLICE_HASHES = !isIdle || activePrefetch ? 64 : explicitPrefetch ? 32 : 8
      const FETCH_CONCURRENCY = !isIdle ? 8 : activePrefetch ? 6 : explicitPrefetch ? 4 : 1
      const slices: string[][] = []
      if (host !== null) {
        for (let i = 0; i < hostTodo.length; i += FETCH_SLICE_HASHES) slices.push(hostTodo.slice(i, i + FETCH_SLICE_HASHES))
      } else {
        for (const h of hostTodo) missing.add(h)
      }
      const results = new Array<Awaited<ReturnType<LogServiceApi['getContent']>>>(slices.length)
      let cursor = 0
      // Following links: each answer also carries what its nodes link, breadth first, as far as its
      // byte budget goes, so a cold tree takes about one answer per budget instead of one per level.
      // In `adaptive` mode (demand-faulted roots like process checkpoints), single-root headers
      // (depth 0 checkpoint -> depth 1 ramRoot) probe without closure (~2 KiB); once fanout expands,
      // per-round `roundHits` distinguishes cold heaps (stream closure in parallel 2 MiB chunks) from
      // warm CoW deltas (closure stays off so we fetch only dirty branches). Wide leaf frontiers at
      // depth >= 2 (`hostTodo.length >= FETCH_SLICE_HASHES`) already fill each 64-hash GET slice
      // without server-side link decompression.
      const isProbingHeader = progress?.closure === 'adaptive' && currentRound <= 1 && hostTodo.length <= 2
      const isDelta = roundHits >= 2 && roundHits * 2 >= hostTodo.length
      const isWideFrontier = currentRound >= 2 && hostTodo.length >= FETCH_SLICE_HASHES
      const closure = progress?.links !== false
        && progress?.closure !== false
        && !isDelta
        && !isProbingHeader
        && !isWideFrontier
      const ingestSlice = async (index: number, got: Awaited<ReturnType<LogServiceApi['getContent']>>, flushImmediately: boolean): Promise<void> => {
        for (const h of got.absent) missing.add(h)
        const inflate = { inflated: 0 }
        // An answer carries only what it was asked for and what a node before it in the answer links.
        const allowed = new Set(slices[index])
        const requested = new Set(slices[index])
        let dropped = false
        const uncached: { readonly index: number; readonly hash: string; readonly body: Uint8Array }[] = []
        const cachedNodes = new Map<number, { readonly links: readonly string[] }>()
        if (roundHits > 0) {
          const extraIndices: number[] = []
          const extraHashes: string[] = []
          for (const [at, n] of got.nodes.entries()) {
            if (!requested.has(n.hash)) {
              extraIndices.push(at)
              extraHashes.push(n.hash)
            }
          }
          const checks = extraHashes.length > 0 ? await cas.getMany(extraHashes, 'public', { view: true }) : []
          const heldByIndex = new Map<number, { readonly links: readonly string[] }>()
          for (let i = 0; i < extraIndices.length; i++) {
            const held = checks[i] ?? null
            if (held !== null) heldByIndex.set(extraIndices[i]!, held)
          }
          for (const [at, n] of got.nodes.entries()) {
            const held = heldByIndex.get(at)
            if (held !== undefined) {
              cachedNodes.set(at, held)
              continue
            }
            uncached.push({ index: at, hash: n.hash, body: n.encoded })
          }
        } else {
          for (const [at, n] of got.nodes.entries()) uncached.push({ index: at, hash: n.hash, body: n.encoded })
        }
        // Every uncached node of the answer inflated, then hashed in one batch (WebCrypto in a browser)
        const plainList = uncached.length > 0
          ? await plainCasTransferBodies(uncached.map(u => ({ hash: u.hash, body: u.body })), cas.maxChunkBytes + 65_536, inflate)
          : []
        const plainByIndex = new Map<number, Uint8Array>()
        for (let i = 0; i < uncached.length; i++) plainByIndex.set(uncached[i]!.index, plainList[i]!)
        const sliceNodes: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
        for (const [at, n] of got.nodes.entries()) {
          if (!allowed.has(n.hash)) {
            // A node linked only by a refused one is left for the next round
            if (dropped) continue
            const bad = new Error('CONTENT_FETCH_RESPONSE_INVALID')
            this.#parts.host.watch_?.hostProblem?.('content', '', bad)
            this.#parts.host.noteHostFault_('invalid-response', bad.message)
            if (fallback) {
              for (const h of requested) missing.add(h)
              hostError ??= bad
              return
            }
            throw bad
          }
          const cachedNode = cachedNodes.get(at)
          if (cachedNode !== undefined) {
            this.#parts.host.at_.holds.add(n.hash)
            if (closure) for (const link of cachedNode.links) allowed.add(link)
            answered.add(n.hash)
            seen.add(n.hash)
            if (progress?.links !== false) for (const link of cachedNode.links) if (!seen.has(link)) want.push(link)
            continue
          }
          const bytes = plainByIndex.get(at)!
          if (!casNodeNamed(n.hash, bytes)) {
            if (state.refused === null) {
              const mismatch = new Error(`CAS_NODE_HASH_MISMATCH:${n.hash}`)
              this.#parts.host.watch_?.hostProblem?.('content', '', mismatch)
              this.#parts.host.noteHostFault_('invalid-response', mismatch.message)
            }
            state.refused ??= n.hash
            dropped = true
            if (requested.has(n.hash)) missing.add(n.hash)
            continue
          }
          // Named by its hash just above, and the store decodes it in full: here only its links are read
          const nodeLinks = trustedCasNodeLinks(bytes)
          this.#parts.host.at_.holds.add(n.hash)
          this.unnamed_.learn(n.hash, nodeLinks)
          if (closure) for (const link of nodeLinks) allowed.add(link)
          if (answered.has(n.hash)) continue
          answered.add(n.hash)
          seen.add(n.hash)
          const item = { hash: n.hash, bytes, partition: 'public' as const }
          sliceNodes.push(item)
          if (!flushImmediately) nodes.push(item)
        }
        if (flushImmediately) await keep(sliceNodes)
      }
      const workers = Array.from({ length: Math.min(FETCH_CONCURRENCY, slices.length) }, async () => {
        while (cursor < slices.length && progress?.yielded?.aborted !== true) {
          progress?.signal?.throwIfAborted()
          const index = cursor++
          let got: Awaited<ReturnType<LogServiceApi['getContent']>>
          try {
            got = await this.#getContentOnce(publicNames(slices[index]!), closure, isIdle, progress?.signal, untilStored, progress?.maxBytes)
          } catch (error) {
            if (!fallback || progress?.signal?.aborted === true) throw error
            hostError ??= error instanceof Error ? error : new Error("CONTENT_HOST_FAILED", { cause: error })
            got = { nodes: [], absent: slices[index]! }
          }
          if (isIdle) {
            // Flush each completed idle slice to CAS immediately so foreground preemption never
            // discards already-downloaded nodes or forces O(N^2) re-downloads from slice 0.
            await ingestSlice(index, got, true)
          } else {
            results[index] = got
          }
        }
      })
      await Promise.all(workers)
      goOn()
      if (!isIdle) {
        for (const [index, got] of results.entries()) {
          await ingestSlice(index, got, false)
        }
      }
      if (missing.size > 0) {
        // The host lacks them, is down, or sent other bytes: ask the peers and other sources.
        // Even if peers were queried first, re-asking peers after a host round trip catches nodes
        // that finished flushing on a peer while the host query was in flight.
        const taken = fallback ? await this.#contentFromSources(cas, publicNames([...missing].sort()), progress?.signal, false) : []
        if (!askedPeersFirst && hostError === null && state.refused === null && taken.length > 0 && this.hasPeerNodes_()) {
          // Host reported absent while a peer held the nodes (e.g. peer's R2 upload still in flight):
          // prefer direct peer transfer for the next few seconds so subsequent rounds skip host-absent RTTs.
          this.#peerPreferredUntil = this.#parts.now() + 4_000
        }
        take(taken)
        // When a demand read misses at both host (absent, no host error) and linked peers, a peer
        // may still be finishing a background R2 upload for an entry it just pushed over WebRTC.
        // Retry briefly (peers + host) before failing with CONTENT_MISSING.
        if (missing.size > 0 && !isIdle && progress?.bestEffort !== true && hostError === null && state.refused === null && this.hasPeerNodes_()) {
          for (const waitMs of [250, 750]) {
            if (missing.size === 0) break
            await new Promise<void>((resolve, reject) => {
              if (progress?.signal?.aborted) { reject(progress.signal.reason ?? new DOMException('Aborted', 'AbortError')); return }
              const onAbort = () => { clearTimeout(timer); reject(progress?.signal?.reason ?? new DOMException('Aborted', 'AbortError')) }
              const timer = setTimeout(() => { progress?.signal?.removeEventListener('abort', onAbort); resolve() }, waitMs)
              ;(timer as { unref?: () => void }).unref?.()
              progress?.signal?.addEventListener('abort', onAbort, { once: true })
            })
            const retryHashes = [...missing].sort()
            take(await this.#contentFromSources(cas, publicNames(retryHashes), progress?.signal, false))
            if (missing.size > 0 && host !== null) {
              const hostRetry = await this.#getContentOnce(publicNames([...missing].sort()), false, false, progress?.signal).catch(() => null)
              if (hostRetry !== null && hostRetry.nodes.length > 0) {
                const inflate = { inflated: 0 }
                const plain = await plainCasTransferBodies(hostRetry.nodes.map(n => ({ hash: n.hash, body: n.encoded })), cas.maxChunkBytes + 65_536, inflate)
                take(hostRetry.nodes.map(({ hash }, i) => ({ hash, bytes: plain[i]! })).filter(({ hash, bytes }) => missing.has(hash) && casNodeNamed(hash, bytes)))
              }
            }
          }
        }
        if (missing.size > 0 && progress?.bestEffort !== true) {
          // One that nobody has takes nothing from the others that came
          await keep(nodes)
          stored()
          // Set by the workers above, which flow analysis does not see
          const failure = hostError as Error | null
          if (failure !== null) throw failure
          const first = [...missing].sort()[0]!
          if (first === state.refused) throw new Error(`CAS_NODE_HASH_MISMATCH:${first}`)
          throw new Error(`CONTENT_MISSING:${first}`)
        }
      }
      if (missing.size > 0 || state.refused !== null) hadIncomplete = true
      if (shown !== null) for (const n of nodes) {
        const node = decodeCasNode(n.bytes)
        shown.node(n.hash, node.bytes.byteLength, node.links, true)
      }
      shown?.flush()
      await keep(nodes)
      stored()
      // An answer stops at its byte budget: ask again for the rest (except unavailable hashes in best-effort mode)
      for (const h of todo) if (!answered.has(h) && !missing.has(h)) { seen.delete(h); want.push(h) }
    }
    // A sweep or rollback can remove nodes we visited before the last await.
    if (!hadIncomplete && trackComplete) {
      cas.noteWhole([...walkedInterior, ...initialRoots], began)
      // A walk of many nodes is worth a line for the next page
      if (seen.size >= 256) void cas.keepWhole(1).catch(() => {})
    }
    return fetched
  }

  /** Timestamp until which demand reads ask connected WebRTC peers before the host. */
  #peerPreferredUntil = 0

  /** Whether any linked peer supports direct public CAS node transfer (`fetchNodes`). */
  hasPeerNodes_(): boolean {
    for (const peer of this.#parts.peers.bodyPeers_) if (peer.fetchNodes !== undefined) return true
    return false
  }

  /** Whether a content read that misses at the host has anywhere else to ask. */
  hasContentFallback_(): boolean {
    return this.hasPeerNodes_() || this.#otherHosts().length > 0
  }

  /** Content that this device asks for without saying for which log. */
  readonly unnamed_ = new UnnamedContent()

  /** This image (a content hash), and all it links, belongs to no log: from here on it is asked for without saying which log is read, where a host gives that. */
  async imageNamed(hash: string): Promise<void> {
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas !== undefined) await this.unnamed_.root(cas, hash)
  }

  readonly #hostsByAddress = new Map<string, LogServiceApi>()
  readonly #restingUntil = new WeakMap<LogServiceApi, number>()
  /** What one of the other hosts has of `hashes`. One that fails is left alone for a minute, so that nobody waits for it at each node. */
  async #atOtherHost(api: LogServiceApi, ...asked: Parameters<LogServiceApi['getContent']>): Promise<ContentAnswer | null> {
    if ((this.#restingUntil.get(api) ?? 0) > this.#parts.now()) return null
    try { return await api.getContent(...asked) } catch (err) {
      if (asked[2]?.signal?.aborted === true) throw err
      this.#restingUntil.set(api, this.#parts.now() + 60_000)
      return null
    }
  }

  /** The hosts that the log lists beside the one in use, in their order (plus any `also` addresses). */
  #otherHosts(): readonly { readonly api: LogServiceApi; readonly keeps: LogHost['keeps'] }[] {
    const first = this.#parts.host.firstHost_, listed = this.#parts.authority.view_?.latest().registers.hosts ?? []
    const seen = new Set(listed.map(h => h.address))
    const all: readonly { readonly address: string; readonly keeps: LogHost['keeps'] }[] = [
      ...listed,
      ...this.#parts.host.alsoHosts_.filter(address => !seen.has(address)).map(address => ({ address, keeps: 'all' as const })),
    ]
    return all.flatMap(({ address, keeps }) => {
      if (address === this.#parts.host.host?.url || (address !== first?.url && first?.at === undefined)) return []
      let api = address === first.url ? first : this.#hostsByAddress.get(address)
      if (api === undefined) this.#hostsByAddress.set(address, api = this.#parts.host.metered_(first.at!(address)))
      return [{ api, keeps }]
    })
  }

  /** `host`'s answer to a request for content. What belongs to no log is asked for without naming one, from whoever gives that, and by the log only where nobody has it. */
  async askContent_(host: LogServiceApi, hashes: readonly PublicName[], options: NonNullable<Parameters<LogServiceApi['getContent']>[2]>): Promise<ContentAnswer> {
    const nodes: ContentAnswer['nodes'][number][] = []
    let left: readonly PublicName[] = this.unnamed_.size === 0 ? [] : hashes.filter(hash => this.unnamed_.has(hash))
    const own = left.length === 0 ? hashes : hashes.filter(hash => !this.unnamed_.has(hash))
    if (left.length > 0) for (const api of [...this.#parts.host.at_.givesContent ? [host] : [], ...this.#otherHosts().flatMap(h => (h.keeps === 'content' ? [h.api] : []))]) {
      const answer = await this.#atOtherHost(api, null, left, options)
      if (answer === null) continue
      nodes.push(...answer.nodes)
      left = publicNames(answer.absent)
      if (left.length === 0) break
    }
    if (left.length === 0 && own.length === 0) return { nodes, absent: [] }
    const answer = await host.getContent(this.#parts.logId, [...own, ...left], options)
    return nodes.length === 0 ? answer : { nodes: [...nodes, ...answer.nodes], absent: answer.absent }
  }

  /** Fetch public content nodes from linked peers using bounded parallel `node-want` slices. */
  async #contentFromPeers(cas: ContentAddressedStore, hashes: readonly string[], signal?: AbortSignal, readers = false): Promise<{ hash: string; bytes: Uint8Array }[]> {
    const peers = [...this.#parts.peers.bodyPeers_].filter(peer => peer.fetchNodes !== undefined && (!readers || peer.readsAll?.() === true))
    if (peers.length === 0 || hashes.length === 0) return []
    const left = new Set(hashes)
    const out: { hash: string; bytes: Uint8Array }[] = []
    const opts = signal === undefined ? {} : { signal }
    const slices: string[][] = []
    for (let i = 0; i < hashes.length; i += CONTENT_SOURCE_HASHES) slices.push(hashes.slice(i, i + CONTENT_SOURCE_HASHES))
    const take = (answer: readonly { readonly hash: string; readonly encoded: Uint8Array }[]) => {
      const inflate = { inflated: 0 }
      for (const n of answer) {
        if (!left.has(n.hash)) continue
        let bytes: Uint8Array
        try { bytes = plainCasTransferBody(n.hash, n.encoded, cas.maxChunkBytes + 65_536, inflate) } catch { continue }
        if (!casNodeNamed(n.hash, bytes)) continue
        left.delete(n.hash)
        out.push({ hash: n.hash, bytes })
      }
    }
    let cursor = 0
    const PEER_SLICE_CONCURRENCY = 4
    const workers = Array.from({ length: Math.min(PEER_SLICE_CONCURRENCY, slices.length) }, async () => {
      while (cursor < slices.length) {
        signal?.throwIfAborted()
        const slice = slices[cursor++]!.filter(h => left.has(h))
        if (slice.length === 0) continue
        const answers = await Promise.all(peers.map(peer => peer.fetchNodes!(slice, opts).catch(() => [])))
        for (const answer of answers) take(answer)
      }
    })
    await Promise.all(workers)
    return out
  }

  /**
   * Public content nodes of `hashes` from the linked peers, all asked at once, then from the other
   * hosts that the log lists, in their order, for what is still missing. A node is taken only when its bytes hash to its
   * name; the rest of a source's answer is dropped and the next source asked.
   */
  async #contentFromSources(cas: ContentAddressedStore, hashes: readonly PublicName[], signal?: AbortSignal, skipPeers = false): Promise<{ hash: string; bytes: Uint8Array }[]> {
    const left = new Set<string>(hashes)
    const out: { hash: string; bytes: Uint8Array }[] = []
    const opts = signal === undefined ? {} : { signal }
    const take = (answer: readonly { readonly hash: string; readonly encoded: Uint8Array }[]) => {
      const inflate = { inflated: 0 }
      for (const n of answer) {
        if (!left.has(n.hash)) continue
        let bytes: Uint8Array
        try { bytes = plainCasTransferBody(n.hash, n.encoded, cas.maxChunkBytes + 65_536, inflate) } catch { continue }
        if (!casNodeNamed(n.hash, bytes)) continue
        left.delete(n.hash)
        out.push({ hash: n.hash, bytes })
      }
    }
    const ask = async (get: (hashes: readonly PublicName[]) => Promise<readonly { readonly hash: string; readonly encoded: Uint8Array }[]>) => {
      for (let i = 0; i < hashes.length && left.size > 0; i += CONTENT_SOURCE_HASHES) {
        signal?.throwIfAborted()
        const slice = hashes.slice(i, i + CONTENT_SOURCE_HASHES).filter(h => left.has(h))
        if (slice.length === 0) continue
        try { take(await get(slice)) } catch (error) { if (signal?.aborted === true) throw error }
      }
    }
    if (!skipPeers) {
      const fromPeers = await this.#contentFromPeers(cas, hashes, signal)
      for (const n of fromPeers) {
        if (!left.has(n.hash)) continue
        left.delete(n.hash)
        out.push(n)
      }
    }
    for (const { api, keeps } of this.#otherHosts()) {
      if (left.size === 0) break
      await ask(async slice => (await this.#atOtherHost(api, keeps === 'all' ? this.#parts.logId : null, slice, { encodings: ['deflate-raw'], ...opts }))?.nodes ?? [])
    }
    return out
  }

  /**
   * A public content node this device holds, as its stored encoding, for a linked peer that asks
   * (`PeerFactLink`'s node lane): only what is already in this device's store, never fetched for it.
   */
  async peerContentNode(hash: string): Promise<Uint8Array | null> {
    if (!CAS_HEX.test(hash)) return null
    let node = await this.#parts.modulePrograms?.options.cas.get(hash, 'public').catch(() => null) ?? null
    // A part of a state, which only readers of its domain can open
    for (const domain of this.#parts.domains.specs_.keys()) node ??= (await this.#parts.states.parts(domain).read([hash]))[0] ?? null
    return node === null ? null : encodeCasNode(node.bytes, node.links)
  }

  /**
   * Read `length` bytes at `offset` of a public blob (`cas:sha256-…` or its hash), fetching from the
   * log only the nodes on the paths to those bytes, one node at a time: a 258-byte header of a
   * 16 MiB file costs its root, one branch per level and one chunk. Past the end it returns fewer
   * bytes. Throws `CONTENT_MISSING:<hash>` when the log does not hold a node it needs.
   */
  async readContentRange(ref: string, offset: number, length: number, localOnly = false, isPublic = false): Promise<Uint8Array> {
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) throw new Error('CONTENT_RANGE_INVALID')
    const root = ref.startsWith('cas:sha256-') ? ref.slice('cas:sha256-'.length) : ref
    if (!/^[0-9a-f]{64}$/u.test(root)) throw new Error('CONTENT_REF_INVALID')
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas === undefined) throw new Error('CONTENT_FETCH_UNAVAILABLE')
    const tried = new Set<string>()
    const MISSING = new Error('CONTENT_RANGE_MISSING')
    for (;;) {
      let missing: string | null = null
      try {
        const reader = openBlobDagSync(cas, root, 'public', hash => { missing = hash; throw MISSING })
        const out = new Uint8Array(Math.min(length, Math.max(0, reader.byteLength - offset)))
        reader.readInto(offset, out)
        return out
      } catch (err) {
        if (err !== MISSING || missing === null) throw err
      }
      const hash: string = missing
      if (tried.has(hash)) throw new Error(`CONTENT_MISSING:${hash}`)
      tried.add(hash)
      if (localOnly) {
        if (!await cas.ensureLoaded(hash, 'public', { prefetch: false })) throw new Error(`CONTENT_MISSING:${hash}`)
      } else await this.fetchContent([hash], undefined, { links: false, isPublic })
    }
  }

  /**
   * Ask the log for content nodes as it stores them (`getContent`), sharing the requests in flight:
   * the one path every content read of this session takes (folds, queries, the application's
   * content store), so each node is asked for once.
   */
  requestContent(hashes: readonly string[]): Promise<ContentAnswer> {
    return this.#askContentNamed(hashes)
  }

  /** Those of `hashes` that a service may be asked for: in a log with private domains, those whose names it knows anyway. */
  askable(hashes: readonly string[]): Promise<readonly PublicName[]> { return this.#parts.states.askable(hashes) }

  /** A blob in one answer, if the service knows its name. */
  async blobOf_(host: LogServiceApi, ...[hash, options]: BlobAsked): Promise<Response | null> {
    const [name] = await this.#parts.states.askable([hash])
    return name === undefined ? null : host.fetchBlob!(this.#parts.logId, name, options)
  }

  readonly #contentAbsent = new Set<string>()
  contentHeard_({ nodes, absent }: ContentAnswer): void {
    for (const h of absent) this.#contentAbsent.add(h)
    for (const n of nodes) this.#contentAbsent.delete(n.hash)
  }

  /** Whether the service said it doesn't have the content `hash` when it was last asked. No answer is no such word. */
  contentAbsent(hash: string): boolean { return this.#contentAbsent.has(hash) }

  /** Content requests in flight, by node: a second reader of a node waits for the first one's answer. */
  readonly #contentInFlight = new Map<string, SharedRequest<ContentAnswer>>()

  /**
   * Ask the log for `hashes`, sharing the requests already in flight for any of them: concurrent
   * folds and reads of one open (two domains binding one module, a fold and a query faulting one
   * page) fetch each node once. With `closure`, this request's own answer also carries what its
   * nodes link (`getContent`'s closure answer). The answer holds this request's own answer whole
   * and, from requests it joined, only the nodes it asked for: a reader admits a node only when it
   * asked for it or a node before it links it, and what a joined answer linked is fetched next.
   * With `untilStored`, whoever asks between the answer and the store still joins: it gets a function to call once the nodes are stored.
   */
  #getContentOnce(hashes: readonly PublicName[], closure = false, idle = false, signal?: AbortSignal, untilStored?: (release: () => void) => void, maxBytes?: number): Promise<ContentAnswer> {
    const host = this.#parts.host.host
    if (host === null) return Promise.reject(new Error('SESSION_NO_HOST'))
    if (signal?.aborted) return Promise.reject(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'))
    const joined = new Set<SharedRequest<ContentAnswer>>()
    const fresh: PublicName[] = []
    for (const h of hashes) {
      const inFlight = this.#contentInFlight.get(h)
      if (inFlight?.left === false) joined.add(inFlight)
      else if (!fresh.includes(h)) fresh.push(h)
    }
    let own: SharedRequest<ContentAnswer> | null = null
    if (fresh.length > 0) {
      // Idle fetches stay registered in `#contentInFlight` without mid-flight HTTP abort so a
      // foreground fold/run that needs the same hash joins the in-flight request instead of
      // fetching it twice; serial concurrency=1 and 8-hash slices ensure at most one small
      // request is ever in flight when preempted.
      const mayLeave = !idle && signal !== undefined
      const request = new SharedRequest<ContentAnswer>(async stop => {
        const options = { encodings: ['deflate-raw'], ...(closure ? { closure: true } : {}), ...(maxBytes !== undefined ? { maxBytes } : {}), ...(mayLeave ? { signal: stop } : {}) }
        if (idle) this.#parts.idle.idleRequests_.add(options)
        try {
          const answer = await this.askContent_(host, fresh, options)
          // What a host leaves out is asked for again: one that leaves out everything would be asked forever
          if (answer.nodes.length === 0 && answer.absent.length === 0) throw new Error('CONTENT_FETCH_NO_PROGRESS')
          this.contentHeard_(answer)
          for (const n of answer.nodes) {
            if (n.partition === 'public') this.#parts.host.at_.holds.add(n.hash)
          }
          const came = new Set<string>(untilStored === undefined ? [] : answer.nodes.map(n => n.hash))
          done(fresh.filter(h => !came.has(h)))
          untilStored?.(() => { done(fresh) })
          return answer
        } catch (error) { done(fresh); throw error }
      })
      const done = (of: readonly string[]) => { for (const h of of) if (this.#contentInFlight.get(h) === request) this.#contentInFlight.delete(h) }
      own = request
      for (const h of fresh) this.#contentInFlight.set(h, request)
    }
    // An idle fetch lets its request go on, for whoever needs the same: they are small, and one at a time
    const wait = (request: SharedRequest<ContentAnswer>): Promise<ContentAnswer> => request.join(idle ? undefined : signal)
    if (joined.size === 0) return wait(own!)
    return Promise.all([own === null ? null : wait(own), ...[...joined].map(wait)]).then(([mine, ...others]) => {
      const wanted = new Set<string>(hashes)
      const seen = new Set<string>()
      const keep = (n: ContentAnswer['nodes'][number]) => !seen.has(n.hash) && seen.add(n.hash) !== undefined
      // Joined nodes first, each one asked for; then this request's own answer, in its order
      const nodes = [...others.flatMap(a => a.nodes).filter(n => wanted.has(n.hash) && keep(n)), ...(mine?.nodes ?? []).filter(keep)]
      return { nodes, absent: [...new Set([...(mine?.absent ?? []), ...others.flatMap(a => a.absent)])].filter(h => wanted.has(h)) }
    })
  }
}

/** What `LogSession` hands on to `SessionContent`. */
export type SessionContentCalls = Pick<SessionContent, 'onContentProgress' | 'fetchContent' | 'imageNamed' | 'peerContentNode' | 'readContentRange' | 'requestContent' | 'askable' | 'contentAbsent'>
