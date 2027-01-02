import type { LogEntry } from '@chronolog/kernel'
import type { DerivationTable } from '@chronolog/materializer/derivation-table'
import type { BindRegister } from './authority-registers.js'
import { contentRefsIn, deviceSavesData, IDLE_CONTENT_LIMIT, type IdleHandle, type IdleJob, IdlePrefetcher, pageVisible, storageFree } from './idle-prefetch.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionContent } from './log-session-content.js'
import { commandsOf } from './log-session-derivations.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionTables } from './log-session-tables.js'
import type { LogSessionOptions } from './log-session-types.js'
import type { ProcessPrefetch } from './process-prefetch.js'

/** Idle prefetch of recent content: the latest entries of a fold batch, the references of each, those kept per topic, and the topics. */
const IDLE_RECENT_FACTS = 8

const IDLE_REFS_PER_FACT = 8

const IDLE_REFS_PER_TOPIC = 16

const IDLE_TOPICS = 64

const CAS_REF_HEX = /^cas:sha256-([0-9a-f]{64})$/u

/** What `SessionIdle` uses of the session. */
export interface SessionIdleParts extends Pick<SessionBase, 'interests' | 'meter' | 'modulePrograms' | 'options' | 'states'> {
  readonly host: Pick<SessionHost, 'at_' | 'host'>
  readonly claims: Pick<SessionClaims, 'demand'>
  readonly tables: Pick<SessionTables, 'tableTopics_'>
  readonly content: Pick<SessionContent, 'blobOf_' | 'fetchNodesInto_' | 'imageNamed'>
  readonly live: Pick<SessionLiveFolds, 'folding_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'closing_'>
}

/** What is fetched while nobody waits, and whether somebody does. */
export class SessionIdle {
  readonly #parts: SessionIdleParts

  constructor(parts: SessionIdleParts) {
    this.#parts = parts
    const { options } = parts, { saveData, storageFree: free } = options.idlePrefetch === false ? {} : options.idlePrefetch ?? {}
    this.savesData_ = saveData === undefined ? deviceSavesData : typeof saveData === 'function' ? saveData : () => saveData
    this.storageFree_ = free ?? storageFree
    this.prefetcher_ = this.#openIdlePrefetch(options)
  }

  /** Idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch); null when off or without a host or a store for content. */
  readonly prefetcher_: IdlePrefetcher | null
  /** Whether what nobody waits for is to be left for another time. */
  readonly savesData_: () => boolean
  /** The bytes that the device has room for, or undefined where it doesn't say. */
  readonly storageFree_: () => Promise<number | undefined>
  /** Content requests in flight that someone waits on (not idle prefetch's own). */
  #demandReads = 0

  /** Somebody waits for content from now on: what is only fetched ahead steps aside. Call what it returns once it is there. */
  reading_(): () => void {
    this.#demandReads++
    this.prefetcher_?.preempt()
    return () => { if (--this.#demandReads === 0) this.prefetcher_?.poke() }
  }
  foreground_ = 0

  get foregroundBusy(): boolean {
    return this.foreground_ > 0 || this.#demandReads > 0 || this.#parts.live.folding_.size > 0
  }

  async requested_<T>(work: () => Promise<T>): Promise<T> {
    this.foreground_++
    this.prefetcher_?.preempt('speculative', 'finish')
    try { return await work() } finally { if (--this.foreground_ === 0) this.prefetcher_?.poke() }
  }

  /** The request options of idle prefetch's own content requests. */
  readonly idleRequests_ = new WeakSet<object>()
  /** Content the latest entries of each public topic name, newest last (`prefetch({ topic })`). */
  readonly #recentContent = new Map<string, string[]>()
  /** Roots a claimed answer of each topic resumes from next, with advice (`prefetch({ topic })`). */
  readonly #recentAdvice = new Map<string, { readonly hotPages: string; readonly table: DerivationTable }>()

  // ── Idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch) ──

  #openIdlePrefetch(options: LogSessionOptions): IdlePrefetcher | null {
    const idle = options.idlePrefetch
    const cas = options.modules?.cas
    if (idle === false || cas === undefined || options.host === undefined) return null
    // Idle time as the platform reports it; a page's worker has no idle callback but stands for
    // its page; a server process has neither and prefetches only when given a `schedule`
    const g = globalThis as { requestIdleCallback?: unknown; WorkerGlobalScope?: unknown }
    const schedule = idle?.schedule ?? (typeof g.requestIdleCallback === 'function' ? undefined
      : typeof g.WorkerGlobalScope === 'function' ? (work: () => void) => { setTimeout(work, 50) } : null)
    if (schedule === null) return null
    const visible = idle?.visible ?? pageVisible
    return new IdlePrefetcher({
      fetch: async (hashes, request) => {
        const host = this.#parts.host.host
        if (host === null || this.#parts.life.closing_ !== null) return
        const known = await this.#parts.states.askable(hashes)
        if (known.length > 0) await this.#parts.content.fetchNodesInto_(cas, host, known, null, { ...request, idle: true, idlePriority: request.priority })
      },
      busy: priority => ((priority === 'active' || priority === 'explicit') ? this.#demandReads > 0 : this.foregroundBusy) || !visible(),
      saveData: () => this.savesData_(),
      ...(idle?.budget !== undefined ? { budget: idle.budget } : {}),
      ...(schedule !== undefined ? { schedule } : {}),
      storageFree: () => this.storageFree_(),
      onBytes: bytes => this.#parts.meter.add('idleFetchedBytes', bytes),
      ...(idle?.onError !== undefined ? { onError: idle.onError } : {}),
      onPreempt: () => this.#parts.meter.add('idlePreempted'),
    })
  }

  /**
   * Fetch `target` while the session is idle, at the lowest priority, preempted by any demand read
   * (docs/LAZY_MEMORY.md#idle-prefetch): content references (`cas:sha256-…` or hex), each with all
   * it links, or a topic's likely next reads (the pages its processes and machines resume from
   * next, by their claimers' advice, and the content its latest entries name). Only what the store
   * holds changes. A no-op when idle prefetch is off; held back while the user saves data.
   */
  prefetch(target: readonly string[] | { readonly topic: string }, options: { readonly priority?: 'idle' | 'explicit' | 'active' } = {}): IdleHandle {
    this.#parts.life.assertOpen_()
    if (options.priority !== undefined && options.priority !== 'idle' && options.priority !== 'explicit' && options.priority !== 'active') {
      throw new Error('PREFETCH_PRIORITY_INVALID')
    }
    const idle = this.prefetcher_
    if (idle === null) return { cancel: () => {}, onRelease: listener => listener() }
    let hashes: string[]
    let advice: { readonly hotPages: string; readonly table: DerivationTable } | undefined
    if (Array.isArray(target)) {
      hashes = (target as readonly string[]).map(ref => {
        const h = /^(?:cas:sha256-)?([0-9a-f]{64})$/u.exec(ref)?.[1]
        if (h === undefined) throw new Error('PREFETCH_REF_INVALID')
        return h
      })
    } else {
      const topic = (target as { readonly topic: string }).topic
      if (typeof topic !== 'string') throw new Error('PREFETCH_TARGET_INVALID')
      hashes = [...this.#recentContent.get(topic) ?? []].reverse()
      advice = this.#recentAdvice.get(topic)
    }
    const queuePriority = options.priority === 'idle' ? 'content' : options.priority ?? 'explicit'
    const key = `explicit:${Array.isArray(target) ? hashes.join(',') : `topic:${(target as { topic: string }).topic}`}`
    return idle.enqueue({ key, priority: queuePriority, run: async fetch => {
      if (advice !== undefined) await advice.table.prefetchAdvised(advice.hotPages, h => fetch(h, { links: false }))
      for (const h of hashes) await fetch([h])
    } })
  }

  #idleEnqueue(job: IdleJob): void {
    if (this.#parts.life.closing_ === null) this.prefetcher_?.enqueue(job)
  }

  /** A claimed answer of `binding`'s program came with its claimers' working set: the pages its next resume reads may come while idle. */
  idleAdvice_(binding: BindRegister, table: DerivationTable, hotPages: string): void {
    const topic = binding.topics[0]!
    if (this.prefetcher_ === null) return
    if (this.#parts.life.closing_ !== null) return
    const prior = this.#recentAdvice.get(topic)
    if (prior?.hotPages === hotPages && prior.table === table) return
    this.#recentAdvice.delete(topic)
    this.#recentAdvice.set(topic, { hotPages, table })
    while (this.#recentAdvice.size > IDLE_TOPICS) this.#recentAdvice.delete(this.#recentAdvice.keys().next().value!)
    const active = this.#parts.tables.tableTopics_(table, binding.domain).some(t => this.#parts.claims.demand.observes(binding.domain, t)) ||
      (this.#parts.interests.mode === 'focused' && binding.topics.some(t => this.#parts.interests.isInterested(t)))
    const priority = active ? 'active' : 'advice'
    this.prefetcher_.enqueue({ key: `advice:${topic}`, priority, run: fetch => table.prefetchAdvised(hotPages, h => fetch(h, { links: false })) }, { replace: true })
  }

  /**
   * A resident process resumed on this device from `root` without advice: the rest of its image, in
   * closure answers. Its next steps read it, so it is not speculative (it runs with data saver on
   * too), and it stops at the image's size (at most `MAX_IDLE_ALLOWANCE`).
   */
  idleImage_(root: string, memoryBytes: number): void {
    // With its tree's interior nodes: 32 bytes per page and level, under 1/64 of the pages' bytes
    this.#idleEnqueue({
      key: `image:${root}`,
      priority: 'image',
      allowance: memoryBytes + Math.ceil(memoryBytes / 64),
      run: async fetch => {
        const cas = this.#parts.modulePrograms?.options.cas
        if (cas !== undefined && memoryBytes > 0 && memoryBytes <= 128 * 1024 * 1024) {
          if (await (await this.#processPrefetch()).streamMemory(cas, root, memoryBytes)) return
        }
        await fetch([root])
      },
    })
  }

  /** Loaded with the first process. */
  #processPrefetch(): Promise<ProcessPrefetch> {
    const parts = this.#parts
    this.#processPrefetchLoaded ??= import('./process-prefetch.js').then(({ ProcessPrefetch }) => new ProcessPrefetch({
      get host() { return parts.host.host },
      blob: (...asked) => parts.content.blobOf_(...asked),
      get closed() { return parts.life.closing_ !== null },
      get sandbox() { return parts.modulePrograms?.options.sandbox },
      hostHolds: hashes => { for (const h of hashes) parts.host.at_.holds.add(h) },
      imageNamed: hash => parts.content.imageNamed(hash),
    }))
    this.#processPrefetchLoaded.catch(() => { this.#processPrefetchLoaded = null })
    return this.#processPrefetchLoaded
  }
  #processPrefetchLoaded: Promise<ProcessPrefetch> | null = null

  /**
   * Prefetch a WASI derivation's minimal cold-start working set while idle: its descriptor alone,
   * its `program` closure (e.g. `chronolog-shell.wasm`), its `image` node + `/pkg/*` root
   * manifests alone (never unused package bodies), and optionally a mounted VFS drive's Prolly
   * index + direct directory dentries (never file bodies).
   */
  prefetchWasiDescriptor(target: {
    readonly descriptorRef: string
    readonly checkpointRoot?: string | null
    readonly ramRoot?: string | null
    readonly driveRoot?: string | null
    readonly driveDirs?: readonly string[]
    readonly priority?: 'idle' | 'explicit' | 'active'
  }): IdleHandle {
    this.#parts.life.assertOpen_()
    const idle = this.prefetcher_
    const cas = this.#parts.modulePrograms?.options.cas
    const h = CAS_REF_HEX.exec(target.descriptorRef)?.[1]
    if (idle === null || cas === undefined || h === undefined) return { cancel: () => {}, onRelease: listener => listener() }
    const driveHash = typeof target.driveRoot === 'string'
      ? (/^(?:cas:sha256-)?([0-9a-f]{64})$/u.exec(target.driveRoot)?.[1] ?? null)
      : null
    const ckptHash = typeof target.checkpointRoot === 'string'
      ? (/^(?:cas:sha256-)?([0-9a-f]{64})$/u.exec(target.checkpointRoot)?.[1] ?? null)
      : null
    const ramHash = typeof target.ramRoot === 'string'
      ? (/^(?:cas:sha256-)?([0-9a-f]{64})$/u.exec(target.ramRoot)?.[1] ?? null)
      : null
    const driveDirs = driveHash === null ? [] : [...new Set(target.driveDirs ?? ['/'])].sort()
    const priority = target.priority === 'active' ? 'active' : target.priority === 'idle' ? 'programs' : 'explicit'
    return idle.enqueue({
      key: `wasi-desc:${h}:${ckptHash ?? ''}:${ramHash ?? ''}:${driveHash ?? ''}:${JSON.stringify(driveDirs)}`,
      priority,
      run: async fetch => {
        await (await this.#processPrefetch()).process(cas, { descriptor: h, checkpoint: ckptHash, ram: ramHash, drive: driveHash, driveDirs }, fetch)
      },
    })
  }

  /** A process this replica follows: its descriptor, then its program and package roots (never unused image bodies). */
  idleProgram_(binding: BindRegister, descriptorRef: string): void {
    if (this.#parts.interests.mode === 'focused' && !binding.topics.some(t => this.#parts.interests.isInterested(t))) return
    const cas = this.#parts.modulePrograms?.options.cas
    const h = CAS_REF_HEX.exec(descriptorRef)?.[1]
    if (cas === undefined || h === undefined) return
    this.#idleEnqueue({ key: `program:${h}`, priority: 'programs', run: async fetch => {
      if (await cas.get(h, 'public') === null) await fetch([h], { links: false })
      if (await cas.get(h, 'public') === null) return
      const { readWasiProcV3Descriptor } = await import('@chronolog/materializer/derivation-table')
      const program = CAS_REF_HEX.exec((await readWasiProcV3Descriptor(cas, `cas:sha256-${h}`, 'public')).program)![1]!
      // Also when its root is held: an earlier download may have brought only a part of it
      await fetch([program])
    } })
  }

  /** The bytes of the nodes this device holds under `root`, counted until they reach `most`. */
  async #heldUnder(root: string, most: number, signal: AbortSignal): Promise<number> {
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas === undefined) return 0
    const seen = new Set([root]), want = [root]
    let bytes = 0
    while (want.length > 0 && bytes < most && !signal.aborted) {
      for (const node of await cas.getMany(want.splice(0, 32), 'public', { view: true })) {
        if (node === null) continue
        bytes += node.bytes.byteLength
        for (const link of node.links) if (!seen.has(link)) { seen.add(link); want.push(link) }
      }
    }
    return bytes
  }

  /** The content the latest public entries name, kept per topic (`prefetch({ topic })`) and fetched while idle. */
  idleRecent_(facts: readonly LogEntry[]): void {
    if (this.prefetcher_ === null) return
    const focused = this.#parts.interests.mode === 'focused'
    for (const entry of facts.slice(-IDLE_RECENT_FACTS)) {
      const declared = entry.content.slice(0, IDLE_REFS_PER_FACT)
      for (const { topic, input } of commandsOf(entry)) {
        const refs = [...new Set([...contentRefsIn(input, IDLE_REFS_PER_FACT), ...declared])].slice(0, IDLE_REFS_PER_FACT)
        if (refs.length === 0) continue
        const kept = (this.#recentContent.get(topic) ?? []).filter(h => !refs.includes(h))
        kept.push(...refs)
        this.#recentContent.delete(topic)
        this.#recentContent.set(topic, kept.slice(-IDLE_REFS_PER_TOPIC))
        while (this.#recentContent.size > IDLE_TOPICS) this.#recentContent.delete(this.#recentContent.keys().next().value!)
        if (focused && !this.#parts.interests.isInterested(topic)) continue
        for (const h of refs) this.#idleEnqueue({ key: `content:${h}`, priority: 'content', limit: IDLE_CONTENT_LIMIT, held: signal => this.#heldUnder(h, IDLE_CONTENT_LIMIT, signal), run: fetch => fetch([h]) })
      }
    }
  }
}

/** What `LogSession` hands on to `SessionIdle`. */
export type SessionIdleCalls = Pick<SessionIdle, 'foregroundBusy' | 'prefetch' | 'prefetchWasiDescriptor'>
