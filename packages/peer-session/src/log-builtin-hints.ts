/**
 * When a page log's heavy builtins start loading before a program needs them (docs/PERFORMANCE.md,
 * "Lazy builtins"). Every hint here is a prefetch at most: a program that needs a builtin loads it
 * itself (`QuickJsSandbox`'s `builtins`), and a fold never waits on a hint.
 *
 * Code (`BuiltinRuntime.prefetch`):
 * - explicit: the application's `prefetch` option at open, and the hosting service's boot answer
 *   (`BootResponse.prefetch`);
 * - recent: a builtin programs on this log used on this device in the last `RECENT_USE_MS`;
 * - declared: a builtin the log's bound programs import (their module closure, among the builtins
 *   the binding grants), as soon as the bindings are known, before the domains fold. The scan
 *   fetches each module it reaches alone, never the rest of the import map. A binding with
 *   machine derivations (`config.derive.descriptors`, profile `riscv-linux-v1`) declares the
 *   machine: under `execute` its descriptors (emulator, device-host package and imports) are
 *   fetched at high priority; a trusting replica reads the descriptor nodes alone and takes
 *   others' claims (docs/LAZY_REPLICAS.md). Other derivation profiles, including direct WASI
 *   commands, do not load a machine provider.
 *
 * Content (machine images, `BuiltinProvider.content`), only for a vm topic (a binding that may
 * derive) this device will run soon:
 * - it authored a command on the topic in the last `RECENT_USE_MS` (the sessions those commands
 *   name select whose machine images), or its user acts on the topic (`session.demand`), or
 * - its derive policy runs every machine step (`execute`; attesting under `trust` does not) and the
 *   boot answer's tail (entries after the checkpoints, public domains) holds a command on the topic
 *   it has not folded yet.
 * A topic that is merely bound, or that others ran (a claim from someone else), fetches nothing.
 */
import { fitsTemplate, isTemplate } from '@chronolog/canonical'
import { decodeAnyEntry, readEntry } from '@chronolog/kernel'
import type { BytesStore, ContentAddressedStore } from '@chronolog/records'
import type { BuiltinRuntime, BuiltinContentFetcher, ProvidedBuiltin } from '@chronolog/materializer/builtin-runtime'
import type { DerivePolicy } from '@chronolog/materializer/derivation-table'
import type { BindRegister } from './datalog-authority.js'
import type { BootResponse, LogSession } from './log-session.js'
import { commandTopics } from './log-session-derivations.js'
import { bindingDerivations, DEFAULT_PROGRAM_BUILTINS } from './log-programs.js'
import { moduleBuiltins } from '@chronolog/materializer/builtin-need'

/** How long a builtin this device used on a log keeps counting as recent use. */
export const RECENT_USE_MS = 14 * 24 * 60 * 60 * 1000

interface Memory {
  /** Builtin -> when programs on this log last used it on this device. */
  used: Record<string, number>
  /** vm topic -> when this device last authored a command on it, and the sessions those commands named. */
  runs: Record<string, { at: number; sessions: string[] }>
}

export interface LogBuiltinHintsOptions {
  readonly logId: string
  readonly session: LogSession
  readonly builtins: BuiltinRuntime
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  readonly derive?: { readonly policy: DerivePolicy } | undefined
  /** The application's explicit hint; `false` turns every hint off. */
  readonly prefetch?: readonly string[] | false | undefined
  readonly now: () => number
}

const CAS_REF = /^cas:sha256-([0-9a-f]{64})$/u
const hashOf = (ref: string): string | null => CAS_REF.exec(ref)?.[1] ?? null

export class LogBuiltinHints {
  readonly #o: LogBuiltinHintsOptions
  readonly #key: string
  #memory: Memory = { used: {}, runs: {} }
  /** vm topics the boot answer's tail writes to. */
  readonly #tailTopics = new Set<string>()
  /** Bindings already scanned (by program hash) with a complete answer. */
  readonly #scanned = new Set<string>()
  /** Machine descriptors found in each binding; other profiles never imply a machine builtin. */
  readonly #machineDescriptors = new Map<string, readonly string[]>()
  #scanning: Promise<void> | null = null
  #rescan = false
  #stopUse: () => void = () => {}
  #stopInterests: () => void = () => {}
  #closed = false

  constructor(options: LogBuiltinHintsOptions) {
    this.#o = options
    this.#key = `chronolog-log-builtins/${options.logId}`
  }

  get #off(): boolean {
    return this.#closed || this.#o.prefetch === false
  }

  /** Restore this device's memory of the log, then start the explicit and recent hints. */
  async open(): Promise<void> {
    try {
      const raw = await this.#o.store.get(this.#key)
      if (raw !== null) {
        const parsed = JSON.parse(new TextDecoder().decode(raw)) as Partial<Memory>
        this.#memory = { used: parsed.used ?? {}, runs: parsed.runs ?? {} }
      }
    } catch { /* an unreadable memory is no memory */ }
    this.#stopUse = this.#o.builtins.onUse((builtin, logId) => {
      if (logId !== this.#o.logId) return
      this.#memory.used[builtin] = this.#o.now()
      void this.#save()
    })
    this.#stopInterests = this.#o.session.interests?.onChange(() => { this.bindingsChanged() }) ?? (() => {})
    if (this.#off) return
    if (Array.isArray(this.#o.prefetch)) this.#o.builtins.prefetch(this.#o.prefetch, 'explicit')
    const since = this.#o.now() - RECENT_USE_MS
    this.#o.builtins.prefetch(Object.entries(this.#memory.used).filter(([, at]) => at >= since).map(([b]) => b), 'recent')
    this.bindingsChanged()
  }

  /** The service's boot answer: its explicit hint, and the vm topics its tail writes to. */
  bootAnswer(response: BootResponse): void {
    if (this.#off) return
    // When the caller explicitly passed a `prefetch` list (including `[]` to suppress eager
    // startup downloads in focused mode), do not let server-wide boot hints override it.
    if (response.prefetch !== undefined && !Array.isArray(this.#o.prefetch)) {
      this.#o.builtins.prefetch(response.prefetch, 'explicit')
    }
    for (const entries of Object.values(response.deltaEntries)) {
      for (const entry of entries) {
        const open = entry.entry === undefined ? null : decodeAnyEntry(entry.entry)
        if (open !== null && !('sealing' in open)) for (const topic of commandTopics(readEntry(open))) this.#tailTopics.add(topic)
      }
    }
  }

  /** The bindings changed (or became known): scan them for the builtins their programs declare. */
  bindingsChanged(): void {
    if (this.#off) return
    if (this.#scanning !== null) { this.#rescan = true; return }
    this.#scanning = this.#scan().catch(() => {}).finally(() => {
      this.#scanning = null
      if (this.#rescan && !this.#closed) { this.#rescan = false; this.bindingsChanged() }
    })
  }

  /** This device authored commands: remember runs of vm topics (the recent-use rule for images). */
  authored(updates: readonly { readonly topic: string; readonly input?: unknown }[]): void {
    // Remember a run even if its descriptor scan has not finished yet. Only a binding whose
    // descriptors actually identify a machine can turn this memory into an image prefetch.
    const vm = new Set(this.#o.session.bindings().filter(b => bindingDerivations(b) !== null).flatMap(b => b.topics))
    let changed = false
    for (const u of updates) {
      if (!vm.has(u.topic) && ![...vm].some(name => fitsTemplate(u.topic, name))) continue
      const session = (u.input as { readonly session?: unknown } | null | undefined)?.session
      const prev = this.#memory.runs[u.topic]
      const fresh = prev !== undefined && prev.at >= this.#o.now() - RECENT_USE_MS ? prev.sessions : []
      this.#memory.runs[u.topic] = { at: this.#o.now(), sessions: typeof session === 'string' && !fresh.includes(session) ? [...fresh, session] : fresh }
      changed = true
    }
    if (changed) void this.#save()
  }

  /** After a sync: prefetch the images of vm topics this device will run soon. */
  afterSync(): void {
    if (this.#off || !this.#o.builtins.prefetching) return
    const provider = this.#o.builtins.provider('chronolog:machine')
    if (provider?.content === undefined) return
    const policy = this.#o.derive?.policy ?? { mode: 'execute' as const }
    // Attesting does not run others' steps under trust: it takes their claims, so only an executing
    // replica fetches images for the tail; anyone fetches them for its own recent runs
    const runsHere = policy.mode === 'execute'
    const since = this.#o.now() - RECENT_USE_MS
    const topics: { domain: string; topic: string; state: unknown; ranSessions: string[] }[] = []
    // Of the topics a template makes, those somebody used
    const used = [...Object.keys(this.#memory.runs), ...this.#tailTopics]
    const ofBinding = (b: BindRegister) => new Set(b.topics.flatMap(t => isTemplate(t) ? used.filter(u => fitsTemplate(u, t)) : [t]))
    for (const b of this.#vmBindings()) for (const topic of ofBinding(b)) {
      const ran = this.#memory.runs[topic]
      const recent = ran !== undefined && ran.at >= since
      // The user acts on the topic (`demand`): it will run here soon
      const acting = this.#o.session.demand.actsOn(b.domain, [topic])
      if (!recent && !acting && !(runsHere && this.#tailTopics.has(topic))) continue
      let state: unknown
      try { state = this.#o.session.getEngine(b.domain).getTopicState(topic) } catch { continue }
      topics.push({ domain: b.domain, topic, state, ranSessions: recent ? ran.sessions : [] })
    }
    if (topics.length === 0) return
    const items = provider.content({ logId: this.#o.logId, topics })
    if (items.length > 0) this.#o.builtins.prefetchContent('chronolog:machine', items, this.#fetcher, { reason: 'recent', priority: policy.mode === 'execute' ? 'high' : 'low' })
  }

  close(): void {
    this.#closed = true
    this.#lifetime.abort()
    this.#stopUse()
    this.#stopInterests()
  }

  /** Ends this session's content prefetches when it closes (the runtime may serve other sessions). */
  readonly #lifetime = new AbortController()

  readonly #fetcher: BuiltinContentFetcher = async (item, onBytes, signal) => {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    await this.#o.session.fetchContent([item.root], undefined, { onBytes, signal: AbortSignal.any([signal, this.#lifetime.signal]), ...(item.closure === false ? { links: false } : {}) })
  }

  #vmBindings(): BindRegister[] {
    return this.#o.session.bindings().filter(b => (this.#machineDescriptors.get(b.programHash)?.length ?? 0) > 0)
  }

  /** Read just descriptor metadata before deciding whether its potentially large closure is useful. */
  async #machineRefs(descriptors: readonly string[], fetch: boolean): Promise<{ refs: string[]; complete: boolean }> {
    const refs: string[] = []
    let complete = true
    const named = descriptors.flatMap(ref => { const hash = hashOf(ref); return hash === null ? [] : [{ ref, hash }] })
    const read = (): Promise<readonly ({ readonly bytes: Uint8Array } | null)[]> => this.#o.cas.getMany(named.map(({ hash }) => hash), 'public', { view: true })
    let nodes = await read()
    const missing = named.flatMap(({ hash }, i) => nodes[i] === null ? [hash] : [])
    if (missing.length > 0 && fetch) {
      // One that nobody has fails this, and the others are here
      await this.#o.session.fetchContent(missing, undefined, { links: false, signal: this.#lifetime.signal }).catch(() => 0)
      nodes = await read()
    }
    for (const [i, { ref }] of named.entries()) {
      const node = nodes[i] ?? null
      if (node === null) { complete = false; continue }
      // This is an advisory classification, never descriptor admission. The derivation table
      // validates the exact descriptor when executing; the hint stays small and dependency-free.
      if (node.bytes.byteLength > 65_536) continue
      try {
        const value = JSON.parse(new TextDecoder().decode(node.bytes)) as { format?: unknown; profile?: unknown } | null
        if (value?.format === 'chronolog-machine-descriptor/v1' && value.profile === 'riscv-linux-v1') refs.push(ref)
      } catch { /* malformed descriptors give no hint */ }
    }
    return { refs, complete }
  }

  async #scan(): Promise<void> {
    const builtins = this.#o.builtins
    if (!builtins.prefetching) return
    const policy = this.#o.derive?.policy ?? { mode: 'execute' as const }
    const found = new Set<ProvidedBuiltin>()
    for (const b of this.#o.session.bindings()) {
      if (this.#closed) return
      if (this.#scanned.has(b.programHash)) continue
      // In focused topic-affinity mode, skip declaring/prefetching heavy builtins (e.g. SQLite-CAS
      // or machine emulators) for unfocused topics until the user expresses interest in them.
      if (this.#o.session.interests?.mode === 'focused' && !b.topics.some(t => this.#o.session.interests.isInterested(t))) continue
      // The checkpoint being installed carries this program: read it from there once it binds
      if (this.#o.session.bindingsAwaitCheckpoint(b.domain)) continue
      const descriptors = bindingDerivations(b)
      const machines = descriptors === null ? { refs: [], complete: true } : await this.#machineRefs(descriptors, policy.mode !== 'claims-only')
      this.#machineDescriptors.set(b.programHash, machines.refs)
      // Only a replica that executes runs machines it did not ask for: a trusting one takes their
      // claims, and fetches images for its own recent runs (afterSync) or when asked (bootAnswer)
      if (machines.refs.length > 0 && builtins.provider('chronolog:machine') !== undefined && policy.mode === 'execute' && builtins.prefetching) {
        found.add('chronolog:machine')
        const items = machines.refs.map(hashOf).filter((h): h is string => h !== null).map(root => ({ root, label: 'Machine emulator' }))
        builtins.prefetchContent('chronolog:machine', items, this.#fetcher, { reason: 'declared', priority: policy.mode === 'execute' ? 'high' : 'low' })
      }
      if (builtins.provider('chronolog:sqlite') === undefined || builtins.ready('chronolog:sqlite') !== undefined) {
        if (machines.complete) this.#scanned.add(b.programHash)
        continue
      }
      // Read the modules the program imports, each fetched alone as the walk reaches it: never the
      // rest of its import map (a map can name every standard module)
      const granted = Object.keys(b.builtins).length > 0 ? b.builtins : DEFAULT_PROGRAM_BUILTINS
      const need = await moduleBuiltins(this.#o.cas, b.module, b.imports, Object.hasOwn(granted, 'chronolog:sqlite') ? ['chronolog:sqlite'] : [],
        hash => this.#o.session.fetchContent([hash], undefined, { links: false, signal: this.#lifetime.signal }))
      for (const name of need.builtins) found.add(name)
      if (!need.incomplete && machines.complete) this.#scanned.add(b.programHash)
    }
    if (found.size > 0) builtins.prefetch(found, 'declared')
  }

  async #save(): Promise<void> {
    try {
      await this.#o.store.put(this.#key, new TextEncoder().encode(JSON.stringify(this.#memory)))
    } catch { /* memory is a hint */ }
  }
}
