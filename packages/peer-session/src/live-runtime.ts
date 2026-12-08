import { bytesToHex, compareCodePoints, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  decodeSignedFact,
  encodeSignedFact,
  EphemeralTopicEngine,
  signFact,
  type AuthorityOracle,
  type DomainProgram,
  type EphemeralApplyResult,
  type EphemeralChangeListener,
  type EphemeralStreamMeta,
  type EphemeralTopicSpec,
  type PersistenceTier,
} from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import type { LogApplicationSession, LogSignalSendOptions, SnapshotHandle } from './log-application.js'

export type { PersistenceTier }

export type FramedChannelKind = 'pty' | 'pipe' | 'preview' | 'tool-stream' | 'framebuffer' | 'gpu-surface'

export interface ChannelFrame {
  readonly channelId: string
  readonly streamId: string
  readonly seq: number
  readonly supersedesStream?: string | undefined
  /** Immutable captured revision stateRoot that this ephemeral frame is anchored to. */
  readonly anchorStateRoot: string
  readonly kind: FramedChannelKind
  readonly encoding: 'utf8' | 'hex' | 'json'
  readonly data: string | JsonValue
  /** The verified author of the signed fact that carried this frame (never taken from the payload). */
  readonly authorId: string
  readonly sentAtMs: number
}

export interface OpenChannelOptions {
  readonly channelId: string
  readonly kind?: FramedChannelKind
  readonly tier: PersistenceTier
  /** Captured immutable SnapshotHandle anchoring ephemeral frames (`view.revision.stateRoot`). */
  readonly anchor?: SnapshotHandle
  readonly supersedesStream?: string
  /** Optional target device key hex for point-to-point ephemeral-shared channels. */
  readonly to?: string | null
  /** Maximum buffered frames retained in memory for late local listeners (default: 256). */
  readonly maxBufferedFrames?: number
  /** Deliver locally sent `ephemeral-shared` frames to local listeners as well (default: true). */
  readonly echoLocal?: boolean
}

export interface FramedChannel {
  readonly channelId: string
  readonly streamId: string
  readonly kind: FramedChannelKind
  readonly tier: PersistenceTier
  readonly anchorStateRoot: string
  /** Send a text, binary, or JSON frame according to this channel's persistence tier. */
  send(data: string | Uint8Array | JsonValue, options?: { readonly topic?: string; readonly signalOptions?: LogSignalSendOptions }): Promise<ChannelFrame>
  /** Subscribe to incoming frames on this channel (replays buffered frames if `replayBuffer: true`). */
  onFrame(listener: (frame: ChannelFrame) => void, options?: { readonly replayBuffer?: boolean }): () => void
  /** Explicit promotion of an ephemeral preview/stream artifact onto the durable log. */
  promote(topic: string, input: unknown): Promise<{ readonly factId: string }>
  /** Buffered frames currently retained on this channel. */
  buffered(): readonly ChannelFrame[]
  close(): void
}

/** Something the runtime did not apply as-is, reported instead of being dropped silently. */
export type LiveRuntimeDiagnostic =
  /** A relayed frame that is not a decodable signed fact (or carries malformed stream metadata). */
  | { readonly kind: 'relay-malformed'; readonly topic: string; readonly error: unknown }
  /** A relayed signed fact the engine refused (bad signature, wrong log, unauthorized, superseded, ...). */
  | { readonly kind: 'relay-rejected'; readonly topic: string; readonly factId: string; readonly reason: string }
  /** Applying a relayed fact or the relay subscription itself failed. */
  | { readonly kind: 'relay-failed'; readonly topic: string; readonly error: unknown }
  /**
   * A fact anchored to a state this replica does not hold was reduced against its current durable
   * state instead; its results and change events carry `stale: true`.
   */
  | { readonly kind: 'stale-anchor'; readonly topic: string; readonly factId: string; readonly anchorStateRoot: string; readonly stateRoot: string }

export interface LiveRuntimeOptions {
  /** Signal topic prefix for `ephemeral-shared` topics/channels (default: `'ephemeral/'`). */
  readonly signalPrefix?: string
  /** Called with every diagnostic (also kept, bounded, in `LiveRuntime.diagnostics()`). */
  readonly onDiagnostic?: (diagnostic: LiveRuntimeDiagnostic) => void
}

export interface LiveRuntime {
  readonly session: LogApplicationSession
  /** The self-sovereign in-memory ephemeral topic engine backing this runtime. */
  readonly ephemeral: EphemeralTopicEngine
  /** Register a self-sovereign ephemeral topic backed by any pinned `DomainProgram` reducer. */
  registerEphemeralTopic(spec: EphemeralTopicSpec): () => void
  /** Author, ML-DSA-65 sign, reduce locally, and (when `ephemeral-shared`) relay a signed ephemeral fact. */
  submitEphemeral(params: {
    readonly topic: string
    readonly command: string
    readonly input: unknown
    readonly anchor?: SnapshotHandle
    readonly stream?: Omit<EphemeralStreamMeta, 'anchorStateRoot'> & { readonly anchorStateRoot?: string }
    readonly to?: string | null
    readonly signalOptions?: LogSignalSendOptions
  }): Promise<EphemeralApplyResult>
  /** Read current reduced state of an ephemeral topic. */
  ephemeralState<T = unknown>(topic: string): T | undefined
  /** Subscribe to verified reduced state transitions on an ephemeral topic. */
  onEphemeralChange(topic: string, listener: EphemeralChangeListener): () => void
  /** Open a typed `FramedChannel` (PTY, pipe, preview, framebuffer, gpu-surface) backed by a self-sovereign ephemeral topic. */
  openChannel(options: OpenChannelOptions): FramedChannel
  /** The most recent diagnostics (bounded), oldest first. */
  diagnostics(): readonly LiveRuntimeDiagnostic[]
  close(): void
}

interface RelayedEphemeralWire {
  readonly kind: 'chronolog-ephemeral-fact/v1'
  readonly topic: string
  readonly factHex: string
  readonly stream?: EphemeralStreamMeta
}

function isRelayedEphemeralWire(value: unknown): value is RelayedEphemeralWire {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const rec = value as Record<string, unknown>
  return rec.kind === 'chronolog-ephemeral-fact/v1' &&
    typeof rec.topic === 'string' &&
    typeof rec.factHex === 'string'
}

function isStreamMeta(value: unknown): value is EphemeralStreamMeta {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const rec = value as Record<string, unknown>
  return typeof rec.streamId === 'string' && Number.isSafeInteger(rec.seq) && typeof rec.anchorStateRoot === 'string' &&
    (rec.supersedesStream === undefined || typeof rec.supersedesStream === 'string') &&
    (rec.expiresAtMs === undefined || Number.isFinite(rec.expiresAtMs))
}

const MAX_DIAGNOSTICS = 64
const MAX_HELD_ANCHORS = 32

/** Built-in deterministic ring-buffer stream reducer backing `FramedChannel` ephemeral topics. */
function createChannelStreamProgram(maxBuffer: number): DomainProgram {
  return {
    hash: bytesToHex(sha256Sync(utf8(`chronolog/ephemeral-channel-stream/v1:${maxBuffer}`))),
    reduce(state, command, input, ctx) {
      const prev = (state !== null && typeof state === 'object' && Array.isArray((state as { frames?: unknown }).frames))
        ? (state as { readonly frames: readonly ChannelFrame[] }).frames
        : []
      if (command !== 'frame' || input === null || typeof input !== 'object') {
        return { state: { frames: prev, lastFrame: prev[prev.length - 1] ?? null } }
      }
      // The frame's author is the fact's verified signer, whatever the payload claims.
      const frame: ChannelFrame = { ...(input as ChannelFrame), authorId: ctx.authorHex }
      const next = prev.concat(frame)
      if (next.length > maxBuffer) next.splice(0, next.length - maxBuffer)
      return { state: { frames: next, lastFrame: frame } }
    },
  }
}

/** Build a live `AuthorityOracle` delegating directly to the session's folded Datalog authority. */
function sessionAuthorityOracle(session: LogApplicationSession): AuthorityOracle {
  return {
    can(principalHex, action) {
      // Allow all log members with the required capability (or writers/admins for ephemeral signals)
      if (session.can(action, principalHex)) return true
      if (action === 'write' && (session.can('writer', principalHex) || session.can('admin', principalHex))) return true
      if (action === 'read' && (session.can('reader', principalHex) || session.can('write', principalHex) || session.can('admin', principalHex))) return true
      // If authority hasn't booted on an open test log, fall back to creator/self check
      if (session.session.authority === null) return principalHex === session.publicKeyHex
      return false
    },
    grants() {
      return session.session.authority?.grants(Number.MAX_SAFE_INTEGER) ?? { [session.publicKeyHex]: ['admin', 'write', 'read'] }
    },
    isSealed() {
      return false
    },
    fuelBudget() {
      return { mode: 'unmetered' }
    },
  }
}

/** Capture the read-only durable topics a program declares it reads (`spec.reads`), one way. */
function captureDurableTopics(session: LogApplicationSession, reads: readonly string[], anchor?: SnapshotHandle): Readonly<Record<string, unknown>> {
  const out: Record<string, unknown> = {}
  for (const t of reads) out[t] = anchor !== undefined ? anchor.topic(t) : session.topic(t)
  return out
}

/**
 * Create a self-sovereign live-execution runtime over a `LogApplicationSession`.
 *
 * Every ephemeral topic and `FramedChannel` (PTY, pipe, preview, `framebuffer`, `gpu-surface`)
 * runs pinned Chronolog reducers over ML-DSA-65 `SignedFact`s governed by the log's own
 * Datalog authority and key groups — simply without persisting ephemeral facts to durable history.
 */
export function createLiveRuntime(session: LogApplicationSession, options: LiveRuntimeOptions = {}): LiveRuntime {
  const signalPrefix = options.signalPrefix ?? 'ephemeral/'
  const ephemeral = new EphemeralTopicEngine({ logId: session.logId })
  const authority = sessionAuthorityOracle(session)
  const topicSpecs = new Map<string, EphemeralTopicSpec>()
  const stoppers = new Set<() => void>()
  const diagnostics: LiveRuntimeDiagnostic[] = []
  /** Snapshots local callers anchored to, by state root, so relayed facts anchored there reduce against them. */
  const heldAnchors = new Map<string, SnapshotHandle>()
  let streamCounter = 0

  const report = (diagnostic: LiveRuntimeDiagnostic): void => {
    diagnostics.push(diagnostic)
    if (diagnostics.length > MAX_DIAGNOSTICS) diagnostics.splice(0, diagnostics.length - MAX_DIAGNOSTICS)
    options.onDiagnostic?.(diagnostic)
  }
  const holdAnchor = (anchor: SnapshotHandle | undefined): void => {
    if (anchor === undefined) return
    heldAnchors.delete(anchor.stateRoot)
    heldAnchors.set(anchor.stateRoot, anchor)
    if (heldAnchors.size > MAX_HELD_ANCHORS) heldAnchors.delete(heldAnchors.keys().next().value!)
  }
  /**
   * The durable topics `spec` reads, at `anchorStateRoot` when this replica holds that state;
   * otherwise at its current state, flagged stale (a program reading nothing is never stale).
   */
  const durableAt = (spec: EphemeralTopicSpec, anchorStateRoot: string | undefined): { readonly topics: Readonly<Record<string, unknown>>; readonly stale: boolean } => {
    const reads = spec.reads ?? []
    if (reads.length === 0 || anchorStateRoot === undefined) return { topics: captureDurableTopics(session, reads), stale: false }
    const held = heldAnchors.get(anchorStateRoot)
    if (held !== undefined) {
      // A handle its owner has since released no longer serves reads: forget it.
      try { return { topics: captureDurableTopics(session, reads, held), stale: false } } catch { heldAnchors.delete(anchorStateRoot) }
    }
    return { topics: captureDurableTopics(session, reads), stale: session.session.computeStateRoot() !== anchorStateRoot }
  }

  const applyRelayed = async (spec: EphemeralTopicSpec, wire: RelayedEphemeralWire): Promise<void> => {
    let fact
    try {
      if (wire.stream !== undefined && !isStreamMeta(wire.stream)) throw new Error('EPHEMERAL_STREAM_META_INVALID')
      fact = decodeSignedFact(hexToBytes(wire.factHex))
    } catch (error) {
      report({ kind: 'relay-malformed', topic: spec.topic, error })
      return
    }
    const durable = durableAt(spec, wire.stream?.anchorStateRoot)
    const results = await ephemeral.applySignedFact({
      fact,
      authority,
      authorityPosition: Number.MAX_SAFE_INTEGER,
      durableTopics: durable.topics,
      localViewReader: (d, v, k) => session.getViewEngine(d)?.lookupJson(v, k),
      ...(wire.stream !== undefined ? { stream: wire.stream } : {}),
      ...(durable.stale ? { stale: true } : {}),
    })
    for (const result of results) {
      if (!result.ok) report({ kind: 'relay-rejected', topic: result.topic || spec.topic, factId: result.factId, reason: result.reason ?? 'unknown' })
      else if (durable.stale && wire.stream !== undefined) {
        report({ kind: 'stale-anchor', topic: result.topic, factId: result.factId, anchorStateRoot: wire.stream.anchorStateRoot, stateRoot: session.session.computeStateRoot() })
      }
    }
  }

  const registerEphemeralTopic = (spec: EphemeralTopicSpec): (() => void) => {
    ephemeral.registerTopic(spec)
    topicSpecs.set(spec.topic, spec)
    const ac = new AbortController()

    if (spec.persistence === 'ephemeral-shared') {
      const sigTopic = `${signalPrefix}${spec.topic}`
      void (async () => {
        try {
          for await (const sig of session.signals.subscribe({ topics: [sigTopic], signal: ac.signal })) {
            if (ac.signal.aborted) break
            if (!isRelayedEphemeralWire(sig.payload) || sig.payload.topic !== spec.topic) {
              report({ kind: 'relay-malformed', topic: spec.topic, error: new Error('EPHEMERAL_RELAY_WIRE_INVALID') })
              continue
            }
            try {
              await applyRelayed(spec, sig.payload)
            } catch (error) {
              report({ kind: 'relay-failed', topic: spec.topic, error })
            }
          }
        } catch (error) {
          if (!ac.signal.aborted && !session.signal.aborted) report({ kind: 'relay-failed', topic: spec.topic, error })
        }
      })()
    }

    const cleanup = (): void => {
      ac.abort()
      ephemeral.unregisterTopic(spec.topic)
      topicSpecs.delete(spec.topic)
      stoppers.delete(cleanup)
    }
    stoppers.add(cleanup)
    session.signal.addEventListener('abort', cleanup, { once: true })
    return cleanup
  }

  const submitEphemeral: LiveRuntime['submitEphemeral'] = async (params) => {
    const spec = topicSpecs.get(params.topic)
    if (spec === undefined) throw new Error(`EPHEMERAL_TOPIC_UNKNOWN:${params.topic}`)
    const nowMs = Date.now()
    const anchorStateRoot = params.stream?.anchorStateRoot ?? params.anchor?.stateRoot ?? session.session.computeStateRoot()
    const streamMeta: EphemeralStreamMeta | undefined = params.stream === undefined
      ? undefined
      : { ...params.stream, anchorStateRoot }

    holdAnchor(params.anchor)
    const fact = signFact(
      {
        v: 1,
        author: session.identity.publicKey,
        authorTime: nowMs,
        target: { kind: 'log', logId: session.logId },
        label: spec.label,
        parts: [{ kind: 'command', topic: params.topic, command: params.command, input: params.input }],
      },
      session.identity.signingSeed,
    )

    const [applied] = await ephemeral.applySignedFact({
      fact,
      authority,
      authorityPosition: Number.MAX_SAFE_INTEGER,
      durableTopics: captureDurableTopics(session, spec.reads ?? [], params.anchor),
      localViewReader: (d, v, k) => session.getViewEngine(d)?.lookupJson(v, k),
      ...(streamMeta !== undefined ? { stream: streamMeta } : {}),
      nowMs,
    })

    if (applied?.ok === true && spec.persistence === 'ephemeral-shared') {
      const wire: RelayedEphemeralWire = {
        kind: 'chronolog-ephemeral-fact/v1',
        topic: params.topic,
        factHex: bytesToHex(encodeSignedFact(fact)),
        ...(streamMeta !== undefined ? { stream: streamMeta } : {}),
      }
      await session.signals.send(`${signalPrefix}${params.topic}`, wire, {
        ...(params.to !== undefined ? { to: params.to } : {}),
        ...params.signalOptions,
      })
    }

    return applied ?? { ok: false, factId: '', intentId: '', topic: params.topic, state: null, reason: 'EPHEMERAL_EMPTY_RESULT' }
  }

  const openChannel = (spec: OpenChannelOptions): FramedChannel => {
    const kind: FramedChannelKind = spec.kind ?? 'preview'
    const tier = spec.tier
    const maxBuffer = Math.max(1, spec.maxBufferedFrames ?? 256)
    const echoLocal = spec.echoLocal ?? true
    holdAnchor(spec.anchor)
    const anchorStateRoot = spec.anchor?.stateRoot ?? session.session.computeStateRoot()
    const streamId = bytesToHex(sha256Sync(utf8(`${session.logId}:${session.publicKeyHex}:${spec.channelId}:${++streamCounter}`))).slice(0, 24)
    const ephemeralTopicName = `channel/${spec.channelId}`

    const listeners = new Set<(frame: ChannelFrame) => void>()
    const localBuffer: ChannelFrame[] = []
    let seq = 0
    let closed = false

    let unregisterTopic: (() => void) | null = null
    let unsubEphemeral: (() => void) | null = null

    if (tier !== 'persistent') {
      unregisterTopic = registerEphemeralTopic({
        topic: ephemeralTopicName,
        label: 'public',
        persistence: tier,
        program: createChannelStreamProgram(maxBuffer),
        initialState: { frames: [], lastFrame: null },
        maxWindowFacts: maxBuffer * 2,
      })
      unsubEphemeral = ephemeral.subscribe(ephemeralTopicName, ev => {
        if (closed) return
        const st = ev.state as { readonly lastFrame?: ChannelFrame | null } | null
        const frame = st?.lastFrame
        if (frame == null) return
        if (!echoLocal && frame.streamId === streamId && ev.authorHex === session.publicKeyHex) return
        localBuffer.push(frame)
        if (localBuffer.length > maxBuffer) localBuffer.splice(0, localBuffer.length - maxBuffer)
        for (const fn of listeners) fn(frame)
      })
    }

    const close = (): void => {
      if (closed) return
      closed = true
      unsubEphemeral?.()
      unregisterTopic?.()
      listeners.clear()
      stoppers.delete(close)
    }
    stoppers.add(close)
    session.signal.addEventListener('abort', close, { once: true })

    return {
      channelId: spec.channelId,
      streamId,
      kind,
      tier,
      anchorStateRoot,
      async send(data, sendOpts = {}) {
        if (closed) throw new Error('LIVE_CHANNEL_CLOSED')
        const encoding: ChannelFrame['encoding'] = data instanceof Uint8Array
          ? 'hex'
          : typeof data === 'string'
            ? 'utf8'
            : 'json'
        const encodedData: string | JsonValue = data instanceof Uint8Array ? bytesToHex(data) : data
        const frame: ChannelFrame = {
          channelId: spec.channelId,
          streamId,
          seq: ++seq,
          ...(spec.supersedesStream !== undefined ? { supersedesStream: spec.supersedesStream } : {}),
          anchorStateRoot,
          kind,
          encoding,
          data: encodedData,
          authorId: session.publicKeyHex,
          sentAtMs: Date.now(),
        }

        if (tier === 'persistent') {
          const targetTopic = sendOpts.topic ?? spec.channelId
          await session.submit({ updates: [{ topic: targetTopic, input: frame }] })
          localBuffer.push(frame)
          if (localBuffer.length > maxBuffer) localBuffer.splice(0, localBuffer.length - maxBuffer)
          for (const fn of listeners) fn(frame)
          return frame
        }

        const res = await submitEphemeral({
          topic: ephemeralTopicName,
          command: 'frame',
          input: frame,
          ...(spec.anchor !== undefined ? { anchor: spec.anchor } : {}),
          stream: {
            streamId,
            seq: frame.seq,
            anchorStateRoot,
            ...(spec.supersedesStream !== undefined ? { supersedesStream: spec.supersedesStream } : {}),
          },
          ...(spec.to !== undefined ? { to: spec.to } : {}),
          ...(sendOpts.signalOptions !== undefined ? { signalOptions: sendOpts.signalOptions } : {}),
        })
        if (!res.ok) throw new Error(`LIVE_CHANNEL_REJECTED:${res.reason ?? 'unknown'}`)
        return frame
      },
      onFrame(listener, opts = {}) {
        if (opts.replayBuffer === true) {
          for (const frame of localBuffer) listener(frame)
        }
        listeners.add(listener)
        return () => { listeners.delete(listener) }
      },
      async promote(topic, input) {
        if (closed) throw new Error('LIVE_CHANNEL_CLOSED')
        const submitted = await session.submit({ updates: [{ topic, input }] })
        return { factId: submitted.id }
      },
      buffered() {
        return localBuffer.slice()
      },
      close,
    }
  }

  return {
    session,
    ephemeral,
    registerEphemeralTopic,
    submitEphemeral,
    ephemeralState<T = unknown>(topic: string): T | undefined {
      return ephemeral.getState(topic) as T | undefined
    },
    onEphemeralChange(topic, listener) {
      return ephemeral.subscribe(topic, listener)
    },
    openChannel,
    diagnostics: () => diagnostics.slice(),
    close() {
      for (const stop of [...stoppers]) stop()
      stoppers.clear()
      heldAnchors.clear()
    },
  }
}

// ---------------------------------------------------------------------------
// Multiplexed Durable Wake Scheduler (one host timer across many logs/procs)
// ---------------------------------------------------------------------------

export interface ScheduledWake {
  readonly id: string
  readonly logId: string
  readonly topic: string
  readonly wakeAtMs: number
  readonly onWake: (nowMs: number) => void | Promise<void>
}

export interface MultiplexedWakeScheduler {
  schedule(entry: ScheduledWake): () => void
  cancel(id: string): boolean
  /** Deterministically fire all wakes with `wakeAtMs <= nowMs` in `(wakeAtMs, id)` order. */
  tick(nowMs?: number): Promise<number>
  start(): void
  stop(): void
  readonly pendingCount: number
}

/**
 * Single multiplexed timer across arbitrarily many logs and suspended process continuations.
 * Never leaks timers when idle: the underlying `setTimeout` is armed ONLY when entries exist
 * and is cleared immediately when the last entry fires or is cancelled.
 */
export function createWakeScheduler(options: { readonly now?: () => number } = {}): MultiplexedWakeScheduler {
  const now = options.now ?? Date.now
  const entries = new Map<string, ScheduledWake>()
  let timer: ReturnType<typeof setTimeout> | null = null
  let running = false

  const clearArm = (): void => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
  }

  const rearm = (): void => {
    clearArm()
    if (!running || entries.size === 0) return
    let earliest = Infinity
    for (const e of entries.values()) {
      if (e.wakeAtMs < earliest) earliest = e.wakeAtMs
    }
    const delayMs = Math.max(0, earliest - now())
    timer = setTimeout(() => {
      timer = null
      void tick(now())
    }, delayMs)
  }

  const tick = async (currentMs: number = now()): Promise<number> => {
    const due = [...entries.values()]
      .filter(e => e.wakeAtMs <= currentMs)
      .sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || compareCodePoints(a.id, b.id))
    for (const e of due) entries.delete(e.id)
    for (const e of due) {
      await e.onWake(currentMs)
    }
    rearm()
    return due.length
  }

  return {
    schedule(entry) {
      entries.set(entry.id, entry)
      rearm()
      return () => {
        entries.delete(entry.id)
        rearm()
      }
    },
    cancel(id) {
      const removed = entries.delete(id)
      if (removed) rearm()
      return removed
    },
    tick,
    start() {
      running = true
      rearm()
    },
    stop() {
      running = false
      clearArm()
    },
    get pendingCount() {
      return entries.size
    },
  }
}

// ---------------------------------------------------------------------------
// Multiplexed Cloudflare Durable Object Alarm Scheduler ($schedules + $hooks)
// ---------------------------------------------------------------------------

/** Minimal Cloudflare Durable Object `DurableObjectStorage` subset needed for single-alarm multiplexing. */
export interface CloudflareDoAlarmStorage {
  get<T = unknown>(key: string): Promise<T | undefined>
  put<T = unknown>(key: string, value: T): Promise<void>
  setAlarm(scheduledTime: number | Date): Promise<void>
  deleteAlarm(): Promise<void>
}

export type DurableAlarmKind = 'schedule' | 'hook'

export interface DurableAlarmEntry {
  readonly id: string
  readonly kind: DurableAlarmKind
  readonly logId: string
  readonly topic: string
  readonly wakeAtMs: number
  readonly payload?: JsonValue
}

export interface CloudflareDoAlarmScheduler {
  /** Persist a `$schedules` or `$hooks` alarm entry and re-arm the DO's single alarm slot to the earliest pending deadline. */
  schedule(entry: DurableAlarmEntry): Promise<void>
  /** Remove a pending alarm entry and re-arm (or delete) the DO's single alarm slot. */
  cancel(id: string): Promise<boolean>
  /** Inspect all persisted pending alarms sorted deterministically by `(wakeAtMs, id)`. */
  list(): Promise<readonly DurableAlarmEntry[]>
  /** Invoke from the Durable Object's `alarm()` method: fires every due entry in `(wakeAtMs, id)` order and re-arms the next earliest entry. */
  onAlarm(
    dispatch: (entry: DurableAlarmEntry, nowMs: number) => void | Promise<void>,
    nowMs?: number,
  ): Promise<number>
}

const DEFAULT_DO_ALARM_STORAGE_KEY = 'chronolog:do:multiplexed-alarms/v1'

/**
 * Multiplexes arbitrary `$schedules` and `$hooks` deadlines onto Cloudflare Durable Objects'
 * single `storage.setAlarm(scheduledTime)` slot, persisting entries across DO hibernation.
 */
export function createCloudflareDoAlarmScheduler(options: {
  readonly storage: CloudflareDoAlarmStorage
  readonly storageKey?: string
  readonly now?: () => number
}): CloudflareDoAlarmScheduler {
  const storage = options.storage
  const storageKey = options.storageKey ?? DEFAULT_DO_ALARM_STORAGE_KEY
  const now = options.now ?? Date.now

  const loadMap = async (): Promise<Map<string, DurableAlarmEntry>> => {
    const raw = await storage.get<readonly DurableAlarmEntry[]>(storageKey)
    const map = new Map<string, DurableAlarmEntry>()
    if (Array.isArray(raw)) {
      for (const e of raw as readonly DurableAlarmEntry[]) map.set(e.id, e)
    }
    return map
  }

  const saveAndRearm = async (map: ReadonlyMap<string, DurableAlarmEntry>): Promise<void> => {
    const sorted = [...map.values()].sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || compareCodePoints(a.id, b.id))
    await storage.put(storageKey, sorted)
    if (sorted.length === 0) {
      await storage.deleteAlarm()
    } else {
      await storage.setAlarm(sorted[0]!.wakeAtMs)
    }
  }

  return {
    async schedule(entry) {
      const map = await loadMap()
      map.set(entry.id, entry)
      await saveAndRearm(map)
    },
    async cancel(id) {
      const map = await loadMap()
      const removed = map.delete(id)
      if (removed) await saveAndRearm(map)
      return removed
    },
    async list() {
      const map = await loadMap()
      return [...map.values()].sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || compareCodePoints(a.id, b.id))
    },
    async onAlarm(dispatch, currentMs = now()) {
      const map = await loadMap()
      const due = [...map.values()]
        .filter(e => e.wakeAtMs <= currentMs)
        .sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || compareCodePoints(a.id, b.id))
      for (const e of due) map.delete(e.id)
      await saveAndRearm(map)
      for (const e of due) {
        await dispatch(e, currentMs)
      }
      return due.length
    },
  }
}
