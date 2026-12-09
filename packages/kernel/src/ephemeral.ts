import { bytesToHex } from '@chronolog/canonical'
import {
  computeFactId,
  computeIntentId,
  verifySignedFact,
  type FactLabel,
  type FactPart,
  type SignedFact,
} from './codec.js'
import type { PersistenceTier } from './contracts.js'
import {
  UNKNOWN_FOLD_HEADS,
  type AuthorityOracle,
  type DomainFoldContext,
  type DomainProgram,
} from './domain-fold.js'
import { SovereignFuelMeter, ZERO_USAGE, type CostSchedule, DEFAULT_COST_SCHEDULE } from './fuel.js'

export interface EphemeralTopicSpec {
  readonly topic: string
  readonly label: FactLabel
  readonly persistence: Exclude<PersistenceTier, 'persistent'>
  readonly program: DomainProgram
  readonly initialState?: unknown
  /** Optional sliding TTL for ephemeral facts (milliseconds); 0/undefined = manual/window eviction only. */
  readonly ttlMs?: number
  /** Maximum retained ephemeral facts in memory per topic (default: 512). */
  readonly maxWindowFacts?: number
  /** Optional explicit authority capability required to write to this ephemeral topic (default: `'write'`). */
  readonly requiredCapability?: string
  /** Durable topics the program reads (`ctx.readTopic`); only these are captured per fact. Default none. */
  readonly reads?: readonly string[]
}

export interface EphemeralStreamMeta {
  readonly streamId: string
  readonly seq: number
  readonly anchorStateRoot: string
  readonly supersedesStream?: string | undefined
  readonly expiresAtMs?: number | undefined
}

/** The fact part an ephemeral fact's author signs its stream metadata in (`ephemeralStreamPart`). */
export const EPHEMERAL_STREAM_RELATION = 'chronolog/ephemeral-stream/v1'
/** Superseded streams an ephemeral topic remembers at most (the oldest are forgotten first). */
const MAX_SUPERSEDED_STREAMS = 4096

/** The signed part carrying `meta`: put it in the fact, so no relayer can change it. */
export function ephemeralStreamPart(meta: EphemeralStreamMeta): FactPart {
  return {
    kind: 'assertion',
    relation: EPHEMERAL_STREAM_RELATION,
    tuple: [meta.streamId, meta.seq, meta.anchorStateRoot, meta.supersedesStream ?? null, meta.expiresAtMs ?? null],
  }
}

/** The stream metadata a fact's author signed into it: undefined if none, null if malformed. */
export function ephemeralStreamOf(fact: SignedFact): EphemeralStreamMeta | undefined | null {
  const parts = fact.parts.filter(p => p.kind === 'assertion' && p.relation === EPHEMERAL_STREAM_RELATION)
  if (parts.length === 0) return undefined
  if (parts.length > 1) return null
  const t = (parts[0] as Extract<FactPart, { kind: 'assertion' }>).tuple
  if (t.length !== 5 || typeof t[0] !== 'string' || !Number.isSafeInteger(t[1]) || typeof t[2] !== 'string'
    || (t[3] !== null && typeof t[3] !== 'string') || (t[4] !== null && !Number.isFinite(t[4]))) return null
  return {
    streamId: t[0],
    seq: t[1] as number,
    anchorStateRoot: t[2],
    ...(t[3] !== null ? { supersedesStream: t[3] } : {}),
    ...(t[4] !== null ? { expiresAtMs: t[4] as number } : {}),
  }
}

export interface EphemeralApplyResult {
  readonly ok: boolean
  readonly factId: string
  readonly intentId: string
  readonly topic: string
  readonly state: unknown
  readonly reason?: string
  readonly superseded?: boolean
  /** Reduced against durable state other than the fact's anchor (the anchor was not held locally). */
  readonly stale?: boolean
}

export type EphemeralChangeListener = (event: {
  readonly topic: string
  readonly factId: string
  readonly authorHex: string
  readonly state: unknown
  readonly stream?: EphemeralStreamMeta
  /** See `EphemeralApplyResult.stale`. */
  readonly stale?: boolean
}) => void

interface EphemeralTopicRuntime {
  readonly spec: EphemeralTopicSpec
  state: unknown
  readonly seenFactIds: Set<string>
  readonly factOrder: Array<{ readonly factId: string; readonly receivedAtMs: number; readonly expiresAtMs: number | null }>
  readonly supersededStreams: Set<string>
  readonly latestStreamSeq: Map<string, number>
  readonly listeners: Set<EphemeralChangeListener>
}

/**
 * Self-sovereign, non-persisted Chronolog topic engine.
 *
 * Ephemeral topics are NOT a separate side-channel bolt-on: they run the **exact same
 * `DomainProgram` reducers**, verify **ML-DSA-65 `SignedFact` signatures**, enforce the
 * log's **Datalog `AuthorityOracle`**, and read durable topics read-only (strictly one-way:
 * durable topics NEVER observe ephemeral state). They simply live purely in memory with
 * bounded sliding windows, TTL expiry, and `supersedesStream` coalescing — zero disk
 * persistence and zero durable history bloat.
 */
export class EphemeralTopicEngine {
  readonly logId: string
  readonly #costSchedule: CostSchedule
  readonly #topics = new Map<string, EphemeralTopicRuntime>()

  constructor(options: { readonly logId: string; readonly costSchedule?: CostSchedule }) {
    this.logId = options.logId
    this.#costSchedule = options.costSchedule ?? DEFAULT_COST_SCHEDULE
  }

  registerTopic(spec: EphemeralTopicSpec): void {
    this.#topics.set(spec.topic, {
      spec,
      state: spec.initialState === undefined ? null : structuredClone(spec.initialState),
      seenFactIds: new Set(),
      factOrder: [],
      supersededStreams: new Set(),
      latestStreamSeq: new Map(),
      listeners: new Set(),
    })
  }

  unregisterTopic(topic: string): boolean {
    const rt = this.#topics.get(topic)
    if (rt !== undefined) rt.listeners.clear()
    return this.#topics.delete(topic)
  }

  hasTopic(topic: string): boolean {
    return this.#topics.has(topic)
  }

  listTopics(): readonly string[] {
    return [...this.#topics.keys()].sort()
  }

  getState(topic: string): unknown {
    const rt = this.#topics.get(topic)
    return rt === undefined ? undefined : structuredClone(rt.state)
  }

  subscribe(topic: string, listener: EphemeralChangeListener): () => void {
    const rt = this.#topics.get(topic)
    if (rt === undefined) throw new Error(`EPHEMERAL_TOPIC_UNKNOWN:${topic}`)
    rt.listeners.add(listener)
    return () => { rt.listeners.delete(listener) }
  }

  /**
   * Verify and fold one signed ephemeral `SignedFact` through its topic's pinned `DomainProgram`.
   *
   * Security & sovereignty invariants enforced on every peer:
   * 1. Verifies ML-DSA-65 signature over the fact (never trusts relay framing)
   * 2. Verifies target `logId` matches this log
   * 3. Checks `authority.can(authorHex, requiredCapability, topic)` against the log's own Datalog authority
   * 4. Drops superseded streams (`supersedesStream`) and out-of-order stale stream seqs cleanly. The
   *    stream metadata comes from the signed fact (`ephemeralStreamPart`), never from relay framing,
   *    and a stream is its author's: an author supersedes only its own streams
   * 5. Executes `program.reduce` with read-only access to anchored durable topics + `localViewReader`
   */
  async applySignedFact(params: {
    readonly fact: SignedFact
    readonly authority: AuthorityOracle
    readonly authorityPosition: number
    readonly durableTopics?: Readonly<Record<string, unknown>>
    readonly localViewReader?: (domain: string, viewName: string, key: string) => unknown
    readonly nowMs?: number
    /** `durableTopics` are not the state at `stream.anchorStateRoot`: results and events say so. */
    readonly stale?: boolean
  }): Promise<readonly EphemeralApplyResult[]> {
    const { fact, authority, authorityPosition } = params
    const nowMs = params.nowMs ?? Date.now()
    const factId = computeFactId(fact)
    const intentId = computeIntentId(fact)
    const authorHex = bytesToHex(fact.author)

    // 1. Target & cryptographic signature verification
    if (fact.target.kind !== 'log' || fact.target.logId !== this.logId) {
      return [{ ok: false, factId, intentId, topic: '', state: null, reason: 'EPHEMERAL_LOG_MISMATCH' }]
    }
    if (!verifySignedFact(fact)) {
      return [{ ok: false, factId, intentId, topic: '', state: null, reason: 'EPHEMERAL_SIGNATURE_INVALID' }]
    }

    const stream = ephemeralStreamOf(fact)
    if (stream === null) {
      return [{ ok: false, factId, intentId, topic: '', state: null, reason: 'EPHEMERAL_STREAM_META_INVALID' }]
    }
    // Streams are their author's: keys never cross authors
    const streamKey = (id: string) => `${authorHex}\u0000${id}`

    const results: EphemeralApplyResult[] = []
    const readableDurable = params.durableTopics ?? {}

    const commands = fact.parts.flatMap(p => p.kind === 'command' ? [{ topic: p.topic, command: p.command, input: p.input, part: p }] : [])
    for (const part of fact.parts) {
      if (part.kind !== 'command') continue
      const rt = this.#topics.get(part.topic)
      if (rt === undefined) {
        results.push({ ok: false, factId, intentId, topic: part.topic, state: null, reason: `EPHEMERAL_TOPIC_UNKNOWN:${part.topic}` })
        continue
      }

      // Deduplicate re-relayed ephemeral facts
      if (rt.seenFactIds.has(factId)) {
        results.push({ ok: true, factId, intentId, topic: part.topic, state: structuredClone(rt.state) })
        continue
      }

      // Drop expired or superseded stream frames cleanly
      if (stream?.expiresAtMs !== undefined && nowMs > stream.expiresAtMs) {
        results.push({ ok: false, factId, intentId, topic: part.topic, state: structuredClone(rt.state), reason: 'EPHEMERAL_EXPIRED' })
        continue
      }
      if (stream !== undefined) {
        if (rt.supersededStreams.has(streamKey(stream.streamId))) {
          results.push({ ok: false, factId, intentId, topic: part.topic, state: structuredClone(rt.state), reason: 'EPHEMERAL_STREAM_SUPERSEDED', superseded: true })
          continue
        }
        const prevSeq = rt.latestStreamSeq.get(streamKey(stream.streamId)) ?? 0
        if (stream.seq <= prevSeq) {
          results.push({ ok: false, factId, intentId, topic: part.topic, state: structuredClone(rt.state), reason: 'EPHEMERAL_STREAM_STALE_SEQ', superseded: true })
          continue
        }
      }

      // Self-sovereign authority check via log's Datalog AuthorityOracle
      const requiredCap = rt.spec.requiredCapability ?? 'write'
      const hasCap = authority.can(authorHex, requiredCap, part.topic, authorityPosition) ||
        authority.can(authorHex, 'admin', part.topic, authorityPosition)
      if (!hasCap) {
        results.push({ ok: false, factId, intentId, topic: part.topic, state: structuredClone(rt.state), reason: `EPHEMERAL_UNAUTHORIZED:${requiredCap}` })
        continue
      }

      const meter = new SovereignFuelMeter({ schedule: this.#costSchedule, budget: this.#costSchedule.perFactMaxFuel })
      const ctx: DomainFoldContext = {
        domain: `ephemeral:${rt.spec.persistence}`,
        topic: part.topic,
        label: rt.spec.label,
        author: fact.author,
        authorHex,
        factId,
        intentId,
        commandId: fact.commandId ?? intentId,
        updates: commands,
        updateIndex: commands.findIndex(u => u.part === part),
        content: fact.content ?? [],
        effectiveTimeMs: fact.authorTime ?? nowMs,
        settled: false,
        meter,
        readableTopics: () => structuredClone(readableDurable),
        authorityGrants: () => authority.grants?.(authorityPosition),
        topicPrograms: () => new Map([[part.topic, rt.spec.program.hash]]),
        // An ephemeral topic keeps no fold history: its programs cannot ask for last writes
        foldHeads: () => UNKNOWN_FOLD_HEADS,
        can: (action, resource, pHex) => authority.can(pHex ?? authorHex, action, resource, authorityPosition),
        readTopic: (t) => (Object.hasOwn(readableDurable, t) ? structuredClone(readableDurable[t]) : undefined),
        importLocalView: (d, v, k) => params.localViewReader?.(d, v, k),
      }

      let nextState: unknown
      try {
        const outcome = await rt.spec.program.reduce(structuredClone(rt.state), part.command, part.input, ctx)
        nextState = outcome.state
      } catch (err) {
        results.push({
          ok: false,
          factId,
          intentId,
          topic: part.topic,
          state: structuredClone(rt.state),
          reason: err instanceof Error ? err.message : String(err),
        })
        continue
      }

      rt.state = structuredClone(nextState)
      rt.seenFactIds.add(factId)
      const expiresAtMs = stream?.expiresAtMs ?? (rt.spec.ttlMs !== undefined && rt.spec.ttlMs > 0 ? nowMs + rt.spec.ttlMs : null)
      rt.factOrder.push({ factId, receivedAtMs: nowMs, expiresAtMs })
      if (stream !== undefined) {
        rt.latestStreamSeq.set(streamKey(stream.streamId), stream.seq)
        // Recorded only for an accepted fact: no one suppresses a stream without the right to write
        if (stream.supersedesStream !== undefined) {
          rt.supersededStreams.delete(streamKey(stream.supersedesStream))
          rt.supersededStreams.add(streamKey(stream.supersedesStream))
          while (rt.supersededStreams.size > MAX_SUPERSEDED_STREAMS) rt.supersededStreams.delete(rt.supersededStreams.values().next().value!)
        }
      }

      // Enforce bounded in-memory sliding window (never grows unboundedly!)
      const maxWin = Math.max(1, rt.spec.maxWindowFacts ?? 512)
      while (rt.factOrder.length > maxWin) {
        const evicted = rt.factOrder.shift()
        if (evicted !== undefined) rt.seenFactIds.delete(evicted.factId)
      }

      for (const listener of rt.listeners) {
        listener({
          topic: part.topic,
          factId,
          authorHex,
          state: structuredClone(rt.state),
          ...(stream !== undefined ? { stream } : {}),
          ...(params.stale === true ? { stale: true } : {}),
        })
      }

      results.push({ ok: true, factId, intentId, topic: part.topic, state: structuredClone(rt.state), ...(params.stale === true ? { stale: true } : {}) })
    }

    return results
  }

  /** Garbage-collect expired ephemeral dedup entries across all registered topics. */
  gc(nowMs: number = Date.now()): number {
    let removed = 0
    for (const rt of this.#topics.values()) {
      let i = 0
      while (i < rt.factOrder.length) {
        const entry = rt.factOrder[i]!
        if (entry.expiresAtMs !== null && entry.expiresAtMs <= nowMs) {
          rt.factOrder.splice(i, 1)
          rt.seenFactIds.delete(entry.factId)
          removed++
        } else {
          i++
        }
      }
    }
    return removed
  }

  static readonly ZERO_USAGE = ZERO_USAGE
}
