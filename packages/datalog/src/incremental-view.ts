import {
  bytesToHex,
  encodeCanonicalCbor,
  utf8,
} from '@chronolog/canonical'
import {
  createEmptyProllyTree,
  mutateProllyTree,
  rangeProllyEntries,
  type ProllyKeyMode,
  type ProllyMutation,
  type ProllyRangeOptions,
} from '@chronolog/prolly'
import {
  proveProllyLookup,
  verifyProllyProof,
  type ProllyProof,
  type VerifyProllyProofOptions,
} from '@chronolog/prolly/proof'
import type { CasPartition } from '@chronolog/records'
import type { DatalogProgram } from './parser.js'
import { parseProgram } from './parser.js'
import {
  evaluateProgram,
  type EvaluateOptions,
  type ReferenceResult,
} from './reference.js'
import { analyzeProgram, type AnalyzedProgram } from './stratify.js'
import {
  encodeTuple,
  tupleKeyHex,
  valueToCbor,
  type DatalogTuple,
  type DatalogValue,
} from './values.js'

/** Convert a typed DatalogValue into a canonical JSON-safe value for reducer sandboxes. */
export function datalogValueToJson(value: DatalogValue): unknown {
  switch (value.kind) {
    case 'null': return null
    case 'bool': return value.value
    case 'int': return Number.isSafeInteger(Number(value.value)) ? Number(value.value) : value.value.toString()
    case 'float': return value.value
    case 'string': return value.value
    case 'bytes': return bytesToHex(value.value)
    case 'record': {
      const out: Record<string, unknown> = {}
      const keys = [...value.fields.keys()].sort()
      for (const k of keys) out[k] = datalogValueToJson(value.fields.get(k)!)
      return out
    }
  }
}
import type { ProllyCasStore } from './prolly-commit.js'

export interface ViewDeltaInput {
  readonly inserts?: Readonly<Record<string, readonly DatalogTuple[]>>
  readonly retractions?: Readonly<Record<string, readonly DatalogTuple[]>>
}

export interface RelationDelta {
  readonly relation: string
  readonly root: string | null
  readonly added: readonly DatalogTuple[]
  readonly removed: readonly DatalogTuple[]
}

export type RelationDeltaListener = (delta: RelationDelta) => void

export interface RelationViewConfig {
  readonly keyMode?: ProllyKeyMode
  /** Column indices forming the lookup key (defaults to `[0]` when omitted, or all columns if empty). */
  readonly keyColumns?: readonly number[]
  readonly domain?: string
}

export interface IncrementalDatalogViewsOptions {
  readonly cas: ProllyCasStore
  readonly partition?: CasPartition
  readonly evaluateOptions?: EvaluateOptions
  /** Optional explicit per-relation Prolly view configs; otherwise proof_key declarations from the program are used. */
  readonly views?: Readonly<Record<string, RelationViewConfig>>
  /** Optional conforming accelerator (e.g. from `JetRegistry`); falls back to `evaluateProgram` oracle. */
  readonly customEvaluator?: (
    analyzed: AnalyzedProgram,
    baseFacts: Readonly<Record<string, readonly DatalogTuple[]>>,
    options: EvaluateOptions,
  ) => ReferenceResult
}

interface RelationRuntimeState {
  readonly relation: string
  readonly keyMode: ProllyKeyMode
  readonly keyColumns: readonly number[]
  readonly domain: string
  root: string
  /** tupleKeyHex -> tuple */
  tuples: Map<string, DatalogTuple>
  /** keyHex -> encoded value bytes (canonical CBOR of sorted tuples sharing that key) */
  buckets: Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }>
}

interface SavepointState {
  readonly base: Map<string, Map<string, DatalogTuple>>
  readonly derived: Map<string, {
    readonly root: string
    readonly tuples: Map<string, DatalogTuple>
    readonly buckets: Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }>
  }>
}

function encodeKeyForTuple(tuple: DatalogTuple, keyColumns: readonly number[]): {
  readonly keyHex: string
  readonly keyBytes: Uint8Array
} {
  if (keyColumns.length === 0) {
    const keyBytes = encodeTuple(tuple)
    return { keyHex: bytesToHex(keyBytes), keyBytes }
  }
  if (keyColumns.length === 1) {
    const col = tuple[keyColumns[0]!]
    const keyBytes = col !== undefined && col.kind === 'string'
      ? utf8(col.value)
      : encodeCanonicalCbor(col !== undefined ? valueToCbor(col) : null)
    return { keyHex: bytesToHex(keyBytes), keyBytes }
  }
  const selected = keyColumns.map(idx => {
    const col = tuple[idx]
    return col !== undefined ? valueToCbor(col) : null
  })
  const keyBytes = encodeCanonicalCbor(selected)
  return { keyHex: bytesToHex(keyBytes), keyBytes }
}

function buildBuckets(
  tuples: ReadonlyMap<string, DatalogTuple>,
  keyColumns: readonly number[],
): Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }> {
  const grouped = new Map<string, { keyBytes: Uint8Array; items: Array<{ readonly key: string; readonly tuple: DatalogTuple }> }>()
  for (const [tKey, tuple] of tuples) {
    const { keyHex, keyBytes } = encodeKeyForTuple(tuple, keyColumns)
    let bucket = grouped.get(keyHex)
    if (bucket === undefined) {
      bucket = { keyBytes, items: [] }
      grouped.set(keyHex, bucket)
    }
    bucket.items.push({ key: tKey, tuple })
  }
  const out = new Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }>()
  for (const [keyHex, bucket] of grouped) {
    bucket.items.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
    const valueBytes = encodeCanonicalCbor(bucket.items.map(item => item.tuple.map(valueToCbor)))
    out.set(keyHex, { keyBytes: bucket.keyBytes, valueBytes })
  }
  return out
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}

function nextPrefixUpperBound(prefix: Uint8Array): Uint8Array | undefined {
  const out = prefix.slice()
  for (let i = out.length - 1; i >= 0; i--) {
    if (out[i]! < 0xff) {
      out[i] = out[i]! + 1
      return out.subarray(0, i + 1)
    }
  }
  return undefined
}

/**
 * Portable, zero-SQLite incremental Datalog + Prolly View Engine.
 *
 * - Runs identically in browsers, Cloudflare Workers, and Node.
 * - Enforces strict base-vs-derived separation (rejects direct writes to derived relations).
 * - Feeds exact `(+derived, -derived)` deltas into `@chronolog/prolly`'s `mutateProllyTree`
 *   in O(Δ log N), supporting `order-keyed` prefix/range scans, inclusion/absence proofs,
 *   `savepoint()`/`rollback()` for undo-do-redo, and reactive delta subscriptions.
 */
export class IncrementalDatalogViews {
  readonly analyzed: AnalyzedProgram
  readonly #cas: ProllyCasStore
  readonly #partition: CasPartition
  readonly #evaluateOptions: EvaluateOptions
  readonly #customEvaluator: IncrementalDatalogViewsOptions['customEvaluator']
  readonly #baseRelNames = new Set<string>()
  readonly #base = new Map<string, Map<string, DatalogTuple>>()
  readonly #views = new Map<string, RelationRuntimeState>()
  readonly #listeners = new Map<string, Set<RelationDeltaListener>>()
  readonly #savepoints = new Map<number, SavepointState>()
  #nextSavepointId = 1
  #initialized = false

  constructor(
    program: string | DatalogProgram | AnalyzedProgram,
    options: IncrementalDatalogViewsOptions,
  ) {
    const parsed = typeof program === 'string'
      ? parseProgram(program)
      : ('program' in program ? program : program)
    this.analyzed = 'program' in parsed ? parsed : analyzeProgram(parsed)
    this.#cas = options.cas
    this.#partition = options.partition ?? 'public'
    this.#evaluateOptions = options.evaluateOptions ?? {}
    this.#customEvaluator = options.customEvaluator

    for (const [name, info] of this.analyzed.relations) {
      if (info.role === 'base') {
        this.#baseRelNames.add(name)
        this.#base.set(name, new Map())
      }
      const explicit = options.views?.[name]
      const proofKey = info.proofKey
      if (explicit !== undefined || proofKey !== undefined) {
        const keyMode: ProllyKeyMode = explicit?.keyMode ?? proofKey?.mode ?? 'hash-keyed'
        const keyColumns: readonly number[] = explicit?.keyColumns ?? proofKey?.columnIndices ?? [0]
        const domain = explicit?.domain ?? proofKey?.domainSep ?? `datalog:${name}`
        this.#views.set(name, {
          relation: name,
          keyMode,
          keyColumns,
          domain,
          root: '',
          tuples: new Map(),
          buckets: new Map(),
        })
      }
    }
  }

  async #ensureInitialized(): Promise<void> {
    if (this.#initialized) return
    for (const view of this.#views.values()) {
      view.root = await createEmptyProllyTree(this.#cas, {
        keyMode: view.keyMode,
        domain: view.domain,
        partition: this.#partition,
      })
    }
    this.#initialized = true
  }

  /** Apply authorized base-relation inserts and retractions, update Prolly roots incrementally, and emit exact deltas. */
  async applyDelta(delta: ViewDeltaInput): Promise<readonly RelationDelta[]> {
    await this.#ensureInitialized()

    // Strict base-vs-derived guard: clients may NEVER assert/retract derived relations directly!
    for (const rel of Object.keys(delta.inserts ?? {})) {
      if (!this.#baseRelNames.has(rel)) {
        throw new Error(`DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:${rel}`)
      }
    }
    for (const rel of Object.keys(delta.retractions ?? {})) {
      if (!this.#baseRelNames.has(rel)) {
        throw new Error(`DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:${rel}`)
      }
    }

    for (const [rel, tuples] of Object.entries(delta.retractions ?? {})) {
      const map = this.#base.get(rel)!
      for (const tuple of tuples) {
        map.delete(tupleKeyHex(tuple))
      }
    }
    for (const [rel, tuples] of Object.entries(delta.inserts ?? {})) {
      const map = this.#base.get(rel)!
      for (const tuple of tuples) {
        map.set(tupleKeyHex(tuple), tuple)
      }
    }

    const baseInput: Record<string, readonly DatalogTuple[]> = {}
    for (const [rel, map] of this.#base) {
      baseInput[rel] = [...map.values()]
    }

    const evalRes = this.#customEvaluator !== undefined
      ? this.#customEvaluator(this.analyzed, baseInput, this.#evaluateOptions)
      : evaluateProgram(this.analyzed, {
          ...this.#evaluateOptions,
          facts: baseInput,
        })

    const emitted: RelationDelta[] = []
    for (const view of this.#views.values()) {
      const nextTuples = new Map<string, DatalogTuple>()
      for (const tuple of evalRes.query(view.relation)) {
        nextTuples.set(tupleKeyHex(tuple), tuple)
      }

      const added: DatalogTuple[] = []
      const removed: DatalogTuple[] = []
      for (const [key, tuple] of nextTuples) {
        if (!view.tuples.has(key)) added.push(tuple)
      }
      for (const [key, tuple] of view.tuples) {
        if (!nextTuples.has(key)) removed.push(tuple)
      }
      if (added.length === 0 && removed.length === 0) continue

      const nextBuckets = buildBuckets(nextTuples, view.keyColumns)
      const mutations: ProllyMutation[] = []
      for (const [keyHex, prevBucket] of view.buckets) {
        if (!nextBuckets.has(keyHex)) {
          mutations.push({ type: 'delete', key: prevBucket.keyBytes })
        }
      }
      for (const [keyHex, nextBucket] of nextBuckets) {
        const prevBucket = view.buckets.get(keyHex)
        if (prevBucket === undefined || !bytesEqual(prevBucket.valueBytes, nextBucket.valueBytes)) {
          mutations.push({ type: 'set', key: nextBucket.keyBytes, value: nextBucket.valueBytes })
        }
      }

      if (mutations.length > 0) {
        view.root = await mutateProllyTree(this.#cas, view.root, mutations, { partition: this.#partition })
      }
      view.tuples = nextTuples
      view.buckets = nextBuckets

      const change: RelationDelta = {
        relation: view.relation,
        root: view.root,
        added,
        removed,
      }
      emitted.push(change)
      const subs = this.#listeners.get(view.relation)
      if (subs !== undefined) {
        for (const fn of subs) fn(change)
      }
    }

    return emitted
  }

  /** Capture a savepoint for deterministic undo-do-redo rollback. */
  async savepoint(): Promise<number> {
    await this.#ensureInitialized()
    const id = this.#nextSavepointId++
    const baseCopy = new Map<string, Map<string, DatalogTuple>>()
    for (const [rel, map] of this.#base) baseCopy.set(rel, new Map(map))
    const derivedCopy = new Map<string, {
      readonly root: string
      readonly tuples: Map<string, DatalogTuple>
      readonly buckets: Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }>
    }>()
    for (const [rel, view] of this.#views) {
      derivedCopy.set(rel, {
        root: view.root,
        tuples: new Map(view.tuples),
        buckets: new Map(view.buckets),
      })
    }
    this.#savepoints.set(id, { base: baseCopy, derived: derivedCopy })
    return id
  }

  /** Roll back base relations, derived tuples, and Prolly roots to an earlier savepoint. */
  rollback(savepointId: number): void {
    const snap = this.#savepoints.get(savepointId)
    if (snap === undefined) throw new Error(`DATALOG_UNKNOWN_SAVEPOINT:${savepointId}`)
    this.#base.clear()
    for (const [rel, map] of snap.base) this.#base.set(rel, new Map(map))
    for (const [rel, view] of this.#views) {
      const saved = snap.derived.get(rel)
      if (saved !== undefined) {
        view.root = saved.root
        view.tuples = new Map(saved.tuples)
        view.buckets = new Map(saved.buckets)
      }
    }
    for (const id of [...this.#savepoints.keys()]) {
      if (id >= savepointId) this.#savepoints.delete(id)
    }
  }

  /** Current tuples of a tracked relation. */
  query(relation: string): readonly DatalogTuple[] {
    const view = this.#views.get(relation)
    if (view !== undefined) return [...view.tuples.values()]
    const base = this.#base.get(relation)
    if (base !== undefined) return [...base.values()]
    return []
  }

  /** Current Prolly tree root for a committed relation view. */
  rootOf(relation: string): string | null {
    const view = this.#views.get(relation)
    return view !== undefined && view.root.length > 0 ? view.root : null
  }

  /** Lookup value for `key` (UTF-8 string or raw bytes) in a committed relation view. */
  lookup(relation: string, key: string | Uint8Array): readonly DatalogTuple[] | undefined {
    const view = this.#views.get(relation)
    if (view === undefined) return undefined
    const keyBytes = typeof key === 'string' ? utf8(key) : key
    const keyHex = bytesToHex(keyBytes)
    if (!view.buckets.has(keyHex)) return undefined
    const matched: DatalogTuple[] = []
    for (const tuple of view.tuples.values()) {
      if (encodeKeyForTuple(tuple, view.keyColumns).keyHex === keyHex) {
        matched.push(tuple)
      }
    }
    return matched
  }

  /** JSON-safe projection of `lookup()` for reducer sandboxes (`ctx.importLocalView`). */
  lookupJson(relation: string, key: string | Uint8Array): readonly (readonly unknown[])[] | undefined {
    const tuples = this.lookup(relation, key)
    if (tuples === undefined) return undefined
    return tuples.map(tuple => tuple.map(datalogValueToJson))
  }

  /** Range / prefix scan over an `order-keyed` Prolly relation view in O(limit + log N). */
  async scanRange(
    relation: string,
    options: {
      readonly prefix?: string | Uint8Array
      readonly start?: Uint8Array
      readonly end?: Uint8Array
      readonly limit?: number
    } = {},
  ): Promise<readonly { readonly key: Uint8Array; readonly value: Uint8Array; readonly valueHash: string }[]> {
    await this.#ensureInitialized()
    const view = this.#views.get(relation)
    if (view === undefined) throw new Error(`DATALOG_UNKNOWN_VIEW:${relation}`)
    if (view.keyMode !== 'order-keyed') {
      throw new Error(`DATALOG_RANGE_REQUIRES_ORDER_KEYED:${relation}`)
    }
    const prefixBytes = options.prefix === undefined
      ? undefined
      : (typeof options.prefix === 'string' ? utf8(options.prefix) : options.prefix)
    const start = options.start ?? prefixBytes
    const end = options.end ?? (prefixBytes !== undefined ? nextPrefixUpperBound(prefixBytes) : undefined)
    const rangeOpts: ProllyRangeOptions = {
      ...(start !== undefined ? { start } : {}),
      ...(end !== undefined ? { end } : {}),
      ...(options.limit !== undefined ? { limit: options.limit } : {}),
      partition: this.#partition,
    }
    return rangeProllyEntries(this.#cas, view.root, rangeOpts)
  }

  /** Produce a pure-JS selective-disclosure inclusion or absence proof for `key` against this relation's Prolly root. */
  async proveLookup(relation: string, key: string | Uint8Array): Promise<{ readonly root: string; readonly proof: ProllyProof }> {
    await this.#ensureInitialized()
    const view = this.#views.get(relation)
    if (view === undefined) throw new Error(`DATALOG_UNKNOWN_VIEW:${relation}`)
    const keyBytes = typeof key === 'string' ? utf8(key) : key
    const proof = await proveProllyLookup(this.#cas, view.root, keyBytes, { partition: this.#partition })
    return { root: view.root, proof }
  }

  /** Verify a lookup proof produced by `proveLookup` without SQLite or any VM. */
  verifyLookupProof(root: string, proof: ProllyProof, options?: VerifyProllyProofOptions): boolean {
    return verifyProllyProof(root, proof, options).valid
  }

  /** Subscribe to exact incremental `(+added, -removed)` deltas for a tracked relation. */
  subscribe(relation: string, listener: RelationDeltaListener): () => void {
    let set = this.#listeners.get(relation)
    if (set === undefined) {
      set = new Set()
      this.#listeners.set(relation, set)
    }
    set.add(listener)
    return () => { set.delete(listener) }
  }
}
