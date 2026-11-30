/* eslint-disable @typescript-eslint/no-base-to-string -- `String(x)` reproduces the VM's coercion of reducer arguments exactly. */
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { verifyEd25519Sync } from '@chronolog/crypto'
import { canonicalEventPayload, HOST_PASS_SATISFIES, isControlTopic, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import { tryParseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { jsonShape, normalizeShared, withinJsonLimits, adoptJsonShape, entrySize, JSON_MAX_NODES } from './json-tree.js'
import { HOST_BYTES_PER_FUEL, HOST_CALL_FUEL, ReducerStuckError, hostBytesFuel } from './wasm-sandbox.js'
import { STD_JETS } from './std/jets.generated.js'
import { executionAuthorHead, ExecutionMissingDependencyError, executionReceipt, executionTopicHead, type ExecutionStateView } from './execution-state.js'

/**
 * Native jets: the standard control modules (`chronolog/admission`, `chronolog/groups`, ...) run as
 * host JavaScript instead of in QuickJS when the invoked module resolves to the exact source a jet
 * was compiled from (`tools/build-std-jets.ts`, selected by pinned hash together with the hashes
 * of every standard module it imports and the builtin ids it needs).
 *
 * A jet call reproduces a QuickJS call of the same code: the same arguments (deep-frozen), the same
 * `ctx` members and coercions, the same `chronolog:crypto` / `chronolog:cas` results and errors, a
 * fresh module instance per call, and the same result normalization (`__viewExport` + the host
 * rebuild: new containers with sorted keys, inputs reused). Anything it cannot reproduce exactly
 * (a thrown error other than `ctx.reject`, a result the export would refuse, a deep recursion, a
 * builtin it does not emulate, `ctx.mountQuery`) bails out: the call is run in the VM instead.
 * Differential tests (`native-jets.test.ts`, `CHRONOLOG_NATIVE_JETS=shadow`) hold jets to identical
 * results, events and state roots.
 *
 * Under metering a jet call also reports sound bounds `[lower, upper]` on the fuel the VM would
 * have charged for it (see `JetAccount`); the sandbox accepts, exhausts or re-runs in the VM.
 */
export interface StdJet {
  /** The standard module specifier (`chronolog/admission`, ...). */
  readonly spec: string
  /** `cas:sha256-<hex>` of the module source the jet was compiled from. */
  readonly ref: string
  /** Specifiers the module imports: builtins (`chronolog:*`) and other standard modules. */
  readonly imports: readonly string[]
  /** Exported names (`default` for the default export). */
  readonly exports: readonly string[]
  instantiate(rt: { import(specifier: string): Record<string, unknown> }, guard: JetGuard): Record<string, unknown>
}

/** Base class of the jet runtime's own aborts, which no catch clause of a jet can swallow. */
export class NativeAbort extends Error {}

/** The jet cannot reproduce this call exactly: run it in the VM. */
export class NativeBail extends NativeAbort {
  constructor(readonly reason: string) { super(`NATIVE_BAIL:${reason}`) }
}

/** Polls between two wall-clock checks of an unmetered jet call. */
const POLLS_PER_CHECK = 1 << 16

/**
 * Per-call guard of a jet (`__jet_c` in generated code): poll counter (watchdog + fuel upper bound),
 * call depth (bails out past `maxDepth`) and the rethrow of aborts in catch clauses.
 */
export class JetGuard {
  p = 0
  next = POLLS_PER_CHECK
  d = 0
  constructor(readonly maxDepth: number, readonly deadlineMs: number, readonly isAbort: (err: unknown) => boolean) {}
  tick(): void {
    if (this.deadlineMs !== Infinity && Date.now() > this.deadlineMs) throw new ReducerStuckError()
    this.next = this.p + POLLS_PER_CHECK
  }
  deep(): never { throw new NativeBail('depth') }
  rethrow(err: unknown): void {
    if (err instanceof NativeAbort || err instanceof ReducerStuckError || this.isAbort(err)) throw err
  }
}

/**
 * Fuel bounds of one jet call, in the VM's units. `lower` counts only charges the VM makes for
 * certain (host bridge calls, signature checks and hashed bytes, nested calls' lower bounds, the
 * module graph's phase-1 fuel); `upper` adds generous bounds for what the VM may charge beyond:
 * interrupt ticks (one per `POLLS_PER_TICK` polls, bounded by the static poll weights the generator
 * puts on every function and loop iteration) and the JSON transfer meter (every input occurrence
 * filled whole, twice, with escapes, plus the export of the result).
 */
export class JetAccount {
  lower = 0
  upper = 0
  /** Transfer-meter bytes (upper bound). */
  transfer = 0
  /** Values crossing the boundary (inputs and outputs), for the bridge's own VM-side polls. */
  values = 0
  addExact(units: number): void { this.lower += units; this.upper += units }
  /** An input occurrence (argument, `ctx.topic()`, `ctx.query()` result) the VM would expose as a view. */
  addView(value: JsonValue): void {
    if (value === null || typeof value !== 'object') { this.transfer += VIEW_ROOT_BYTES; this.values += 1; return }
    const s = jsonShape(value)
    this.transfer += VIEW_TEXT_FACTOR * s.size + VIEW_NODE_FACTOR * s.nodes + VIEW_ROOT_BYTES
    this.values += s.nodes
  }
}

/** QuickJS polls (calls and branches) per interrupt tick (one fuel unit). */
export const POLLS_PER_TICK = 10_000
/** VM-side polls charged per value crossing the bridge (view links, fills, freezing, export walk). */
const BRIDGE_POLLS_PER_VALUE = 64
/** Fixed polls of one call outside the reducer's code (ctx creation, argument views, export). */
const CALL_POLLS = 4096
/** Transfer bytes per unit of JSON text size (escapes inflate text up to 6x) and per value. */
const VIEW_TEXT_FACTOR = 16
const VIEW_NODE_FACTOR = 256
const VIEW_ROOT_BYTES = 256

/** Upper bound of the VM fuel a jet call would charge beyond `account.lower`. */
export function finishUpperBound(account: JetAccount, polls: number, phase1Fuel: number): void {
  const pollTotal = polls + CALL_POLLS + BRIDGE_POLLS_PER_VALUE * account.values
  account.upper += Math.ceil(pollTotal / POLLS_PER_TICK) + 1 + Math.ceil(account.transfer / HOST_BYTES_PER_FUEL) + 1 + phase1Fuel
  account.lower += phase1Fuel
}

/** Objects reached from jet inputs: deep-frozen once, and "views" for result normalization. */
const frozenInputs = new WeakSet<object>()

/** Deep-freeze a host JSON tree in place (memoized; trees are immutable kernel values). */
export function freezeInput(value: JsonValue): void {
  if (value === null || typeof value !== 'object' || frozenInputs.has(value)) return
  const todo: object[] = [value]
  while (todo.length > 0) {
    const v = todo.pop()!
    if (frozenInputs.has(v)) continue
    frozenInputs.add(v)
    Object.freeze(v)
    const children: readonly unknown[] = Array.isArray(v) ? v : Object.values(v)
    for (const c of children) if (c !== null && typeof c === 'object' && !frozenInputs.has(c)) todo.push(c)
  }
}

/**
 * The host value the VM's `__viewExport` + `JsonBridge.import` would produce for a jet result:
 * input objects are reused (`normalizeShared`), new containers are rebuilt with sorted keys,
 * `undefined` object values dropped, `-0` read back as `0`. Throws `NativeBail` wherever the export
 * would raise, so the VM reports it.
 */
export function importNativeResult(out: unknown, account: JetAccount | null): JsonValue {
  let count = 0
  const conv = (v: unknown, depth: number): JsonValue => {
    if (++count > JSON_MAX_NODES) throw new NativeBail('output_limits')
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) throw new NativeBail('output_number')
      return Object.is(v, -0) ? 0 : v
    }
    if (typeof v !== 'object') throw new NativeBail('output_type')
    if (frozenInputs.has(v)) return normalizeShared(v)
    if (depth > 32) throw new NativeBail('output_limits')
    let nodes = 1, height = 0, size = 2
    if (Array.isArray(v)) {
      const list: JsonValue[] = []
      for (let i = 0; i < v.length; i++) {
        const c: unknown = v[i]
        if (c === undefined) throw new NativeBail('output_undefined')
        const x = conv(c, depth + 1)
        const s = jsonShape(x)
        nodes += s.nodes; size += entrySize(null, s.size); if (s.height + 1 > height) height = s.height + 1
        list.push(x)
      }
      adoptJsonShape(list, nodes, height, size)
      return list
    }
    const proto: unknown = Object.getPrototypeOf(v)
    if (proto !== Object.prototype && proto !== null) throw new NativeBail('output_object')
    const entries: [string, JsonValue][] = []
    for (const k of Object.keys(v)) {
      const c: unknown = (v as Record<string, unknown>)[k]
      if (c === undefined) continue
      entries.push([k, conv(c, depth + 1)])
    }
    entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    const rec: Record<string, JsonValue> = {}
    for (const [k, x] of entries) {
      Object.defineProperty(rec, k, { value: x, enumerable: true, writable: true, configurable: true })
      const s = jsonShape(x)
      nodes += s.nodes; size += entrySize(k, s.size); if (s.height + 1 > height) height = s.height + 1
    }
    adoptJsonShape(rec, nodes, height, size)
    return rec
  }
  const result = out === undefined ? null : conv(out, 0)
  if (!withinJsonLimits(jsonShape(result))) throw new NativeBail('output_limits')
  if (account !== null) {
    const s = jsonShape(result)
    account.transfer += VIEW_TEXT_FACTOR * s.size + VIEW_NODE_FACTOR * s.nodes + VIEW_ROOT_BYTES
    account.values += s.nodes
  }
  return result
}

/** Message bytes of a crypto argument exactly as the VM's `ctx.dump` + coercion produce them. */
function messageBytes(raw: unknown): Uint8Array {
  // The VM dumps anything but a string through JSON (a Uint8Array becomes an index map): leave
  // those to the VM.
  if (typeof raw === 'string') return utf8(raw)
  throw new NativeBail('crypto_message')
}

export interface JetCallInput {
  readonly method: string
  readonly exportName: string
  readonly logId: string | null
  readonly state: JsonValue
  readonly payload: JsonValue
  readonly tx?: { readonly author: string; readonly authorTimestampMs: number; readonly [key: string]: unknown }
  readonly conflict?: unknown
  readonly config?: JsonValue
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly executionState: ExecutionStateView | null
  readonly publicOnly: boolean
  readonly cas: ContentAddressedStore
  readonly casPartition: CasPartition
  readonly readOnly: boolean
  readonly onCasRead?: (hash: string) => void
}

export interface JetHost {
  /** Nested `ctx.query()` (the sandbox's semantics: depth limit, memo, VM or jet). */
  query(topicName: string, inputJson: string): JsonValue
  /** Uncatchable missing CAS node (the sandbox's `MissingDependencyError`). */
  missing(hash: string): never
  /** True for the sandbox's own uncatchable errors (missing dependency, stack). */
  isAbort(err: unknown): boolean
  /** A ctx member or a stateful builtin ran (nested-query memo purity). */
  touch(): void
}

export type JetResult = { readonly ok: true; readonly value: JsonValue } | { readonly ok: false; readonly code: string; readonly detail?: string }

const CRYPTO_BUILTIN = 'chronolog:crypto'
const CAS_BUILTIN = 'chronolog:cas'
export const SIGNATURE_FUEL = 20

/**
 * Run one jet call. Throws `NativeBail` (run it in the VM), `ReducerStuckError` (watchdog) or the
 * host's missing-dependency error; otherwise returns what the VM would.
 */
export function runJet(
  jet: StdJet,
  input: JetCallInput,
  host: JetHost,
  options: { readonly maxDepth: number; readonly deadlineMs: number; readonly account: JetAccount | null },
): { readonly result: JetResult; readonly polls: number } {
  const account = options.account
  const guard = new JetGuard(options.maxDepth, options.deadlineMs, err => host.isAbort(err))
  const hostCall = (bytes?: number): void => {
    if (account !== null) account.addExact(bytes === undefined ? HOST_CALL_FUEL : HOST_CALL_FUEL + hostBytesFuel(bytes))
  }
  const crypto = Object.freeze({
    sha256(data: unknown): string {
      const bytes = messageBytes(data)
      hostCall(bytes.byteLength)
      return bytesToHex(sha256Sync(bytes))
    },
    hmacSha256(): never { throw new NativeBail('hmac') },
    verifyEd25519(pub: unknown, msg: unknown, sig: unknown): boolean {
      const pubHex = String(pub), sigHex = String(sig)
      if (!/^[0-9a-f]{64}$/u.test(pubHex) || !/^[0-9a-f]{128}$/u.test(sigHex)) { hostCall(); return false }
      const bytes = messageBytes(msg)
      if (account !== null) account.addExact(HOST_CALL_FUEL + SIGNATURE_FUEL + hostBytesFuel(bytes.byteLength))
      return verifyEd25519Sync(hexToBytes(pubHex), bytes, hexToBytes(sigHex))
    },
    verifyP256(): never { throw new NativeBail('p256') },
    canonicalJson(value: unknown): string {
      let val: JsonValue
      try {
        val = normalizeJsonValue(value === undefined || value === null || typeof value !== 'object' ? value : JSON.parse(JSON.stringify(value)) as unknown)
      } catch { throw new NativeBail('canonical_json') }
      const text = canonicalEventPayload(val)
      hostCall(text.length)
      return text
    },
  })
  const casPartition = input.casPartition
  const readPartition: CasPartition | 'any' = casPartition === 'public' ? 'public' : 'any'
  const executionState = (readPartition === 'public' || input.publicOnly) && input.executionState !== null
    ? { partitions: input.executionState.partitions.filter(partition => partition.id === 'public') }
    : input.executionState
  const readExecution = <T>(read: () => T): T => {
    try { return read() } catch (error) {
      if (error instanceof ExecutionMissingDependencyError) return host.missing(error.hash)
      throw error
    }
  }
  const cas = Object.freeze({
    put(): never { throw new NativeBail('cas_put') },
    get(raw: unknown): string {
      host.touch()
      const rawHash = String(raw)
      const hash = tryParseCasRef(rawHash) ?? rawHash
      if (!/^[0-9a-f]{64}$/u.test(hash)) throw new NativeBail('cas_hash')
      const node = input.cas.getSync(hash, readPartition)
      if (node === null) host.missing(hash)
      input.onCasRead?.(hash)
      hostCall(node.bytes.byteLength)
      return JSON.stringify({ bytesHex: bytesToHex(node.bytes), links: node.links })
    },
  })

  // A fresh module graph per call, as a fresh QuickJS context would evaluate it.
  const instances = new Map<string, Record<string, unknown>>()
  const load = (spec: string): Record<string, unknown> => {
    if (spec === CRYPTO_BUILTIN) return crypto
    if (spec === CAS_BUILTIN) { host.touch(); return cas }
    let inst = instances.get(spec)
    if (inst === undefined) {
      const dep = STD_JETS[spec]
      if (dep === undefined) throw new NativeBail(`import:${spec}`)
      inst = dep.instantiate(rt, guard)
      instances.set(spec, inst)
    }
    return inst
  }
  const rt = { import: load }

  const tx = input.tx
  const topicCache = new Map<string, JsonValue>()
  const topic = (name: unknown): JsonValue => {
    member()
    const key = String(name)
    if (input.publicOnly && !isControlTopic(key)) return null
    if (topicCache.has(key)) return topicCache.get(key)!
    const value = Object.hasOwn(input.topics, key) ? input.topics[key]! : null
    freezeInput(value)
    account?.addView(value)
    topicCache.set(key, value)
    return value
  }
  const member = (): void => { host.touch(); if (account !== null) account.addExact(HOST_CALL_FUEL) }
  const stringifyInput = (v: unknown): string => {
    const json = JSON.stringify(v === undefined ? null : v) as string | undefined
    if (json === undefined) throw new NativeBail('query_input')
    return json
  }
  const query = (name: unknown, q: unknown): JsonValue => {
    member()
    const key = String(name)
    const value = host.query(key, stringifyInput(q))
    freezeInput(value)
    account?.addView(value)
    return value
  }
  const can = (capability: unknown, actor?: unknown): boolean => {
    member()
    const resolvedActor = actor === undefined ? (tx?.author ?? '') : String(actor)
    const qInput: Record<string, unknown> = {
      kind: 'can',
      capability: String(capability),
      actor: resolvedActor,
      atMs: tx?.authorTimestampMs ?? 0,
      ...(tx?.attestation !== undefined && resolvedActor === tx.author && HOST_PASS_SATISFIES.includes(String(capability)) ? { attestation: tx.attestation } : {}),
    }
    try {
      return host.query('$admission', JSON.stringify(qInput)) === true
    } catch (err) {
      if (err instanceof NativeAbort || err instanceof ReducerStuckError || host.isAbort(err)) throw err
      return false
    }
  }
  const reject = (code?: unknown, detail?: unknown): never => {
    const err = new Error(detail !== undefined ? String(detail) : String(code || 'rejected')) as Error & Record<string, unknown>
    err.__chronologReject = true
    err.code = typeof code === 'string' && code.length > 0 ? code : 'rejected'
    if (detail !== undefined && detail !== null) err.detail = String(detail)
    throw err
  }
  const mount = (name: unknown): JsonValue => {
    const m = topic('$mounts')
    if (m === null || typeof m !== 'object' || Array.isArray(m)) return null
    const mounts = (m as Readonly<Record<string, JsonValue>>).mounts
    return mounts !== null && typeof mounts === 'object' && !Array.isArray(mounts) && Object.prototype.hasOwnProperty.call(mounts, String(name))
      ? (mounts as Readonly<Record<string, JsonValue>>)[String(name)]! : null
  }
  const config = input.config ?? null
  freezeInput(config)
  account?.addView(config)
  const ctx = Object.freeze({
    logId: input.logId,
    topic,
    query,
    can,
    reject,
    mount,
    mountQuery: (): never => { throw new NativeBail('mount_query') },
    opOutcome: (opId: unknown): string | null => {
      member()
      return readExecution(() => executionReceipt(input.cas, executionState, String(opId))?.outcome ?? null)
    },
    topicLastOpId: (name: unknown): string | null => {
      member()
      const topic = String(name)
      return input.publicOnly && !isControlTopic(topic) ? null : readExecution(() => executionTopicHead(input.cas, executionState, topic))
    },
    authorLastOpId: (author?: unknown): string | null => {
      member()
      const key = author === undefined ? (tx?.author ?? '') : String(author)
      return key.length > 0 ? readExecution(() => executionAuthorHead(input.cas, executionState, key)?.opId ?? null) : null
    },
    authorLastOpTime: (author?: unknown): number | null => {
      member()
      const key = author === undefined ? (tx?.author ?? '') : String(author)
      return key.length > 0 ? readExecution(() => {
        const head = executionAuthorHead(input.cas, executionState, key)
        return head === null ? null : Number(head.authorTimestampMs)
      }) : null
    },
    config,
  })

  const method = input.method
  const exports = load(jet.spec)
  const target = exports[input.exportName === 'default' ? 'default' : input.exportName]
  if (target === null || target === undefined || (typeof target !== 'object' && typeof target !== 'function')) {
    return { result: { ok: false, code: `vm:missing_method:${method}` }, polls: guard.p }
  }
  const fn = (target as Record<string, unknown>)[method]
  if (typeof fn !== 'function') return { result: { ok: false, code: `vm:missing_method:${method}` }, polls: guard.p }
  const txValue = (tx === undefined ? null : { ...tx, payload: input.payload }) as JsonValue
  const payload = input.payload
  const args: JsonValue[] = method === 'reduce' || method === 'authorize' || method === 'authorizeLogTarget' ? [input.state, txValue]
    : method === 'verify'
      ? [
          payload !== null && typeof payload === 'object' && !Array.isArray(payload) ? (payload as Record<string, JsonValue>).before ?? null : null,
          payload !== null && typeof payload === 'object' && !Array.isArray(payload) ? (payload as Record<string, JsonValue>).after ?? null : null,
          txValue,
        ]
      : method === 'onConflict' ? [input.state, txValue, (input.conflict ?? null) as JsonValue]
        : method === 'query' || method === 'admit' ? [input.state, payload]
          : method === 'derive' ? [payload]
            : [input.state]
  for (const a of args) { freezeInput(a); account?.addView(a) }
  const ctxIndex = method === 'verify' ? 3 : method === 'derive' || method === 'describe' ? 1 : 2
  const callArgs: unknown[] = [...args]
  callArgs.splice(ctxIndex, 0, ctx)
  let out: unknown
  try {
    out = Reflect.apply(fn as (...a: unknown[]) => unknown, undefined, callArgs)
  } catch (err) {
    if (err instanceof NativeAbort || err instanceof ReducerStuckError || host.isAbort(err)) throw err
    if (err !== null && typeof err === 'object' && (err as { readonly __chronologReject?: unknown }).__chronologReject === true) {
      const rej = err as { readonly code?: unknown; readonly detail?: unknown }
      const code = typeof rej.code === 'string' && rej.code.length > 0 ? rej.code : 'rejected'
      const detail = typeof rej.detail === 'string' && rej.detail.length > 0 ? rej.detail : undefined
      const rejected = { ok: false as const, code, ...(detail === undefined ? {} : { detail }) }
      if (method === 'query' || method === 'describe' || method === 'derive' || method === 'admit') return { result: rejected, polls: guard.p }
      return { result: { ok: true, value: rejected }, polls: guard.p }
    }
    // Any other error: the VM reports it with its own message (reducer:crash, vm:limit, ...).
    throw new NativeBail('threw')
  }
  return { result: { ok: true, value: importNativeResult(out, account) }, polls: guard.p }
}

const selections = new WeakMap<object, Map<string, StdJet | null>>()

/**
 * The jet for invoking `specifier` under this import map and builtin set, or null: the specifier
 * must resolve to a jet's exact source hash, every standard module the jet graph imports must
 * resolve (through the same import map, as a leaf module) to its jet's hash, every builtin it
 * imports must be enabled with the expected id, and every module node must be readable in the
 * call's CAS partition (else the VM reports the missing dependency).
 */
export function selectJet(
  imports: Readonly<Record<string, string>>,
  builtins: Readonly<Record<string, string>>,
  specifier: string,
  exportName: string,
  cas: ContentAddressedStore,
  readPartition: CasPartition | 'any',
  builtinIds: Readonly<Record<string, string>>,
): StdJet | null {
  let byKey = selections.get(imports)
  if (byKey === undefined) { byKey = new Map(); selections.set(imports, byKey) }
  const key = `${specifier}\0${exportName}\0${readPartition}\0${JSON.stringify(builtins)}`
  if (byKey.has(key)) {
    const hit = byKey.get(key)!
    return hit !== null && jetGraphReadable(hit, imports, cas, readPartition) ? hit : null
  }
  const ref = tryParseCasRef(specifier) !== null ? specifier : imports[specifier]
  let found: StdJet | null = null
  if (ref !== undefined) {
    for (const jet of Object.values(STD_JETS)) {
      if (jet.ref === ref && jet.exports.includes(exportName) && jetGraphResolves(jet, imports, builtins, builtinIds, new Set())) { found = jet; break }
    }
  }
  byKey.set(key, found)
  return found !== null && jetGraphReadable(found, imports, cas, readPartition) ? found : null
}

function jetGraphResolves(jet: StdJet, imports: Readonly<Record<string, string>>, builtins: Readonly<Record<string, string>>, ids: Readonly<Record<string, string>>, seen: Set<StdJet>): boolean {
  if (seen.has(jet)) return true
  seen.add(jet)
  for (const spec of jet.imports) {
    if (spec.startsWith('chronolog:')) {
      if (ids[spec] === undefined || builtins[spec] !== ids[spec]) return false
      continue
    }
    const dep = STD_JETS[spec]
    if (dep === undefined || imports[spec] !== dep.ref || !jetGraphResolves(dep, imports, builtins, ids, seen)) return false
  }
  return true
}

const readable = new WeakMap<ContentAddressedStore, Set<string>>()
function jetGraphReadable(jet: StdJet, _imports: Readonly<Record<string, string>>, cas: ContentAddressedStore, readPartition: CasPartition | 'any'): boolean {
  let known = readable.get(cas)
  if (known === undefined) { known = new Set(); readable.set(cas, known) }
  const memoKey = `${readPartition}:${jet.ref}`
  if (known.has(memoKey)) return true
  const todo = [jet]
  const seen = new Set<StdJet>()
  while (todo.length > 0) {
    const j = todo.pop()!
    if (seen.has(j)) continue
    seen.add(j)
    const hash = tryParseCasRef(j.ref)!
    if (readPartition === 'public' ? !cas.hasSync(hash, 'public') : cas.getSync(hash, 'any') === null) return false
    for (const spec of j.imports) { const dep = STD_JETS[spec]; if (dep !== undefined) todo.push(dep) }
  }
  known.add(memoKey)
  return true
}

export { HOST_CALL_FUEL }
