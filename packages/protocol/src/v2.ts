import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, isSigningPublicKeyHex, isSignatureHex } from './primitives.js'
import type { SigningPrivateKey } from './primitives.js'
import {
  assertCanonicalCbor,
  compareBytes,
  decodeCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  JSON_MAX_VALUES,
  JSON_VALUE_LIMITS,
  encodeCanonicalCbor,
  equalBytes,
  hashDomainSync,
  utf8,
  type CborMapKey,
  type CborValue,
} from '@chronolog/canonical'
import { ProtocolError, protocolInvariant } from './errors.js'
import { domainSeparatedBytes, signDomain, verifyDomain, verifyMLDSA65Sync, type ProtocolDomain } from './primitives.js'
import { bytesToHex, hexToBytes } from './bytes.js'
import { branchLineageFromCbor, branchLineageToCbor, verifyBranchLineage, type BranchLineage, type GenesisLineage } from './branches.js'

export const V2_OP_DOMAIN = 'chronolog/op/v1' as unknown as ProtocolDomain
export const CONTROL_TOPICS = Object.freeze([
  '$reducers',
  '$admission',
  '$seals',
  '$keys',
  '$publications',
  '$retention',
  '$mounts',
  '$builders',
  '$branches',
  '$observations',
  '$exports',
  '$authority',
  '$outbox',
] as const)

const CONTROL_TOPIC_SET = new Set<string>(CONTROL_TOPICS)
const HEX32 = /^[0-9a-f]{64}$/u
const MAX_TOPIC_NAME_BYTES = 128
const MAX_UPDATES_PER_OP = 64
const MAX_OP_ID_BYTES = 512

export type OperationVisibility = 'public' | 'encrypted'

export type JsonValue = null | boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue }
export type EventPayload = JsonValue

/**
 * Maximum canonical JSON byte length for one emitted application event payload.
 * Command/query arguments use the larger JSON_VALUE_LIMITS domain. Events carrying multiple
 * ML-DSA-65 public keys (3,904 hex chars each) and ML-KEM-768 sealed boxes fit without clipping.
 */
export const MAX_EVENT_BYTES = 65_536

/**
 * The bound on one signed control operation (a public op whose updates all target `$*` topics),
 * in encoded bytes. Every control op is replicated to every replica and stored by blind hosts,
 * which refuse larger ones (Tendriller's control store answers `size`); sessions refuse to author
 * one (`CONTROL_OP_TOO_LARGE`), and bulk control data (large lockbox sets) moves to CAS nodes the
 * op names instead.
 */
export const MAX_CONTROL_OP_BYTES = 256 * 1024

/** Inline CAS limits for an encrypted private reducer update. */
export const MAX_PRIVATE_REDUCER_CAS_NODES = 512
export const MAX_PRIVATE_REDUCER_INLINE_BYTES = 4 * 1024 * 1024

/**
 * Time window of a host attestation (`chronolog/host-attestation/v2`), checked by
 * `chronolog/admission` against the admitting operation's `authorTimestampMs` only (never a wall
 * clock): `issuedAt - HOST_ATTESTATION_SKEW_MS <= authorTimestampMs < expiresAtMs` and
 * `authorTimestampMs <= issuedAt + HOST_ATTESTATION_MAX_AGE_MS`. The skew bounds how far an
 * admission can be dated before the host issued the attestation; the age bounds how long after.
 */
export const HOST_ATTESTATION_SKEW_MS = 120_000
export const HOST_ATTESTATION_MAX_AGE_MS = 3_600_000

/**
 * Host passes: a `chronolog/host-attestation/v2` record with `grant: 'pass'`, `capabilities` and
 * `expiresAtMs`, carried in `OperationCore.attestation` and honoured per operation by
 * `chronolog/admission` under the policy's `passes` (never on a private log: the kernel rejects
 * any op with an attestation there, `attestation_private_log`). A pass may carry only
 * `HOST_PASS_CAPABILITIES` and satisfies only `HOST_PASS_SATISFIES` checks (a writer pass also
 * satisfies `member` and `reader`); it never grants `administrator`, `publisher`, `guardian` or
 * any `scope:*`, and a pass record never admits a member.
 */
export const HOST_PASS_CAPABILITIES: readonly string[] = Object.freeze(['writer'])
export const HOST_PASS_SATISFIES: readonly string[] = Object.freeze(['writer', 'member', 'reader'])
/** Default and largest `passes.maxAgeMs` (how long after `issuedAt` a pass still acts). */
export const HOST_PASS_DEFAULT_MAX_AGE_MS = 24 * 3_600_000
export const HOST_PASS_MAX_MAX_AGE_MS = 30 * 24 * 3_600_000

/** Bounded canonical JSON, shared by event bodies, attestations, and public application metadata. */
export function canonicalJson(
  payload: JsonValue,
  limits: { readonly maxBytes: number; readonly maxNodes: number; readonly maxDepth: number } = { maxBytes: 65_536, maxNodes: 8192, maxDepth: 32 },
): string {
  for (const bound of [limits.maxBytes, limits.maxNodes, limits.maxDepth]) {
    protocolInvariant(Number.isSafeInteger(bound) && bound > 0, 'SCHEMA_INVALID', 'Invalid JSON limits')
  }
  let nodes = 0
  const visit = (value: unknown, depth: number): string => {
    protocolInvariant(depth <= limits.maxDepth && ++nodes <= limits.maxNodes, 'SCHEMA_INVALID', 'JSON payload is too complex')
    if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value)
    if (typeof value === 'number') {
      protocolInvariant(Number.isFinite(value), 'SCHEMA_INVALID', 'Numbers must be finite')
      return JSON.stringify(Object.is(value, -0) ? 0 : value)
    }
    if (Array.isArray(value)) {
      protocolInvariant(Reflect.ownKeys(value).length === value.length + 1, 'SCHEMA_INVALID', 'Arrays cannot carry extra properties')
      const entries: string[] = []
      for (let i = 0; i < value.length; i++) {
        const desc = Object.getOwnPropertyDescriptor(value, i)
        protocolInvariant(desc !== undefined && 'value' in desc && desc.enumerable === true, 'SCHEMA_INVALID', 'Arrays require dense elements')
        entries.push(visit(desc.value, depth + 1))
      }
      return `[${entries.join(',')}]`
    }
    protocolInvariant(
      typeof value === 'object' && value !== null && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null),
      'SCHEMA_INVALID',
      'Payload must contain JSON values',
    )
    const keys = Object.keys(value).sort()
    protocolInvariant(Reflect.ownKeys(value).length === keys.length, 'SCHEMA_INVALID', 'Objects require enumerable string keys')
    return `{${keys.map(key => {
      const desc = Object.getOwnPropertyDescriptor(value, key)!
      protocolInvariant('value' in desc, 'SCHEMA_INVALID', 'Accessors are prohibited')
      return `${JSON.stringify(key)}:${visit(desc.value, depth + 1)}`
    }).join(',')}}`
  }
  const encoded = visit(payload, 0)
  protocolInvariant(utf8(encoded).length <= limits.maxBytes, 'SCHEMA_INVALID', 'JSON payload is too large')
  return encoded
}

export function canonicalEventPayload(payload: EventPayload): string {
  return canonicalJson(payload, { maxBytes: MAX_EVENT_BYTES, maxNodes: 4096, maxDepth: 32 })
}

export interface RuntimeManifest {
  readonly js: string
  readonly builtins: Readonly<Record<string, string>>
}

export interface TopicVerificationRef {
  readonly drvRef: string
  readonly outputRef: string
}

export interface TopicBinding {
  readonly module: string
  readonly export?: string
  readonly config?: JsonValue
  /**
   * Opaque key group (lowercase 64-hex id from `$keys.groups`) whose encrypted operations alone may
   * write this topic on a private log; omitted means the `default` group. Group ids are opaque, so
   * the binding reveals which topics share a key group but never a group's label or members.
   */
  readonly group?: string
  /**
   * Fuel policy of every invocation of this binding (`reduce`, `query`, `authorize`, `verify`,
   * `admit`, ...): one budget per top-level invocation, shared by its nested queries and host
   * bridges. Omitted means `'inherit'` (metered at genesis `limits.maxFuel`). `unmetered` applies
   * only when the binding's resolved module hash is explicitly on `$reducers.unmetered`,
   * including standard modules; otherwise the binding runs at the inherited metered budget.
   */
  readonly fuel?: FuelPolicy
  /**
   * Provenance: the `chronolog-drv/v2` derivation (`cas:sha256-…`) that built the bound module, so
   * the binding references `{ outputRef: module, derivation }`. Claims about it are checked and
   * challengeable through `$builders`; it never changes how the binding executes.
   */
  readonly derivation?: string
  /**
   * When true, module resolution for this direct `cas:sha256-…` binding forbids fallback to ambient
   * `$reducers.imports` (all bare imports must resolve inside the package's own `dependencies` or
   * allowed `chronolog:*` builtins). Allows spec-sealing this topic without freezing `$reducers.imports`.
   */
  readonly closedImports?: boolean
  /**
   * Verification provenance keyed by spec id (`$seals.specs[topic][specId]` or advisory id):
   * each entry names the verification derivation and its `chronolog-verify-result/v1` output ref.
   */
  readonly verifications?: Readonly<Record<string, TopicVerificationRef>>
}

/** Version of the `$reducers` fuel-policy schema (`fuelPolicy`, `unmetered`, bindings' `fuel`, `quarantined`). */
export const FUEL_POLICY_VERSION = 1
/** Per-binding fuel policy (`$reducers.topics[t].fuel`). */
export type FuelPolicy =
  | 'inherit'
  | { readonly mode: 'metered'; readonly max: number }
  | { readonly mode: 'unmetered' }
/** Most module hashes `$reducers.unmetered` may list. */
export const MAX_UNMETERED_MODULES = 1024
/** Most operation ids `$reducers.quarantined` may list. */
export const MAX_QUARANTINED_OPS = 4096

/** The log's default key group id. Every other key group id is an opaque lowercase 64-hex string. */
export const DEFAULT_KEY_GROUP = 'default'

/**
 * Encrypted topic holding key group `group`'s private path and reducer seals (`chronolog/seals:privateSeals`).
 * On private logs `$seals.paths` may only name `$*` topics; application-topic path and reducer seals
 * live here, inside the group's own partition, and the kernel enforces them there.
 */
export const PRIVATE_SEALS_PREFIX = 'chronolog.seals.'
export function privateSealsTopic(group: string = DEFAULT_KEY_GROUP): string {
  return `${PRIVATE_SEALS_PREFIX}${group}`
}

/**
 * Encrypted topic holding key group `group`'s private application reducer bindings and import map
 * (`chronolog/admission:privateReducers`). On private logs, application topics, schemas, and reducer
 * modules live here rather than in public `$reducers` / `control_cas`.
 */
export const PRIVATE_REDUCERS_PREFIX = 'chronolog.reducers.'
export function privateReducersTopic(group: string = DEFAULT_KEY_GROUP): string {
  return `${PRIVATE_REDUCERS_PREFIX}${group}`
}

/**
 * Encrypted topic holding key group `group`'s encrypted UI publications & branch manifests.
 */
export const PRIVATE_PUBLICATIONS_PREFIX = 'chronolog.publications.'
export function privatePublicationsTopic(group: string = DEFAULT_KEY_GROUP): string {
  return `${PRIVATE_PUBLICATIONS_PREFIX}${group}`
}

/**
 * Deterministic, collision-free topic name for an application topic owned by a non-default key group
 * (`g.<64-hex>.<name>`). Self-identifying so `groupOfTopic` never depends on which other groups a
 * replica can decrypt.
 */
const PRIVATE_GROUP_TOPIC_RE = /^g\.([0-9a-f]{64})\.(.+)$/u
export function privateGroupTopic(group: string, name: string): string {
  if (group === DEFAULT_KEY_GROUP) return name
  protocolInvariant(HEX32.test(group), 'SCHEMA_INVALID', `Invalid key group: ${group}`)
  const topic = `g.${group}.${name}`
  assertValidTopicName(topic)
  return topic
}

/** Return the key group id if `topic` is `chronolog.reducers.<group>`, else null. */
export function privateReducersGroupOf(topic: string): string | null {
  if (!topic.startsWith(PRIVATE_REDUCERS_PREFIX)) return null
  const group = topic.slice(PRIVATE_REDUCERS_PREFIX.length)
  return isKeyGroupId(group) ? group : null
}

/** Return the key group id if `topic` is `chronolog.seals.<group>`, else null. */
export function privateSealsGroupOf(topic: string): string | null {
  if (!topic.startsWith(PRIVATE_SEALS_PREFIX)) return null
  const group = topic.slice(PRIVATE_SEALS_PREFIX.length)
  return isKeyGroupId(group) ? group : null
}

/** Return the key group id if `topic` is `chronolog.publications.<group>`, else null. */
export function privatePublicationsGroupOf(topic: string): string | null {
  if (!topic.startsWith(PRIVATE_PUBLICATIONS_PREFIX)) return null
  const group = topic.slice(PRIVATE_PUBLICATIONS_PREFIX.length)
  return isKeyGroupId(group) ? group : null
}

/**
 * Return the key group id self-identified by `topic`'s name (`chronolog.reducers.<g>`,
 * `chronolog.seals.<g>`, `chronolog.publications.<g>`, or `g:<64-hex>:<name>`), or null.
 */
export function selfIdentifiedGroupOf(topic: string): string | null {
  const r = privateReducersGroupOf(topic)
  if (r !== null) return r
  const s = privateSealsGroupOf(topic)
  if (s !== null) return s
  const p = privatePublicationsGroupOf(topic)
  if (p !== null) return p
  const m = PRIVATE_GROUP_TOPIC_RE.exec(topic)
  return m !== null ? m[1]! : null
}

/** An application topic: neither a `$*` control topic nor a reserved private system topic. */
export function isApplicationTopic(topic: string): boolean {
  return !isControlTopic(topic)
    && !topic.startsWith(PRIVATE_SEALS_PREFIX)
    && !topic.startsWith(PRIVATE_REDUCERS_PREFIX)
    && !topic.startsWith(PRIVATE_PUBLICATIONS_PREFIX)
}

/** True for `'default'` or an opaque lowercase 64-hex key-group id. */
export function isKeyGroupId(group: unknown): group is string {
  return group === DEFAULT_KEY_GROUP || (typeof group === 'string' && HEX32.test(group))
}

export interface ReducersConfig {
  readonly runtime: RuntimeManifest
  readonly imports: Readonly<Record<string, string>>
  readonly topics: Readonly<Record<string, TopicBinding>>
  /** Fuel-policy schema version (`FUEL_POLICY_VERSION`); omitted means 1. */
  readonly fuelPolicy?: number
  /**
   * Module and package hashes (`cas:sha256-<hex>`, strictly ascending) whose bindings may run
   * unmetered. Every module, including a standard module, requires an explicit entry. Edited by administrators only.
   */
  readonly unmetered?: readonly string[]
  /**
   * Operation ids (64-hex, strictly ascending) an administrator quarantined: when the kernel reaches
   * one, it records the outcome `rejected` / `quarantined` without evaluating it.
   */
  readonly quarantined?: readonly string[]
  /**
   * Fuel policy of the kernel's verifier binding: the budget one in-consensus verification (a
   * replay step proof, `verify: { kind: 'replay-step' }`) may spend, counted as the step's ops
   * times the verified log's per-call `maxFuel`. `'inherit'` or absent: any valid step (4,096 ops,
   * `MAX_STEP_OPS`, times this log's `limits.maxFuel`). A proof over budget gets the verdict `proof-invalid` / `verifier_fuel_exceeded`
   * (it falls back to the quorum), never a judgment of the claim.
   */
  readonly verifierFuel?: FuelPolicy
}

export interface GenesisLimits {
  readonly maxMemoryBytes: number
  readonly maxTopicStateBytes: number
  readonly maxUpdatesPerOp: number
  /**
   * Deterministic fuel budget per reducer call (shared by QuickJS interrupt ticks, metered WASM
   * instructions, SQLite VM steps and host bridges). Part of the signed genesis: every replica
   * enforces the exact same budget, so it has no implementation default.
   */
  readonly maxFuel: number
}

/** Canonical CAS roots of the execution state held for each consensus partition. */
export type ExecutionState = Readonly<Record<string, string>>

/** Immutable interpreter code, authenticated by genesis. Dependencies live in its pinned package. */
export type InterpretationMode = 'derive' | 'order-key' | 'append-only'

export interface InterpretationBinding {
  readonly module: string
  readonly export: string
  /**
   * Structural execution mode (default 'derive'; built-in chronological uses 'order-key'):
   * - 'order-key': pure per-fact `orderKey(fact, ctx)` -> canonical sort key tuple or null (O(1) cached, incremental index).
   * - 'append-only': settlement-ordered SMR batches (height-monotonic append, optional per-batch `orderBatch(facts, ctx)`).
   * - 'derive': general full-cut `derive(input, ctx)`.
   */
  readonly mode?: InterpretationMode
  /** When `mode === 'order-key'`, prepends `fact.authorTimestampMs` as primary coordinate for prefix stability under time-bounded settlement. */
  readonly primary?: 'authorTimestampMs'
  readonly config?: JsonValue
  /** One budget for the complete derive invocation, qualified by the initial $reducers allowlist. */
  readonly fuel?: FuelPolicy
}

export function normalizeInterpretationBinding(raw: unknown): InterpretationBinding {
  protocolInvariant(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'SCHEMA_INVALID', 'Invalid interpretation binding')
  const value = raw as Record<string, unknown>
  protocolInvariant(Object.keys(value).every(key => ['module', 'export', 'mode', 'primary', 'config', 'fuel'].includes(key)) &&
    typeof value.module === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(value.module) &&
    typeof value.export === 'string' && /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/u.test(value.export) &&
    (value.mode === undefined || value.mode === 'derive' || value.mode === 'order-key' || value.mode === 'append-only') &&
    (value.primary === undefined || (value.primary === 'authorTimestampMs' && value.mode === 'order-key')),
  'SCHEMA_INVALID', 'Interpretation requires a pinned module and export')
  return { module: value.module, export: value.export,
    ...(value.mode === undefined ? {} : { mode: value.mode }),
    ...(value.primary === undefined ? {} : { primary: value.primary }),
    ...(value.config === undefined ? {} : { config: normalizeJsonValue(value.config) }),
    ...(value.fuel === undefined ? {} : { fuel: parseFuelPolicy(normalizeJsonValue(value.fuel), 'interpretation') }) }
}

export interface LogGenesis {
  readonly version: 1
  readonly privateLog: boolean
  /** Immutable dependency contract. On-log programs cannot read external evidence or host views. */
  readonly executionEnvironment?: 'on-log'
  readonly interpretation?: InterpretationBinding
  readonly initialTopics: Readonly<Record<string, JsonValue>>
  readonly limits: GenesisLimits
  readonly salt: Uint8Array
  /** Initial public execution state. Private roots travel inside authenticated encrypted origin state. */
  readonly executionState?: ExecutionState
  /** Authenticated Merkle lineage of ordinary, independently governed origins. */
  readonly branch?: BranchLineage
}

export interface TopicUpdate {
  readonly topic: string
  readonly input: JsonValue
}

export type OperationAssumption =
  | { readonly kind: 'op_accepted'; readonly opId: string }
  | { readonly kind: 'op_rejected'; readonly opId: string }
  | { readonly kind: 'op_present'; readonly opId: string }
  | { readonly kind: 'topic_revision'; readonly topic: string; readonly lastOpId: string | null }
  | { readonly kind: 'author_last_op'; readonly author?: string; readonly lastOpId: string | null }
  | { readonly kind: 'query_match'; readonly topic: string; readonly query: JsonValue; readonly expect: JsonValue }

export interface OperationAssumptionsConfig {
  readonly checks: readonly OperationAssumption[]
  readonly onFailed?: 'reject' | 'record_conflict'
}

/** A host pass (`chronolog/host-attestation/v2`, `grant: 'pass'`) bound inside `OperationCore` (stateless public writers; refused on private logs). */
export interface OperationAttestation {
  readonly payload: JsonValue
  readonly signature: string
}

export const MAX_OP_ATTESTATION_BYTES = 16 * 1024

export interface OperationCore {
  readonly version: 1
  readonly logId: Uint8Array
  readonly author: Uint8Array
  readonly operationId: string
  readonly authorTimestampMs: bigint
  readonly nonce: Uint8Array
  readonly visibility: OperationVisibility
  readonly updates: readonly TopicUpdate[]
  readonly assumptions?: OperationAssumptionsConfig
  /** Original signed operation reapplied at this operation's time, with exactly the same updates. */
  readonly importedFrom?: SignedOperation
  /** Include an exact immutable history value atomically at this operation's destination position. */
  readonly historyInclusion?: HistoryInclusion
  /** Immutable signed replay partition. Envelope epochs may change when transporting an old op. */
  readonly encryptionContext?: { readonly group: string; readonly epoch: number }
  /** Optional host pass verified by `$admission` (`passes` policy) without mutating `$admission.members`; the kernel rejects it on private logs. */
  readonly attestation?: OperationAttestation
}

export const MAX_HISTORY_INCLUSION_OPERATIONS = 10_000
export const MAX_HISTORY_INCLUSION_DEPTH = 16

export interface HistoryInclusion {
  readonly historyRef: string
  /** Omitted means all source operations. An explicit selection is non-empty, sorted and unique. */
  readonly opIds?: readonly string[]
}

export function normalizeHistoryInclusion(raw: unknown): HistoryInclusion {
  protocolInvariant(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'SCHEMA_INVALID', 'Invalid history inclusion')
  const value = raw as Record<string, unknown>
  protocolInvariant(Object.keys(value).every(key => key === 'historyRef' || key === 'opIds') &&
    typeof value.historyRef === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(value.historyRef), 'SCHEMA_INVALID', 'Invalid history reference')
  if (value.opIds === undefined) return { historyRef: value.historyRef }
  protocolInvariant(Array.isArray(value.opIds) && value.opIds.length > 0 && value.opIds.length <= MAX_HISTORY_INCLUSION_OPERATIONS,
    'SCHEMA_INVALID', 'Invalid history selection')
  const ids: string[] = []
  for (const id of value.opIds as readonly unknown[]) {
    protocolInvariant(typeof id === 'string' && HEX32.test(id) && (ids.length === 0 || ids[ids.length - 1]! < id),
      'SCHEMA_INVALID', 'History selection must contain sorted unique operation hashes')
    ids.push(id)
  }
  return { historyRef: value.historyRef, opIds: ids }
}

export interface SignedOperation {
  readonly coreBytes: Uint8Array
  readonly signature: Uint8Array
}

/** Envelope `nonce` length: the 192-bit HKDF salt of the single `hkdf-aes-256-gcm` payload suite. */
export const ENVELOPE_NONCE_BYTES = 24

export const ANONYMOUS_AUTHOR: Uint8Array = new Uint8Array(MLDSA65_PUBLIC_KEY_BYTES)

export interface EncryptedOperationEnvelope {
  readonly version: 1
  readonly logId: Uint8Array
  readonly opId: Uint8Array
  readonly author: Uint8Array
  readonly epoch: number
  readonly nonce: Uint8Array
  readonly ciphertext: Uint8Array
  /**
   * Opaque key-group id (lowercase hex of 32 bytes) whose epoch key encrypts this envelope; omitted
   * for the log's `default` group. Encoded as a 32-byte CBOR byte string and bound in the AEAD AAD.
   */
  readonly group?: string
  /** Optional 3309-byte ML-DSA-65 epoch mailbox tag authenticating anonymous-author envelopes to blind hosts. */
  readonly mailboxTag?: Uint8Array
}

export interface OperationOrderKey {
  readonly authorTimestampMs: bigint
  readonly author: Uint8Array
  readonly opId: Uint8Array
}

export function isControlTopic(topic: string): boolean {
  return CONTROL_TOPIC_SET.has(topic)
}

export function assertValidTopicName(topic: string): void {
  protocolInvariant(
    typeof topic === 'string' &&
      /^(?:\$[a-z][a-z0-9_]*|[A-Za-z0-9][A-Za-z0-9._/-]*)$/u.test(topic) &&
      utf8(topic).length <= MAX_TOPIC_NAME_BYTES,
    'SCHEMA_INVALID',
    `Invalid topic name: ${String(topic)}`,
  )
}

/**
 * Strictly normalize any JS value into canonical JSON-compatible data (no undefined, NaN, Infinity, -0,
 * accessors, prototypes, or cycles) and convert cleanly to canonical CBOR for hashing & storage.
 */
const EXPORT_IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/u
const MAX_INT64 = (1n << 63n) - 1n

function defineOwnProp<T>(target: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true })
}

/**
 * Most values (containers and primitives) one JSON value may hold: an op's update input, a reducer
 * output, a topic state. Sized to the byte limits it sits under (16 MiB ops, 16 MiB states), not
 * below them: 16,384 used to cap a JSON state map at a few thousand entries and a SQL batch at
 * ~3,000 rows, far before any byte limit.
 */
export { JSON_MAX_VALUES, JSON_VALUE_LIMITS } from '@chronolog/canonical'

export interface JsonTraversalLimits { readonly maxDepth?: number; readonly maxNodes?: number }

export function normalizeJsonValue(value: unknown, limits: JsonTraversalLimits = {}): JsonValue {
  const maxDepth = limits.maxDepth ?? JSON_VALUE_LIMITS.maxDepth
  const maxNodes = limits.maxNodes ?? JSON_MAX_VALUES
  let nodes = 0
  const visit = (v: unknown, depth: number): JsonValue => {
    protocolInvariant(depth <= maxDepth && ++nodes <= maxNodes, 'SCHEMA_INVALID', 'Value exceeds depth/node limits')
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v
    if (typeof v === 'number') {
      protocolInvariant(Number.isFinite(v), 'SCHEMA_INVALID', 'Non-finite number is prohibited')
      // Normalize -0 to 0 and require safe integer or finite IEEE float via string roundtrip
      return Object.is(v, -0) ? 0 : v
    }
    if (Array.isArray(v)) {
      protocolInvariant(Reflect.ownKeys(v).length === v.length + 1, 'SCHEMA_INVALID', 'Arrays cannot carry extra properties')
      const out: JsonValue[] = []
      for (let i = 0; i < v.length; i++) {
        const desc = Object.getOwnPropertyDescriptor(v, i)
        protocolInvariant(desc !== undefined && 'value' in desc && desc.enumerable === true, 'SCHEMA_INVALID', 'Sparse arrays are prohibited')
        out.push(visit(desc.value, depth + 1))
      }
      return out
    }
    protocolInvariant(
      typeof v === 'object' && v !== null && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null),
      'SCHEMA_INVALID',
      'Value must be plain JSON data',
    )
    const keys = Object.keys(v).sort()
    protocolInvariant(Reflect.ownKeys(v).length === keys.length, 'SCHEMA_INVALID', 'Objects require enumerable string keys only')
    const out: Record<string, JsonValue> = {}
    for (const key of keys) {
      const desc = Object.getOwnPropertyDescriptor(v, key)!
      protocolInvariant('value' in desc, 'SCHEMA_INVALID', 'Accessors are prohibited')
      defineOwnProp(out, key, visit(desc.value, depth + 1))
    }
    return out
  }
  return visit(value, 0)
}

/** Encode a normalized JsonValue into deterministic CBOR (integers as bigint; non-integer floats as tagged canonical string map). */
export function jsonToCbor(value: JsonValue, limits: JsonTraversalLimits = {}): CborValue {
  const normalized = normalizeJsonValue(value, limits)
  const convert = (v: JsonValue): CborValue => {
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v
    if (typeof v === 'number') {
      if (Number.isSafeInteger(v)) return BigInt(v)
      // Deterministic representation for non-integer finite numbers inside integer-only canonical CBOR profile
      return new Map<CborMapKey, CborValue>([['$f', JSON.stringify(v)]])
    }
    if (Array.isArray(v)) return v.map(convert)
    const entries = Object.keys(v).sort().map(k => [k, convert((v as Readonly<Record<string, JsonValue>>)[k]!)] as const)
    return new Map<CborMapKey, CborValue>(entries)
  }
  return convert(normalized)
}

export function cborToJson(value: CborValue, limits: JsonTraversalLimits = {}): JsonValue {
  const convert = (v: CborValue): JsonValue => {
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v
    if (typeof v === 'bigint') {
      protocolInvariant(v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER), 'INTEGER_OUT_OF_RANGE', 'Integer outside safe JS range')
      return Number(v)
    }
    if (Array.isArray(v)) return v.map(convert)
    if (v instanceof Map) {
      if (v.size === 1 && v.has('$f') && typeof v.get('$f') === 'string') {
        const raw = v.get('$f') as string
        const parsed = Number(raw)
        protocolInvariant(Number.isFinite(parsed) && !Number.isSafeInteger(parsed) && JSON.stringify(parsed) === raw, 'SCHEMA_INVALID', 'Invalid float encoding')
        return parsed
      }
      const out: Record<string, JsonValue> = {}
      for (const [k, item] of v as ReadonlyMap<CborMapKey, CborValue>) {
        protocolInvariant(typeof k === 'string', 'SCHEMA_INVALID', 'JSON map keys must be strings')
        defineOwnProp(out, k, convert(item))
      }
      return out
    }
    throw new ProtocolError('SCHEMA_INVALID', 'Unsupported CBOR value in JSON bridge')
  }
  return normalizeJsonValue(convert(value), limits)
}

export function encodeCanonicalJsonCbor(value: JsonValue): Uint8Array {
  return encodeCanonicalCbor(jsonToCbor(value))
}

export function decodeCanonicalJsonCbor(bytes: Uint8Array): JsonValue {
  return cborToJson(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
}

export function assertValidReducersConfig(value: unknown): ReducersConfig {
  const norm = normalizeJsonValue(value)
  protocolInvariant(norm !== null && typeof norm === 'object' && !Array.isArray(norm), 'SCHEMA_INVALID', '$reducers must be an object')
  const obj = norm as Record<string, JsonValue>
  for (const k of Object.keys(obj)) {
    protocolInvariant(REDUCERS_KEYS.has(k), 'SCHEMA_INVALID', `Unknown $reducers key: ${k}`)
  }
  if (obj.fuelPolicy !== undefined) {
    protocolInvariant(obj.fuelPolicy === FUEL_POLICY_VERSION, 'SCHEMA_INVALID', 'Unsupported $reducers.fuelPolicy version')
  }
  const unmetered = obj.unmetered === undefined ? undefined : ascendingStrings(obj.unmetered, CAS_REF_PATTERN, MAX_UNMETERED_MODULES, '$reducers.unmetered')
  const quarantined = obj.quarantined === undefined ? undefined : ascendingStrings(obj.quarantined, HEX32, MAX_QUARANTINED_OPS, '$reducers.quarantined')
  const verifierFuel = obj.verifierFuel === undefined ? undefined : parseFuelPolicy(obj.verifierFuel, '$reducers.verifierFuel')
  const runtime = obj.runtime
  protocolInvariant(runtime !== null && typeof runtime === 'object' && !Array.isArray(runtime), 'SCHEMA_INVALID', '$reducers.runtime must be an object')
  const rtObj = runtime as Record<string, JsonValue>
  for (const k of Object.keys(rtObj)) {
    protocolInvariant(k === 'js' || k === 'builtins', 'SCHEMA_INVALID', `Unknown $reducers.runtime key: ${k}`)
  }
  protocolInvariant(typeof rtObj.js === 'string' && rtObj.js.length > 0 && rtObj.js.length <= 256, 'SCHEMA_INVALID', '$reducers.runtime.js invalid')
  protocolInvariant(rtObj.builtins !== null && typeof rtObj.builtins === 'object' && !Array.isArray(rtObj.builtins), 'SCHEMA_INVALID', '$reducers.runtime.builtins invalid')
  const builtins: Record<string, string> = {}
  for (const [k, v] of Object.entries(rtObj.builtins as Record<string, JsonValue>)) {
    protocolInvariant(k.startsWith('chronolog:') && typeof v === 'string' && v.length > 0 && v.length <= 256, 'SCHEMA_INVALID', `Invalid builtin mapping: ${k}`)
    defineOwnProp(builtins, k, v)
  }
  protocolInvariant(obj.imports !== null && typeof obj.imports === 'object' && !Array.isArray(obj.imports), 'SCHEMA_INVALID', '$reducers.imports must be an object')
  const imports: Record<string, string> = {}
  for (const [spec, ref] of Object.entries(obj.imports as Record<string, JsonValue>)) {
    protocolInvariant(typeof spec === 'string' && spec.length > 0 && spec.length <= 256 && !spec.startsWith('.') && !spec.startsWith('/'), 'SCHEMA_INVALID', `Invalid import specifier: ${spec}`)
    protocolInvariant(typeof ref === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(ref), 'SCHEMA_INVALID', `Import must pin cas:sha256-<hex>: ${spec}`)
    defineOwnProp(imports, spec, ref)
  }
  protocolInvariant(obj.topics !== null && typeof obj.topics === 'object' && !Array.isArray(obj.topics), 'SCHEMA_INVALID', '$reducers.topics must be an object')
  const topics: Record<string, TopicBinding> = {}
  for (const [topicName, rawBinding] of Object.entries(obj.topics as Record<string, JsonValue>)) {
    assertValidTopicName(topicName)
    protocolInvariant(rawBinding !== null && typeof rawBinding === 'object' && !Array.isArray(rawBinding), 'SCHEMA_INVALID', `Invalid topic binding: ${topicName}`)
    const b = rawBinding as Record<string, JsonValue>
    for (const k of Object.keys(b)) {
      protocolInvariant(
        k === 'module' || k === 'export' || k === 'config' || k === 'group' || k === 'fuel' ||
        k === 'derivation' || k === 'closedImports' || k === 'verifications',
        'SCHEMA_INVALID',
        `Unknown topic binding key ${k} for ${topicName}`,
      )
    }
    if (b.derivation !== undefined) {
      protocolInvariant(typeof b.derivation === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(b.derivation), 'SCHEMA_INVALID', `Invalid derivation for ${topicName}`)
    }
    if (b.closedImports !== undefined) {
      protocolInvariant(typeof b.closedImports === 'boolean', 'SCHEMA_INVALID', `Invalid closedImports for ${topicName}`)
      if (b.closedImports) {
        protocolInvariant(typeof b.module === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(b.module), 'SCHEMA_INVALID', `closedImports requires direct cas:sha256 module ref for ${topicName}`)
      }
    }
    let verifications: Record<string, TopicVerificationRef> | undefined
    if (b.verifications !== undefined) {
      protocolInvariant(b.verifications !== null && typeof b.verifications === 'object' && !Array.isArray(b.verifications), 'SCHEMA_INVALID', `Invalid verifications for ${topicName}`)
      const entries = Object.entries(b.verifications as Record<string, JsonValue>)
      protocolInvariant(entries.length <= 64, 'SCHEMA_INVALID', `Too many verification refs for ${topicName}`)
      verifications = {}
      for (const [specId, rawRef] of entries) {
        protocolInvariant(specId.length > 0 && specId.length <= 128 && specId !== '__proto__' && specId !== 'constructor' && specId !== 'prototype', 'SCHEMA_INVALID', `Invalid verification specId ${specId} for ${topicName}`)
        protocolInvariant(rawRef !== null && typeof rawRef === 'object' && !Array.isArray(rawRef), 'SCHEMA_INVALID', `Invalid verification ref ${specId} for ${topicName}`)
        const refObj = rawRef as Record<string, JsonValue>
        protocolInvariant(
          Object.keys(refObj).every(rk => rk === 'drvRef' || rk === 'outputRef') &&
          typeof refObj.drvRef === 'string' && CAS_REF_PATTERN.test(refObj.drvRef) &&
          typeof refObj.outputRef === 'string' && CAS_REF_PATTERN.test(refObj.outputRef),
          'SCHEMA_INVALID',
          `Invalid verification entry ${specId} for ${topicName}`,
        )
        defineOwnProp(verifications, specId, { drvRef: refObj.drvRef, outputRef: refObj.outputRef })
      }
    }
    protocolInvariant(
      typeof b.module === 'string' && (Object.hasOwn(imports, b.module) || /^cas:sha256-[0-9a-f]{64}$/u.test(b.module)),
      'SCHEMA_INVALID',
      `Topic ${topicName} references unknown import`,
    )
    if (b.export !== undefined) {
      protocolInvariant(typeof b.export === 'string' && b.export.length > 0 && b.export.length <= 128 && EXPORT_IDENTIFIER.test(b.export), 'SCHEMA_INVALID', `Invalid export for ${topicName}`)
    }
    if (b.group !== undefined) {
      protocolInvariant(typeof b.group === 'string' && HEX32.test(b.group), 'SCHEMA_INVALID', `Invalid key group for ${topicName}`)
      protocolInvariant(!isControlTopic(topicName), 'SCHEMA_INVALID', `Control topic ${topicName} cannot bind a key group`)
    }
    const fuel = b.fuel === undefined ? undefined : parseFuelPolicy(b.fuel, topicName)
    defineOwnProp(topics, topicName, {
      module: b.module,
      ...(b.export === undefined ? {} : { export: b.export }),
      ...(b.config === undefined ? {} : { config: b.config }),
      ...(b.group === undefined ? {} : { group: b.group }),
      ...(fuel === undefined ? {} : { fuel }),
      ...(b.derivation === undefined ? {} : { derivation: b.derivation }),
      ...(b.closedImports === undefined ? {} : { closedImports: b.closedImports }),
      ...(verifications === undefined ? {} : { verifications }),
    })
  }
  return {
    runtime: { js: rtObj.js, builtins },
    imports,
    topics,
    ...(obj.fuelPolicy === undefined ? {} : { fuelPolicy: FUEL_POLICY_VERSION }),
    ...(unmetered === undefined ? {} : { unmetered }),
    ...(quarantined === undefined ? {} : { quarantined }),
    ...(verifierFuel === undefined ? {} : { verifierFuel }),
  }
}

const REDUCERS_KEYS: ReadonlySet<string> = new Set(['runtime', 'imports', 'topics', 'fuelPolicy', 'unmetered', 'quarantined', 'verifierFuel'])
const PRIVATE_REDUCERS_KEYS: ReadonlySet<string> = new Set(['imports', 'topics', 'fuelPolicy', 'unmetered', 'quarantined', 'verifierFuel'])
const CAS_REF_PATTERN = /^cas:sha256-[0-9a-f]{64}$/u

export interface PrivateReducersConfig {
  readonly imports: Readonly<Record<string, string>>
  readonly topics: Readonly<Record<string, TopicBinding>>
  readonly fuelPolicy?: number
  readonly unmetered?: readonly string[]
  readonly quarantined?: readonly string[]
  readonly verifierFuel?: FuelPolicy
}

/**
 * Validate the state of an encrypted `chronolog.reducers.<group>` topic.
 * Inherits `runtime` and standard `publicImports` from public `$reducers`, forbids `$*` control
 * topics, forbids overriding `chronolog/*` standard specifiers, and enforces collision-free group
 * ownership (`default` allows ordinary non-`$` names; non-default groups require self-identifying
 * group names so partitions stay independent across replicas).
 */
export function assertValidPrivateReducersConfig(
  value: unknown,
  publicImports: Readonly<Record<string, string>>,
  group: string,
): PrivateReducersConfig {
  const norm = normalizeJsonValue(value)
  protocolInvariant(norm !== null && typeof norm === 'object' && !Array.isArray(norm), 'SCHEMA_INVALID', 'Private reducers state must be an object')
  const obj = norm as Record<string, JsonValue>
  for (const k of Object.keys(obj)) {
    protocolInvariant(PRIVATE_REDUCERS_KEYS.has(k), 'SCHEMA_INVALID', `Unknown private reducers key: ${k}`)
  }
  if (obj.fuelPolicy !== undefined) {
    protocolInvariant(obj.fuelPolicy === FUEL_POLICY_VERSION, 'SCHEMA_INVALID', 'Unsupported private reducers fuelPolicy version')
  }
  const unmetered = obj.unmetered === undefined ? undefined : ascendingStrings(obj.unmetered, CAS_REF_PATTERN, MAX_UNMETERED_MODULES, 'private reducers unmetered')
  const quarantined = obj.quarantined === undefined ? undefined : ascendingStrings(obj.quarantined, HEX32, MAX_QUARANTINED_OPS, 'private reducers quarantined')
  const verifierFuel = obj.verifierFuel === undefined ? undefined : parseFuelPolicy(obj.verifierFuel, 'private reducers verifierFuel')
  protocolInvariant(obj.imports !== null && typeof obj.imports === 'object' && !Array.isArray(obj.imports), 'SCHEMA_INVALID', 'Private reducers imports must be an object')
  const imports: Record<string, string> = {}
  for (const [spec, ref] of Object.entries(obj.imports as Record<string, JsonValue>)) {
    protocolInvariant(typeof spec === 'string' && spec.length > 0 && spec.length <= 256 && !spec.startsWith('.') && !spec.startsWith('/'), 'SCHEMA_INVALID', `Invalid import specifier: ${spec}`)
    protocolInvariant(!spec.startsWith('chronolog/'), 'SCHEMA_INVALID', `Private reducers cannot override standard module ${spec}`)
    protocolInvariant(typeof ref === 'string' && CAS_REF_PATTERN.test(ref), 'SCHEMA_INVALID', `Import must pin cas:sha256-<hex>: ${spec}`)
    defineOwnProp(imports, spec, ref)
  }
  protocolInvariant(obj.topics !== null && typeof obj.topics === 'object' && !Array.isArray(obj.topics), 'SCHEMA_INVALID', 'Private reducers topics must be an object')
  const topics: Record<string, TopicBinding> = {}
  for (const [topicName, rawBinding] of Object.entries(obj.topics as Record<string, JsonValue>)) {
    assertValidTopicName(topicName)
    protocolInvariant(!isControlTopic(topicName), 'SCHEMA_INVALID', `Private reducers cannot bind control topic ${topicName}`)
    const selfGroup = selfIdentifiedGroupOf(topicName)
    if (group === DEFAULT_KEY_GROUP) {
      protocolInvariant(selfGroup === null || selfGroup === DEFAULT_KEY_GROUP, 'SCHEMA_INVALID', `Topic ${topicName} belongs to another key group`)
    } else {
      protocolInvariant(selfGroup === group, 'SCHEMA_INVALID', `Subgroup ${group} topic ${topicName} must use group namespace`)
    }
    protocolInvariant(rawBinding !== null && typeof rawBinding === 'object' && !Array.isArray(rawBinding), 'SCHEMA_INVALID', `Invalid topic binding: ${topicName}`)
    const b = rawBinding as Record<string, JsonValue>
    for (const k of Object.keys(b)) {
      protocolInvariant(
        k === 'module' || k === 'export' || k === 'config' || k === 'group' || k === 'fuel' ||
        k === 'derivation' || k === 'closedImports' || k === 'verifications',
        'SCHEMA_INVALID',
        `Unknown topic binding key ${k} for ${topicName}`,
      )
    }
    if (b.derivation !== undefined) {
      protocolInvariant(typeof b.derivation === 'string' && CAS_REF_PATTERN.test(b.derivation), 'SCHEMA_INVALID', `Invalid derivation for ${topicName}`)
    }
    if (b.closedImports !== undefined) {
      protocolInvariant(typeof b.closedImports === 'boolean', 'SCHEMA_INVALID', `Invalid closedImports for ${topicName}`)
      if (b.closedImports) {
        protocolInvariant(typeof b.module === 'string' && CAS_REF_PATTERN.test(b.module), 'SCHEMA_INVALID', `closedImports requires direct cas:sha256 module ref for ${topicName}`)
      }
    }
    let verifications: Record<string, TopicVerificationRef> | undefined
    if (b.verifications !== undefined) {
      protocolInvariant(b.verifications !== null && typeof b.verifications === 'object' && !Array.isArray(b.verifications), 'SCHEMA_INVALID', `Invalid verifications for ${topicName}`)
      const entries = Object.entries(b.verifications as Record<string, JsonValue>)
      protocolInvariant(entries.length <= 64, 'SCHEMA_INVALID', `Too many verification refs for ${topicName}`)
      verifications = {}
      for (const [specId, rawRef] of entries) {
        protocolInvariant(specId.length > 0 && specId.length <= 128 && specId !== '__proto__' && specId !== 'constructor' && specId !== 'prototype', 'SCHEMA_INVALID', `Invalid verification specId ${specId} for ${topicName}`)
        protocolInvariant(rawRef !== null && typeof rawRef === 'object' && !Array.isArray(rawRef), 'SCHEMA_INVALID', `Invalid verification ref ${specId} for ${topicName}`)
        const refObj = rawRef as Record<string, JsonValue>
        protocolInvariant(
          Object.keys(refObj).every(rk => rk === 'drvRef' || rk === 'outputRef') &&
          typeof refObj.drvRef === 'string' && CAS_REF_PATTERN.test(refObj.drvRef) &&
          typeof refObj.outputRef === 'string' && CAS_REF_PATTERN.test(refObj.outputRef),
          'SCHEMA_INVALID',
          `Invalid verification entry ${specId} for ${topicName}`,
        )
        defineOwnProp(verifications, specId, { drvRef: refObj.drvRef, outputRef: refObj.outputRef })
      }
    }
    protocolInvariant(
      typeof b.module === 'string' && (Object.hasOwn(imports, b.module) || Object.hasOwn(publicImports, b.module) || CAS_REF_PATTERN.test(b.module)),
      'SCHEMA_INVALID',
      `Topic ${topicName} references unknown import`,
    )
    if (b.export !== undefined) {
      protocolInvariant(typeof b.export === 'string' && b.export.length > 0 && b.export.length <= 128 && EXPORT_IDENTIFIER.test(b.export), 'SCHEMA_INVALID', `Invalid export for ${topicName}`)
    }
    if (b.group !== undefined) {
      protocolInvariant(b.group === group && group !== DEFAULT_KEY_GROUP, 'SCHEMA_INVALID', `Topic ${topicName} group binding does not match ${group}`)
    }
    const fuel = b.fuel === undefined ? undefined : parseFuelPolicy(b.fuel, topicName)
    defineOwnProp(topics, topicName, {
      module: b.module,
      ...(b.export === undefined ? {} : { export: b.export }),
      ...(b.config === undefined ? {} : { config: b.config }),
      ...(group === DEFAULT_KEY_GROUP ? {} : { group }),
      ...(fuel === undefined ? {} : { fuel }),
      ...(b.derivation === undefined ? {} : { derivation: b.derivation }),
      ...(b.closedImports === undefined ? {} : { closedImports: b.closedImports }),
      ...(verifications === undefined ? {} : { verifications }),
    })
  }
  return {
    imports,
    topics,
    ...(obj.fuelPolicy === undefined ? {} : { fuelPolicy: FUEL_POLICY_VERSION }),
    ...(unmetered === undefined ? {} : { unmetered }),
    ...(quarantined === undefined ? {} : { quarantined }),
    ...(verifierFuel === undefined ? {} : { verifierFuel }),
  }
}

/** A strictly ascending (hence duplicate-free) list of at most `max` strings matching `pattern`. */
function ascendingStrings(value: JsonValue, pattern: RegExp, max: number, what: string): readonly string[] {
  protocolInvariant(Array.isArray(value) && value.length <= max, 'SCHEMA_INVALID', `${what} must be an array of at most ${String(max)} entries`)
  const list = value as readonly JsonValue[]
  for (let i = 0; i < list.length; i++) {
    const v = list[i]
    protocolInvariant(typeof v === 'string' && pattern.test(v), 'SCHEMA_INVALID', `Invalid ${what} entry`)
    protocolInvariant(i === 0 || (list[i - 1] as string) < v, 'SCHEMA_INVALID', `${what} must be strictly ascending`)
  }
  return Object.freeze([...list as readonly string[]])
}

function parseFuelPolicy(raw: JsonValue, topicName: string): FuelPolicy {
  if (raw === 'inherit') return 'inherit'
  protocolInvariant(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'SCHEMA_INVALID', `Invalid fuel policy for ${topicName}`)
  const f = raw as Record<string, JsonValue>
  if (f.mode === 'unmetered') {
    protocolInvariant(Object.keys(f).length === 1, 'SCHEMA_INVALID', `Invalid fuel policy for ${topicName}`)
    return { mode: 'unmetered' }
  }
  protocolInvariant(
    f.mode === 'metered' && Object.keys(f).length === 2 && typeof f.max === 'number' && Number.isSafeInteger(f.max) && f.max > 0,
    'SCHEMA_INVALID',
    `Invalid fuel policy for ${topicName}`,
  )
  return { mode: 'metered', max: f.max }
}

export function encodeLogGenesis(genesis: LogGenesis): Uint8Array {
  protocolInvariant(genesis.version === 1, 'UNSUPPORTED_VERSION', 'Genesis version must be 1')
  protocolInvariant(typeof genesis.privateLog === 'boolean', 'SCHEMA_INVALID', 'Genesis privateLog must be boolean')
  protocolInvariant(genesis.salt instanceof Uint8Array && genesis.salt.length >= 16 && genesis.salt.length <= 64, 'SCHEMA_INVALID', 'Genesis salt must be 16..64 bytes')
  for (const n of [genesis.limits.maxMemoryBytes, genesis.limits.maxTopicStateBytes, genesis.limits.maxUpdatesPerOp, genesis.limits.maxFuel]) {
    protocolInvariant(Number.isSafeInteger(n) && n > 0, 'SCHEMA_INVALID', 'Invalid genesis limits')
  }
  protocolInvariant(Object.hasOwn(genesis.initialTopics, '$reducers'), 'SCHEMA_INVALID', 'Genesis must include $reducers topic')
  assertValidReducersConfig(genesis.initialTopics.$reducers)
  const topicsMap = new Map<CborMapKey, CborValue>()
  for (const key of Object.keys(genesis.initialTopics).sort()) {
    assertValidTopicName(key)
    const val = normalizeJsonValue(genesis.initialTopics[key])
    const encodedTopic = encodeCanonicalJsonCbor(val)
    protocolInvariant(encodedTopic.length <= genesis.limits.maxTopicStateBytes, 'SCHEMA_INVALID', `Initial topic ${key} exceeds maxTopicStateBytes`)
    topicsMap.set(key, jsonToCbor(val))
  }
  const limitsCbor = new Map<CborMapKey, CborValue>([
    [0n, BigInt(genesis.limits.maxMemoryBytes)],
    [1n, BigInt(genesis.limits.maxTopicStateBytes)],
    [2n, BigInt(genesis.limits.maxUpdatesPerOp)],
    [3n, BigInt(genesis.limits.maxFuel)],
  ])
  const map = new Map<CborMapKey, CborValue>([
    [0n, 1n],
    [1n, genesis.privateLog],
    [2n, topicsMap],
    [3n, limitsCbor],
    [4n, genesis.salt],
  ])
  if (genesis.executionEnvironment !== undefined) {
    protocolInvariant(genesis.executionEnvironment === 'on-log', 'SCHEMA_INVALID', 'Invalid execution environment')
    map.set(8n, genesis.executionEnvironment)
  }
  if (genesis.interpretation !== undefined) {
    map.set(7n, jsonToCbor(normalizeInterpretationBinding(genesis.interpretation) as unknown as JsonValue))
  }
  if (genesis.executionState !== undefined) {
    protocolInvariant(Object.keys(genesis.executionState).length === 1 &&
      typeof genesis.executionState.public === 'string' && CAS_REF_PATTERN.test(genesis.executionState.public),
    'SCHEMA_INVALID', 'Genesis execution state must contain exactly the public CAS root')
    map.set(6n, genesis.executionState.public)
  }
  if (genesis.branch !== undefined) {
    verifyBranchLineage(genesis.branch, effectiveGenesisHash(genesis))
    map.set(5n, branchLineageToCbor(genesis.branch, false))
  }
  return encodeCanonicalCbor(map)
}

export function decodeLogGenesis(bytes: Uint8Array): LogGenesis {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  protocolInvariant(raw instanceof Map && raw.size >= 5 && raw.size <= 9 &&
    [0n, 1n, 2n, 3n, 4n].every(key => raw.has(key)) && [...raw.keys()].every(key => typeof key === 'bigint' && key >= 0n && key <= 8n),
  'SCHEMA_INVALID', 'Invalid genesis map')
  const map = raw as ReadonlyMap<CborMapKey, CborValue>
  protocolInvariant(map.get(0n) === 1n, 'UNSUPPORTED_VERSION', 'Unsupported genesis version')
  const privateLog = map.get(1n)
  protocolInvariant(typeof privateLog === 'boolean', 'SCHEMA_INVALID', 'Invalid privateLog')
  const topicsRaw = map.get(2n)
  protocolInvariant(topicsRaw instanceof Map, 'SCHEMA_INVALID', 'Invalid initialTopics')
  const initialTopics: Record<string, JsonValue> = {}
  for (const [k, v] of topicsRaw as ReadonlyMap<CborMapKey, CborValue>) {
    protocolInvariant(typeof k === 'string', 'SCHEMA_INVALID', 'Topic name must be string')
    assertValidTopicName(k)
    initialTopics[k] = cborToJson(v)
  }
  const limitsRaw = map.get(3n)
  protocolInvariant(limitsRaw instanceof Map && limitsRaw.size === 4, 'SCHEMA_INVALID', 'Invalid genesis limits')
  const limitsMap = limitsRaw as ReadonlyMap<CborMapKey, CborValue>
  const num = (v: CborValue | undefined): number => {
    protocolInvariant(typeof v === 'bigint' && v > 0n && v <= BigInt(Number.MAX_SAFE_INTEGER), 'SCHEMA_INVALID', 'Invalid limit')
    return Number(v)
  }
  const salt = map.get(4n)
  protocolInvariant(salt instanceof Uint8Array && salt.length >= 16 && salt.length <= 64, 'SCHEMA_INVALID', 'Invalid genesis salt')
  const genesis: LogGenesis = {
    version: 1,
    privateLog,
    initialTopics,
    limits: {
      maxMemoryBytes: num(limitsMap.get(0n)),
      maxTopicStateBytes: num(limitsMap.get(1n)),
      maxUpdatesPerOp: num(limitsMap.get(2n)),
      maxFuel: num(limitsMap.get(3n)),
    },
    salt: salt.slice(),
    ...(map.has(5n) ? { branch: branchLineageFromCbor(map.get(5n)!, false) } : {}),
    ...(map.has(6n) ? { executionState: { public: map.get(6n) as string } } : {}),
    ...(map.has(7n) ? { interpretation: normalizeInterpretationBinding(cborToJson(map.get(7n)!)) } : {}),
    ...(map.has(8n) ? { executionEnvironment: map.get(8n) as 'on-log' } : {}),
  }
  protocolInvariant(equalBytes(encodeLogGenesis(genesis), bytes), 'CBOR_NON_CANONICAL', 'Genesis bytes not canonical')
  return genesis
}

export function genesisLogId(genesis: LogGenesis | Uint8Array): Uint8Array {
  const lineage = genesisLineage(genesis)
  return lineage.logIds[lineage.logIds.length - 1]!.slice()
}

/** Hash the effective child genesis, before attaching its Merkle branch proof. */
export function effectiveGenesisHash(genesis: LogGenesis): Uint8Array {
  const { branch: _branch, ...base } = genesis
  return hashDomainSync('genesis', encodeLogGenesis(base))
}

/** Verify branch signatures and return the root, ancestors and current identity. */
export function genesisLineage(genesis: LogGenesis | Uint8Array): GenesisLineage {
  const decoded = genesis instanceof Uint8Array ? decodeLogGenesis(genesis) : genesis
  if (!(genesis instanceof Uint8Array)) encodeLogGenesis(decoded)
  const baseHash = effectiveGenesisHash(decoded)
  if (decoded.branch !== undefined) return verifyBranchLineage(decoded.branch, baseHash)
  return { rootLogId: baseHash, logIds: [baseHash.slice()] }
}

const MAX_ASSUMPTIONS_PER_OP = 32

export function normalizeAssumptionsConfig(raw: unknown): OperationAssumptionsConfig {
  protocolInvariant(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'SCHEMA_INVALID', 'assumptions must be an object')
  const obj = raw as { readonly checks?: unknown; readonly onFailed?: unknown }
  protocolInvariant(Array.isArray(obj.checks) && obj.checks.length > 0 && obj.checks.length <= MAX_ASSUMPTIONS_PER_OP, 'SCHEMA_INVALID', 'assumptions.checks must be non-empty bounded array')
  if (obj.onFailed !== undefined) {
    protocolInvariant(obj.onFailed === 'reject' || obj.onFailed === 'record_conflict', 'SCHEMA_INVALID', 'Invalid assumptions.onFailed')
  }
  const checks: OperationAssumption[] = obj.checks.map((item): OperationAssumption => {
    protocolInvariant(item !== null && typeof item === 'object' && !Array.isArray(item), 'SCHEMA_INVALID', 'Invalid assumption check')
    const rec = item as Record<string, unknown>
    if (rec.kind === 'op_accepted' || rec.kind === 'op_rejected' || rec.kind === 'op_present') {
      protocolInvariant(typeof rec.opId === 'string' && HEX32.test(rec.opId), 'SCHEMA_INVALID', 'Invalid assumption opId')
      return { kind: rec.kind, opId: rec.opId }
    }
    if (rec.kind === 'topic_revision') {
      protocolInvariant(typeof rec.topic === 'string', 'SCHEMA_INVALID', 'Invalid assumption topic')
      assertValidTopicName(rec.topic)
      protocolInvariant(rec.lastOpId === null || (typeof rec.lastOpId === 'string' && HEX32.test(rec.lastOpId)), 'SCHEMA_INVALID', 'Invalid assumption lastOpId')
      return { kind: 'topic_revision', topic: rec.topic, lastOpId: rec.lastOpId }
    }
    if (rec.kind === 'author_last_op') {
      if (rec.author !== undefined) {
        protocolInvariant(typeof rec.author === 'string' && isSigningPublicKeyHex(rec.author), 'SCHEMA_INVALID', 'Invalid assumption author')
      }
      protocolInvariant(rec.lastOpId === null || (typeof rec.lastOpId === 'string' && HEX32.test(rec.lastOpId)), 'SCHEMA_INVALID', 'Invalid assumption lastOpId')
      return {
        kind: 'author_last_op',
        ...(rec.author === undefined ? {} : { author: rec.author }),
        lastOpId: rec.lastOpId,
      }
    }
    if (rec.kind === 'query_match') {
      protocolInvariant(typeof rec.topic === 'string', 'SCHEMA_INVALID', 'Invalid assumption topic')
      assertValidTopicName(rec.topic)
      return {
        kind: 'query_match',
        topic: rec.topic,
        query: normalizeJsonValue(rec.query ?? null),
        expect: normalizeJsonValue(rec.expect ?? null),
      }
    }
    throw new ProtocolError('SCHEMA_INVALID', `Unknown assumption kind: ${String(rec.kind)}`)
  })
  return {
    checks,
    ...(obj.onFailed === undefined || obj.onFailed === 'reject' ? {} : { onFailed: obj.onFailed }),
  }
}

export function encodeOperationCore(core: OperationCore): Uint8Array {
  protocolInvariant(core.version === 1, 'UNSUPPORTED_VERSION', 'Operation version must be 1')
  protocolInvariant(core.logId instanceof Uint8Array && core.logId.length === 32, 'SCHEMA_INVALID', 'logId must be 32 bytes')
  protocolInvariant(core.author instanceof Uint8Array && core.author.length === MLDSA65_PUBLIC_KEY_BYTES, 'SCHEMA_INVALID', 'author must be a 1952-byte ML-DSA-65 public key')
  protocolInvariant(
    typeof core.operationId === 'string' && core.operationId.length > 0 && utf8(core.operationId).length <= MAX_OP_ID_BYTES &&
      [...core.operationId].every(c => c.charCodeAt(0) >= 32),
    'SCHEMA_INVALID',
    'Invalid operationId',
  )
  protocolInvariant(core.authorTimestampMs >= 0n && core.authorTimestampMs <= (1n << 63n) - 1n, 'INTEGER_OUT_OF_RANGE', 'Invalid authorTimestampMs')
  protocolInvariant(core.nonce instanceof Uint8Array && core.nonce.length >= 16 && core.nonce.length <= 64, 'SCHEMA_INVALID', 'Invalid nonce')
  protocolInvariant(core.visibility === 'public' || core.visibility === 'encrypted', 'SCHEMA_INVALID', 'Invalid visibility')
  const encryption = core.encryptionContext
  protocolInvariant(core.visibility === 'encrypted'
    ? encryption !== undefined && encryption !== null && typeof encryption === 'object' && Object.keys(encryption).length === 2 &&
      isKeyGroupId(encryption.group) && Number.isSafeInteger(encryption.epoch) && encryption.epoch >= 0
    : encryption === undefined, 'SCHEMA_INVALID', 'Encrypted operations require signed encryption context; public operations cannot carry it')
  protocolInvariant(Array.isArray(core.updates) && core.updates.length <= MAX_UPDATES_PER_OP &&
    (core.historyInclusion === undefined ? core.updates.length > 0 : core.updates.length === 0), 'SCHEMA_INVALID', 'Invalid updates list')
  protocolInvariant(core.historyInclusion === undefined || (core.importedFrom === undefined && core.assumptions?.onFailed !== 'record_conflict'),
    'SCHEMA_INVALID', 'History inclusion cannot carry a direct import or record_conflict')
  const updatesList: readonly TopicUpdate[] = core.updates
  const encodedUpdates: CborValue[] = updatesList.map((u): CborValue => {
    assertValidTopicName(u.topic)
    return [u.topic, jsonToCbor(normalizeJsonValue(u.input))]
  })
  const map = new Map<CborMapKey, CborValue>([
    [0n, 1n],
    [1n, core.logId],
    [2n, core.author],
    [3n, core.operationId],
    [4n, core.authorTimestampMs],
    [5n, core.nonce],
    [6n, core.visibility === 'public' ? 0n : 1n],
    [7n, encodedUpdates],
  ])
  if (core.assumptions !== undefined) {
    const norm = normalizeAssumptionsConfig(core.assumptions)
    const encodedAssumptions: JsonValue = {
      checks: norm.checks.map(c => ({ ...c })),
      ...(norm.onFailed === undefined ? {} : { onFailed: norm.onFailed }),
    }
    map.set(8n, jsonToCbor(encodedAssumptions))
  }
  if (core.importedFrom !== undefined) {
    importedOperationOf(core, false)
    map.set(9n, [core.importedFrom.coreBytes, core.importedFrom.signature])
  }
  if (core.historyInclusion !== undefined) {
    const inclusion = normalizeHistoryInclusion(core.historyInclusion)
    map.set(10n, [inclusion.historyRef, ...(inclusion.opIds === undefined ? [] : [inclusion.opIds.map(hexToBytes)])])
  }
  if (encryption !== undefined) map.set(11n, [encryption.group, BigInt(encryption.epoch)])
  if (core.attestation !== undefined) {
    protocolInvariant(
      core.attestation !== null && typeof core.attestation === 'object' &&
      typeof core.attestation.signature === 'string' && isSignatureHex(core.attestation.signature),
      'SCHEMA_INVALID', 'Invalid operation attestation',
    )
    const normPayload = normalizeJsonValue(core.attestation.payload)
    const encodedPayload = encodeCanonicalJsonCbor(normPayload)
    protocolInvariant(encodedPayload.length <= MAX_OP_ATTESTATION_BYTES, 'SCHEMA_INVALID', 'Operation attestation exceeds size limit')
    map.set(12n, [jsonToCbor(normPayload), hexToBytes(core.attestation.signature)])
  }
  return encodeCanonicalCbor(map)
}

export function decodeOperationCore(bytes: Uint8Array): OperationCore {
  const core = decodeOperationCoreFields(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
  protocolInvariant(equalBytes(encodeOperationCore(core), bytes), 'CBOR_NON_CANONICAL', 'OperationCore bytes not canonical')
  return core
}

/**
 * Decode OperationCore bytes that were already fully validated (canonical form, schema and
 * signature) when they entered this replica, e.g. records re-read from the device's own store
 * on cold open. Skips the canonical re-encode round trips; schema checks still run. Never use
 * this for bytes received from a peer or any other untrusted source.
 */
export function decodeTrustedOperationCore(bytes: Uint8Array): OperationCore {
  return decodeOperationCoreFields(decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
}

/** SignedOperation counterpart of decodeTrustedOperationCore (locally re-read, already verified bytes). */
export function decodeTrustedSignedOperation(bytes: Uint8Array): SignedOperation {
  return signedOperationFields(decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
}

/** EncryptedOperationEnvelope counterpart of decodeTrustedOperationCore. */
export function decodeTrustedEncryptedEnvelope(bytes: Uint8Array): EncryptedOperationEnvelope {
  return encryptedEnvelopeFields(decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) return true
  }
  return false
}

function decodeOperationCoreFields(raw: CborValue, allowImport = true): OperationCore {
  protocolInvariant(raw instanceof Map && raw.size >= 8 && raw.size <= 13 && [...raw.keys()].every(k => typeof k === 'bigint' && k >= 0n && k <= 12n),
    'SCHEMA_INVALID', 'OperationCore must contain its eight required fields and optional assumptions/import/history/attestation')
  const map = raw as ReadonlyMap<CborMapKey, CborValue>
  protocolInvariant(allowImport || !map.has(9n), 'SCHEMA_INVALID', 'Nested operation imports are not supported')
  protocolInvariant(map.get(0n) === 1n, 'UNSUPPORTED_VERSION', 'Unsupported op version')
  const logId = map.get(1n)
  const author = map.get(2n)
  const operationId = map.get(3n)
  const authorTimestampMs = map.get(4n)
  const nonce = map.get(5n)
  const vis = map.get(6n)
  const rawUpdates = map.get(7n)
  protocolInvariant(logId instanceof Uint8Array && logId.length === 32, 'SCHEMA_INVALID', 'Invalid logId')
  protocolInvariant(author instanceof Uint8Array && author.length === MLDSA65_PUBLIC_KEY_BYTES, 'SCHEMA_INVALID', 'Invalid author')
  protocolInvariant(typeof operationId === 'string' && operationId.length > 0 && utf8(operationId).length <= MAX_OP_ID_BYTES && !hasControlChar(operationId), 'SCHEMA_INVALID', 'Invalid operationId')
  protocolInvariant(typeof authorTimestampMs === 'bigint' && authorTimestampMs >= 0n && authorTimestampMs <= MAX_INT64, 'SCHEMA_INVALID', 'Invalid authorTimestampMs')
  protocolInvariant(nonce instanceof Uint8Array && nonce.length >= 16 && nonce.length <= 64, 'SCHEMA_INVALID', 'Invalid nonce')
  protocolInvariant(vis === 0n || vis === 1n, 'SCHEMA_INVALID', 'Invalid visibility')
  protocolInvariant(Array.isArray(rawUpdates) && rawUpdates.length <= MAX_UPDATES_PER_OP &&
    (map.has(10n) ? rawUpdates.length === 0 : rawUpdates.length > 0), 'SCHEMA_INVALID', 'Invalid updates')
  const updates: TopicUpdate[] = rawUpdates.map(item => {
    protocolInvariant(Array.isArray(item) && item.length === 2 && typeof item[0] === 'string', 'SCHEMA_INVALID', 'Invalid update tuple')
    assertValidTopicName(item[0])
    return { topic: item[0], input: cborToJson(item[1] as CborValue) }
  })
  const rawAssumptions = map.get(8n)
  const assumptions = rawAssumptions === undefined ? undefined : normalizeAssumptionsConfig(cborToJson(rawAssumptions))
  const rawImport = map.get(9n)
  let importedFrom: SignedOperation | undefined
  if (rawImport !== undefined) {
    protocolInvariant(Array.isArray(rawImport) && rawImport.length === 2 && rawImport[0] instanceof Uint8Array && rawImport[1] instanceof Uint8Array && rawImport[1].length === MLDSA65_SIGNATURE_BYTES,
      'SCHEMA_INVALID', 'Invalid imported operation')
    importedFrom = { coreBytes: rawImport[0].slice(), signature: rawImport[1].slice() }
  }
  const rawHistory = map.get(10n)
  let historyInclusion: HistoryInclusion | undefined
  if (rawHistory !== undefined) {
    protocolInvariant(Array.isArray(rawHistory) && (rawHistory.length === 1 || rawHistory.length === 2) && typeof rawHistory[0] === 'string', 'SCHEMA_INVALID', 'Invalid history inclusion')
    let ids: readonly string[] | undefined
    if (rawHistory.length === 2) {
      protocolInvariant(Array.isArray(rawHistory[1]), 'SCHEMA_INVALID', 'Invalid history selection')
      ids = rawHistory[1].map(id => {
        protocolInvariant(id instanceof Uint8Array && id.length === 32, 'SCHEMA_INVALID', 'Invalid selected operation hash')
        return bytesToHex(id)
      })
    }
    historyInclusion = normalizeHistoryInclusion({ historyRef: rawHistory[0], ...(ids === undefined ? {} : { opIds: ids }) })
    protocolInvariant(importedFrom === undefined && assumptions?.onFailed !== 'record_conflict', 'SCHEMA_INVALID', 'Invalid history inclusion combination')
  }
  const rawEncryption = map.get(11n)
  let encryptionContext: OperationCore['encryptionContext']
  if (vis === 1n) {
    protocolInvariant(Array.isArray(rawEncryption) && rawEncryption.length === 2 && typeof rawEncryption[0] === 'string' && isKeyGroupId(rawEncryption[0]) &&
      typeof rawEncryption[1] === 'bigint' && rawEncryption[1] >= 0n && rawEncryption[1] <= BigInt(Number.MAX_SAFE_INTEGER), 'SCHEMA_INVALID', 'Invalid signed encryption context')
    encryptionContext = { group: rawEncryption[0], epoch: Number(rawEncryption[1]) }
  } else protocolInvariant(rawEncryption === undefined, 'SCHEMA_INVALID', 'Public operation cannot carry encryption context')
  const rawAttestation = map.get(12n)
  let attestation: OperationAttestation | undefined
  if (rawAttestation !== undefined) {
    protocolInvariant(
      Array.isArray(rawAttestation) && rawAttestation.length === 2 &&
      rawAttestation[1] instanceof Uint8Array && rawAttestation[1].length === MLDSA65_SIGNATURE_BYTES,
      'SCHEMA_INVALID', 'Invalid operation attestation',
    )
    const payload = cborToJson(rawAttestation[0] as CborValue)
    protocolInvariant(encodeCanonicalJsonCbor(payload).length <= MAX_OP_ATTESTATION_BYTES, 'SCHEMA_INVALID', 'Operation attestation exceeds size limit')
    attestation = { payload, signature: bytesToHex(rawAttestation[1]) }
  }
  const core: OperationCore = {
    version: 1,
    logId: logId.slice(),
    author: author.slice(),
    operationId,
    authorTimestampMs,
    nonce: nonce.slice(),
    visibility: vis === 0n ? 'public' : 'encrypted',
    updates,
    ...(assumptions === undefined ? {} : { assumptions }),
    ...(importedFrom === undefined ? {} : { importedFrom }),
    ...(historyInclusion === undefined ? {} : { historyInclusion }),
    ...(encryptionContext === undefined ? {} : { encryptionContext }),
    ...(attestation === undefined ? {} : { attestation }),
  }
  return core
}

export function operationIdDigest(coreOrBytes: OperationCore | Uint8Array): Uint8Array {
  const bytes = coreOrBytes instanceof Uint8Array ? coreOrBytes : encodeOperationCore(coreOrBytes)
  return hashDomainSync('op', bytes)
}

export async function signOperationCore(core: OperationCore, privateKey: SigningPrivateKey): Promise<SignedOperation> {
  const coreBytes = encodeOperationCore(core)
  const signature = await signDomain(V2_OP_DOMAIN, coreBytes, privateKey)
  return { coreBytes, signature }
}

export async function verifySignedOperation(op: SignedOperation): Promise<{ readonly core: OperationCore; readonly opId: Uint8Array }> {
  const core = decodeOperationCore(op.coreBytes)
  protocolInvariant(op.signature instanceof Uint8Array && op.signature.length === MLDSA65_SIGNATURE_BYTES, 'INVALID_SIGNATURE', 'Signature must be a 3309-byte ML-DSA-65 signature')
  const valid = await verifyDomain(V2_OP_DOMAIN, op.coreBytes, op.signature, core.author)
  protocolInvariant(valid, 'INVALID_SIGNATURE', 'Operation signature verification failed')
  verifyImportedOperation(core)
  return { core, opId: operationIdDigest(op.coreBytes) }
}

export interface ImportedOperation {
  readonly core: OperationCore
  readonly opId: Uint8Array
}

/** Verify provenance without re-signing or rewriting the original author's operation. */
export function verifyImportedOperation(core: OperationCore): ImportedOperation | null {
  return importedOperationOf(core, true)
}

function importedOperationOf(core: OperationCore, verifySignature: boolean): ImportedOperation | null {
  const source = core.importedFrom
  if (source === undefined) return null
  protocolInvariant(source.coreBytes instanceof Uint8Array && source.signature instanceof Uint8Array && source.signature.length === MLDSA65_SIGNATURE_BYTES,
    'SCHEMA_INVALID', 'Invalid imported operation')
  // Check the nesting bit before decoding another source: malicious chains cannot recurse.
  const original = decodeOperationCoreFields(assertCanonicalCbor(source.coreBytes, DEFAULT_DECODE_LIMITS), false)
  protocolInvariant(original.historyInclusion === undefined, 'SCHEMA_INVALID', 'Use history inclusion for an operation that includes history')
  protocolInvariant(equalBytes(encodeOperationCore(original), source.coreBytes), 'CBOR_NON_CANONICAL', 'Imported OperationCore bytes not canonical')
  protocolInvariant(core.visibility === original.visibility, 'SCHEMA_INVALID', 'Imported operation visibility must be unchanged')
  const updates = (value: OperationCore): Uint8Array => encodeCanonicalCbor(value.updates.map(u => [u.topic, jsonToCbor(normalizeJsonValue(u.input))]))
  protocolInvariant(equalBytes(updates(core), updates(original)), 'DIGEST_MISMATCH', 'Imported operation updates must be unchanged')
  if (verifySignature) {
    protocolInvariant(verifyMLDSA65Sync(original.author, domainSeparatedBytes(V2_OP_DOMAIN, source.coreBytes), source.signature),
      'INVALID_SIGNATURE', 'Imported operation signature verification failed')
  }
  return { core: original, opId: operationIdDigest(source.coreBytes) }
}

export function encodeSignedOperation(op: SignedOperation): Uint8Array {
  return encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
    [0n, op.coreBytes],
    [1n, op.signature],
  ]))
}

export function decodeSignedOperation(bytes: Uint8Array): SignedOperation {
  return signedOperationFields(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
}

function signedOperationFields(raw: CborValue): SignedOperation {
  protocolInvariant(raw instanceof Map && raw.size === 2, 'SCHEMA_INVALID', 'SignedOperation invalid')
  const map = raw as ReadonlyMap<CborMapKey, CborValue>
  const coreBytes = map.get(0n), signature = map.get(1n)
  protocolInvariant(coreBytes instanceof Uint8Array && signature instanceof Uint8Array && signature.length === MLDSA65_SIGNATURE_BYTES, 'SCHEMA_INVALID', 'SignedOperation fields invalid')
  return { coreBytes: coreBytes.slice(), signature: signature.slice() }
}

function buildEnvelopeBodyMap(env: EncryptedOperationEnvelope): Map<CborMapKey, CborValue> {
  protocolInvariant(env.version === 1, 'UNSUPPORTED_VERSION', 'Envelope version must be 1')
  protocolInvariant(env.logId.length === 32 && env.opId.length === 32 && env.author.length === MLDSA65_PUBLIC_KEY_BYTES, 'SCHEMA_INVALID', 'Invalid envelope identity/hash field')
  protocolInvariant(Number.isSafeInteger(env.epoch) && env.epoch >= 0, 'SCHEMA_INVALID', 'Invalid epoch')
  protocolInvariant(env.nonce.length === ENVELOPE_NONCE_BYTES && env.ciphertext.length > 0, 'SCHEMA_INVALID', 'Invalid ciphertext/nonce')
  const map = new Map<CborMapKey, CborValue>([
    [0n, 1n],
    [1n, env.logId],
    [2n, env.opId],
    [3n, env.author],
    [4n, BigInt(env.epoch)],
    [5n, env.nonce],
    [6n, env.ciphertext],
  ])
  if (env.group !== undefined && env.group !== DEFAULT_KEY_GROUP) {
    protocolInvariant(typeof env.group === 'string' && HEX32.test(env.group), 'SCHEMA_INVALID', 'Invalid envelope key group')
    map.set(7n, hexToBytes(env.group))
  }
  return map
}

/** Canonical bytes signed by an epoch's derived ML-DSA-65 mailbox auth key for anonymous-author envelopes. */
export function envelopeMailboxSigningBytes(env: EncryptedOperationEnvelope): Uint8Array {
  return encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
    [0n, 'chronolog/mailbox-tag/v1'],
    [1n, encodeCanonicalCbor(buildEnvelopeBodyMap(env))],
  ]))
}

export function encodeEncryptedEnvelope(env: EncryptedOperationEnvelope): Uint8Array {
  const map = buildEnvelopeBodyMap(env)
  if (env.mailboxTag !== undefined) {
    protocolInvariant(env.mailboxTag instanceof Uint8Array && env.mailboxTag.length === MLDSA65_SIGNATURE_BYTES, 'SCHEMA_INVALID', 'Invalid envelope mailboxTag')
    map.set(8n, env.mailboxTag)
  }
  return encodeCanonicalCbor(map)
}

export function decodeEncryptedEnvelope(bytes: Uint8Array): EncryptedOperationEnvelope {
  return encryptedEnvelopeFields(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
}

function encryptedEnvelopeFields(raw: CborValue): EncryptedOperationEnvelope {
  protocolInvariant(raw instanceof Map && raw.size >= 7 && raw.size <= 9, 'SCHEMA_INVALID', 'Invalid envelope')
  const map = raw as ReadonlyMap<CborMapKey, CborValue>
  for (const k of map.keys()) {
    protocolInvariant(typeof k === 'bigint' && k >= 0n && k <= 8n, 'SCHEMA_INVALID', 'Unexpected envelope field')
  }
  protocolInvariant(map.get(0n) === 1n, 'SCHEMA_INVALID', 'Invalid envelope')
  const logId = map.get(1n), opId = map.get(2n), author = map.get(3n), epoch = map.get(4n), nonce = map.get(5n), ciphertext = map.get(6n)
  const rawGroup = map.get(7n)
  const rawMailboxTag = map.get(8n)
  protocolInvariant(
    logId instanceof Uint8Array && logId.length === 32 &&
      opId instanceof Uint8Array && opId.length === 32 &&
      author instanceof Uint8Array && author.length === MLDSA65_PUBLIC_KEY_BYTES &&
      typeof epoch === 'bigint' && epoch >= 0n && epoch <= BigInt(Number.MAX_SAFE_INTEGER) &&
      nonce instanceof Uint8Array && nonce.length === ENVELOPE_NONCE_BYTES &&
      ciphertext instanceof Uint8Array && ciphertext.length > 0,
    'SCHEMA_INVALID',
    'Invalid envelope fields',
  )
  if (rawGroup !== undefined) {
    protocolInvariant(rawGroup instanceof Uint8Array && rawGroup.length === 32, 'SCHEMA_INVALID', 'Invalid envelope key group')
  }
  if (rawMailboxTag !== undefined) {
    protocolInvariant(rawMailboxTag instanceof Uint8Array && rawMailboxTag.length === MLDSA65_SIGNATURE_BYTES, 'SCHEMA_INVALID', 'Invalid envelope mailboxTag')
  }
  return {
    version: 1,
    logId: logId.slice(),
    opId: opId.slice(),
    author: author.slice(),
    epoch: Number(epoch),
    nonce: nonce.slice(),
    ciphertext: ciphertext.slice(),
    ...(rawGroup instanceof Uint8Array ? { group: bytesToHex(rawGroup) } : {}),
    ...(rawMailboxTag === undefined ? {} : { mailboxTag: rawMailboxTag.slice() }),
  }
}

/** Envelope digest used for set reconciliation so decryptable rewraps sync past undecryptable old-epoch envelopes. */
export function encryptedEnvelopeDigest(env: EncryptedOperationEnvelope | Uint8Array): Uint8Array {
  const bytes = env instanceof Uint8Array ? env : encodeEncryptedEnvelope(env)
  return hashDomainSync('envelope', bytes)
}

/**
 * Associated data authenticated by an envelope's epoch-key AEAD: binds the ciphertext to its log,
 * operation, (possibly anonymous) author, and key group so a payload cannot be replayed under another
 * group's envelope header. `group` is `'default'` or the opaque 64-hex group id.
 */
export function envelopeAad(logId: Uint8Array, opId: Uint8Array, author: Uint8Array, group: string): Uint8Array {
  protocolInvariant(isKeyGroupId(group), 'SCHEMA_INVALID', 'Invalid envelope key group')
  return encodeCanonicalCbor(['chronolog/envelope-aad/v2', logId, opId, author, group])
}

export function compareOperationOrder(left: OperationOrderKey, right: OperationOrderKey): number {
  if (left.authorTimestampMs !== right.authorTimestampMs) return left.authorTimestampMs < right.authorTimestampMs ? -1 : 1
  const authorCmp = compareBytes(left.author, right.author)
  if (authorCmp !== 0) return authorCmp
  return compareBytes(left.opId, right.opId)
}

export function assertHex32(value: string, label = 'hash'): string {
  protocolInvariant(typeof value === 'string' && HEX32.test(value), 'SCHEMA_INVALID', `Invalid ${label}`)
  return value
}

export const DEFAULT_RUNTIME_MANIFEST: RuntimeManifest = Object.freeze({
  // The suffix versions Chronolog's host bridge and kernel semantics independently of QuickJS.
  js: 'quickjs-ng@0.32.0-chronolog.4',
  builtins: Object.freeze({
    'chronolog:crypto': 'crypto@5',
    'chronolog:cas': 'cas@1',
    'chronolog:sqlite': 'sqlite-cas@1#sha256-4efd11cfeee830f3775b7010d10022325644d6499daa663bcfa1c5505a12e3c1',
    'chronolog:wasm': 'wasm@1',
  }),
})

/**
 * Generous by design: honest pages must never meet a limit. Measured peaks (jets off): live heap
 * 3.5 MB for std/groups with 100+ hybrid-PQ members, 2.9 MB for a 1.85 MB SQL read, 60 MB for a
 * 12 MB JSON op of 500,000 values (a 16 MiB op, the decode cap, needs ~80 MB); fuel 16,023 for a
 * 12 MB SQL bulk insert. A topic state holds up to 16 MiB, an op updates up to the hard cap of 64
 * topics. `maxFuel` stays at 200,000 ticks (~5 CPU minutes per call): over 12x the heaviest
 * measured op, and its cost falls on every replica, so it also bounds abuse.
 */
export const DEFAULT_GENESIS_LIMITS: GenesisLimits = Object.freeze({
  maxMemoryBytes: 256 * 1024 * 1024,
  maxTopicStateBytes: JSON_VALUE_LIMITS.maxBytes,
  maxUpdatesPerOp: 64,
  maxFuel: 200_000,
})

/**
 * Budget of a control-topic (`$*`) binding whose fuel policy is `'inherit'`: the smaller of this
 * and genesis `maxFuel`, so a log that raises `maxFuel` for its application does not raise it for
 * the control plane. Control reducers are standard modules, far below this in every measured workload, and every replica, the blind host included, runs them; a large
 * application budget is not theirs. A binding's explicit `fuel` policy still applies.
 */
export const CONTROL_INHERITED_MAX_FUEL = 200_000
