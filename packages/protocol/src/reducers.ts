/** `$reducers` bindings, the reducer runtime manifest and per-call limits of reducer-hosted programs. */
import { JSON_VALUE_LIMITS, utf8 } from '@chronolog/canonical'
import { protocolInvariant } from './errors.js'
import { normalizeJsonValue, type JsonValue } from './json.js'

/**
 * Control topics: written by public operations only, read in the public context by nested queries.
 * Each is named by a std program: `$reducers` (publications), `$keys` and `$publications` (groups,
 * keybox, publications, source), `$builders` (builders, publications).
 */
export const CONTROL_TOPICS = Object.freeze([
  '$reducers',
  '$keys',
  '$publications',
  '$builders',
] as const)

const CONTROL_TOPIC_SET = new Set<string>(CONTROL_TOPICS)
const HEX32 = /^[0-9a-f]{64}$/u
const MAX_TOPIC_NAME_BYTES = 128
const EXPORT_IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/u

function defineOwnProp<T>(target: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true })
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
const FUEL_POLICY_VERSION = 1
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

export interface TopicUpdate {
  readonly topic: string
  readonly input: JsonValue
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
const CAS_REF_PATTERN = /^cas:sha256-[0-9a-f]{64}$/u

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

export const DEFAULT_RUNTIME_MANIFEST: RuntimeManifest = Object.freeze({
  // The suffix versions Chronolog's host bridge and kernel semantics independently of QuickJS.
  js: 'quickjs-ng@0.32.0-chronolog.4',
  builtins: Object.freeze({
    'chronolog:crypto': 'crypto@5',
    'chronolog:cas': 'cas@1',
    // `size` and `read`; the sandbox still serves `blob-stat@1` (`size` only) to bindings that pin it.
    'chronolog:blob': 'blob@2',
    'chronolog:sqlite': 'sqlite-cas@1#sha256-972cd7a37ab329d2fcfd6abfa0db71407b70324b4c79730f69949669420f4e63',
    'chronolog:wasm': 'wasm@1',
    // Pinned like sqlite: the hash of the builtin's normative descriptor (shim, formats, transport,
    // fuel), `PAGES_BUILTIN_ID` / `PROLLY_BUILTIN_ID` in `@chronolog/materializer`'s `pages-bridge.ts`.
    'chronolog:pages': 'pages@1#sha256-0cc8bd0efe7da3b498803ba4bd1500a86ecfba0287a4e5a5959ef20fce5ca622',
    'chronolog:prolly': 'prolly@1#sha256-d5a9b73a3ac4d89843ad3af35a9adf18a6ba4a2c3d200c3f256bc200cd92fad9',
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
