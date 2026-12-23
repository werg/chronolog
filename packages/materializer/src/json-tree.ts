import { bytesToHex, encodeCanonicalCbor, hashDomainSync, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { JSON_MAX_VALUES } from '@chronolog/protocol'
import { normalizeJsonValue, type JsonValue } from '@chronolog/protocol'

/**
 * Memoized facts about immutable JSON trees, so a control op costs O(change) rather than O(state).
 *
 * Topic states are immutable and share unchanged subtrees with the states they were derived from
 * (the sandbox returns an untouched input subtree as the very same host object). Every container's
 * facts are computed once and cached by object identity, so a new state's facts cost only its new
 * containers:
 *
 * - `jsonShape`: node count and height (the `normalizeJsonValue` limits, checked compositionally),
 *   whether the tree is already in normalized form (sorted keys, plain data, no `-0`), and its
 *   approximate JSON text size (what the VM bridge uses to choose eager or lazy transfer).
 * - `jsonDigest`: the Merkle content hash and the exact canonical-CBOR size of the tree.
 *
 * Merkle definition (CRDT contract §4, `topic` hash). For a primitive `v`, `H(v) =
 * hashDomain('topic', cbor(v))`. For a container, `H(c) = hashDomain('topic', cbor(shallow(c)))`
 * where `shallow(c)` is the canonical JSON-CBOR of `c` (integers as CBOR integers, non-integer
 * numbers as `{ $f: text }`, an object whose only key is `$f` as `{ $f: [value] }`, keys sorted
 * canonically) with every container child replaced by the
 * 32-byte CBOR byte string of its own hash. JSON never contains byte strings, so the encoding is
 * injective. A container whose children are all primitives hashes exactly as its canonical CBOR.
 * The canonical size is composable the same way: `|cbor(c)| = |cbor(shallow(c))| - 34·k + Σ|cbor(child)|`.
 *
 * Callers must never mutate a value after it has been measured (topic states are immutable).
 */

/** Default `normalizeJsonValue` limits, the bound on every reducer output. */
export const JSON_MAX_DEPTH = 32
export const JSON_MAX_NODES = JSON_MAX_VALUES
export const JSON_LIMITS_DETAIL = 'Value exceeds depth/node limits'

export interface JsonShape {
  /** Values in the tree (containers and primitives), as `normalizeJsonValue` counts them. */
  readonly nodes: number
  /** Longest root-to-value path (0 for a primitive or an empty container). */
  readonly height: number
  /** True when `normalizeJsonValue(value)` would return a structurally identical tree. */
  readonly normalized: boolean
  /** Size of the tree's JSON text in UTF-16 units, approximately (`jsonSizeOf`): what transferring it costs. */
  readonly size: number
}

export interface JsonDigest {
  /** Lowercase-hex Merkle content hash (domain `topic`). */
  readonly hash: string
  /** Exact byte length of `encodeCanonicalJsonCbor(value)`. */
  readonly bytes: number
}

const shapes = new WeakMap<object, JsonShape>()
const digests = new WeakMap<object, JsonDigest & { readonly raw: Uint8Array }>()

const NULL_SHAPE: JsonShape = Object.freeze({ nodes: 1, height: 0, normalized: true, size: 4 })
const ODD_PRIMITIVE: JsonShape = Object.freeze({ nodes: 1, height: 0, normalized: false, size: 4 })

/** Encoded size of a 32-byte CBOR byte string (2-byte header + 32 bytes). */
const HASH_BSTR_BYTES = 34

/** Text size of a primitive: strings by length (+2 quotes), everything else counts 8. */
function primitiveSize(v: unknown): number {
  return typeof v === 'string' ? v.length + 2 : 8
}

function primitiveShape(v: unknown): JsonShape {
  if (v === null) return NULL_SHAPE
  if (typeof v === 'string') return { nodes: 1, height: 0, normalized: v.isWellFormed(), size: primitiveSize(v) }
  if (typeof v === 'boolean') return { nodes: 1, height: 0, normalized: true, size: primitiveSize(v) }
  if (typeof v === 'number') return Number.isFinite(v) && !Object.is(v, -0) ? { nodes: 1, height: 0, normalized: true, size: 8 } : ODD_PRIMITIVE
  return ODD_PRIMITIVE
}

/**
 * Size contribution of one container entry: the child's size plus its key (+4 for quotes, colon
 * and comma) or, in an array, 1 for the comma. Containers add 2 for their brackets.
 */
export function entrySize(key: string | null, childSize: number): number {
  return childSize + (key === null ? 1 : key.length + 4)
}

/** Node count, height and normalized-ness of a tree (memoized per container). */
export function jsonShape(value: unknown): JsonShape {
  if (value === null || typeof value !== 'object') return primitiveShape(value)
  const cached = shapes.get(value)
  if (cached !== undefined) return cached
  let nodes = 1
  let height = 0
  let normalized = true
  let size = 2
  if (Array.isArray(value)) {
    if (Reflect.ownKeys(value).length !== value.length + 1) normalized = false
    for (let i = 0; i < value.length; i++) {
      const desc = Object.getOwnPropertyDescriptor(value, i)
      if (desc === undefined || !('value' in desc) || desc.enumerable !== true) { normalized = false; continue }
      const s = jsonShape(desc.value)
      nodes += s.nodes
      size += entrySize(null, s.size)
      if (s.height + 1 > height) height = s.height + 1
      if (!s.normalized) normalized = false
    }
  } else {
    const proto: unknown = Object.getPrototypeOf(value)
    if (proto !== Object.prototype && proto !== null) normalized = false
    const keys = Object.keys(value)
    if (Reflect.ownKeys(value).length !== keys.length) normalized = false
    let prev: string | undefined
    for (const key of keys) {
      if ((prev !== undefined && !(prev < key)) || !key.isWellFormed()) normalized = false
      prev = key
      const desc = Object.getOwnPropertyDescriptor(value, key)!
      if (!('value' in desc)) { normalized = false; continue }
      const s = jsonShape(desc.value)
      nodes += s.nodes
      size += entrySize(key, s.size)
      if (s.height + 1 > height) height = s.height + 1
      if (!s.normalized) normalized = false
    }
  }
  const shape: JsonShape = { nodes, height, normalized, size }
  shapes.set(value, shape)
  return shape
}

/** Record the shape of a container the caller built in normalized form from measured children. */
export function adoptJsonShape(container: object, nodes: number, height: number, size: number): void {
  shapes.set(container, { nodes, height, normalized: true, size })
}

/** Whether a tree is within the default `normalizeJsonValue` depth/node limits. */
export function withinJsonLimits(shape: Pick<JsonShape, 'nodes' | 'height'>): boolean {
  return shape.nodes <= JSON_MAX_NODES && shape.height <= JSON_MAX_DEPTH
}

/**
 * `normalizeJsonValue(value)`, reusing `value` itself (no copy) when it is already normalized and
 * within the default limits. Throws exactly where `normalizeJsonValue` would.
 */
export function normalizeShared(value: unknown): JsonValue {
  const shape = jsonShape(value)
  if (shape.normalized && withinJsonLimits(shape)) return value as JsonValue
  return normalizeJsonValue(value)
}

function primitiveCbor(v: JsonValue): CborValue {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return v
  if (typeof v === 'number') {
    if (Number.isSafeInteger(v)) return BigInt(v)
    return new Map<CborMapKey, CborValue>([['$f', JSON.stringify(v)]])
  }
  throw new TypeError('JSON_DIGEST_NOT_PRIMITIVE')
}

/**
 * Merkle content hash and canonical CBOR size of a normalized JSON tree (memoized per container;
 * see the module comment for the definition).
 */
export function jsonDigest(value: JsonValue): JsonDigest {
  if (value === null || typeof value !== 'object') {
    const bytes = encodeCanonicalCbor(primitiveCbor(value))
    return { hash: bytesToHex(hashDomainSync('topic', bytes)), bytes: bytes.length }
  }
  return containerDigest(value)
}

function containerDigest(value: Readonly<Record<string, JsonValue>> | readonly JsonValue[]): JsonDigest & { readonly raw: Uint8Array } {
  const cached = digests.get(value)
  if (cached !== undefined) return cached
  let childBytes = 0
  let links = 0
  const child = (v: JsonValue): CborValue => {
    if (v === null || typeof v !== 'object') return primitiveCbor(Object.is(v, -0) ? 0 : v)
    const d = containerDigest(v)
    childBytes += d.bytes
    links++
    return d.raw
  }
  let shallow: CborValue
  if (Array.isArray(value)) {
    shallow = (value as readonly JsonValue[]).map(child)
  } else {
    const rec = value as Readonly<Record<string, JsonValue>>
    const keys = Object.keys(rec)
    // An object whose only key is `$f` is escaped as `encodeCanonicalJsonCbor` writes it, so it never
    // hashes as the number `{ $f: text }` stands for. The canonical encoder orders map keys itself.
    shallow = keys.length === 1 && keys[0] === '$f'
      ? new Map<CborMapKey, CborValue>([['$f', [child(rec.$f!)]]])
      : new Map<CborMapKey, CborValue>(keys.map(k => [k, child(rec[k]!)] as const))
  }
  const encoded = encodeCanonicalCbor(shallow)
  const raw = hashDomainSync('topic', encoded)
  const digest = { hash: bytesToHex(raw), raw, bytes: encoded.length - HASH_BSTR_BYTES * links + childBytes }
  digests.set(value, digest)
  return digest
}
