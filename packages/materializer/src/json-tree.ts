import { bytesToHex, encodeCanonicalCbor, hashDomainSync, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { normalizeJsonValue, type JsonValue } from '@chronolog/protocol'

/**
 * Memoized facts about immutable JSON trees, so a control op costs O(change) rather than O(state).
 *
 * Topic states are immutable and share unchanged subtrees with the states they were derived from
 * (the sandbox returns an untouched input subtree as the very same host object). Every container's
 * facts are cached by object identity, so a new state's facts cost only its new containers. Digest
 * computation also keeps a bounded shallow-value cache: reconstructed copies of the same immutable
 * state reuse the canonical hash without repeating CBOR encoding and hashing.
 *
 * - `jsonShape`: node count and height (the `normalizeJsonValue` limits, checked compositionally),
 *   whether the tree is already in normalized form (sorted keys, plain data, no `-0`), and its
 *   approximate JSON text size (what the VM bridge uses to choose eager or lazy transfer).
 * - `jsonDigest`: the Merkle content hash and the exact canonical-CBOR size of the tree.
 *
 * Merkle definition (CRDT contract §4, `topic` hash). For a primitive `v`, `H(v) =
 * hashDomain('topic', cbor(v))`. For a container, `H(c) = hashDomain('topic', cbor(shallow(c)))`
 * where `shallow(c)` is the canonical JSON-CBOR of `c` (integers as CBOR integers, non-integer
 * numbers as `{ $f: text }`, keys sorted canonically) with every container child replaced by the
 * 32-byte CBOR byte string of its own hash. JSON never contains byte strings, so the encoding is
 * injective. A container whose children are all primitives hashes exactly as its canonical CBOR.
 * The canonical size is composable the same way: `|cbor(c)| = |cbor(shallow(c))| - 34·k + Σ|cbor(child)|`.
 *
 * Callers must never mutate a value after it has been measured (topic states are immutable).
 */

/** Default `normalizeJsonValue` limits, the bound on every reducer output. */
export const JSON_MAX_DEPTH = 32
export const JSON_MAX_NODES = 16_384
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
interface ContainerDigest {
  readonly summary: JsonDigest
  /** Private: a caller must never receive the memo's mutable hash bytes. */
  readonly raw: Uint8Array
}
const digests = new WeakMap<object, ContainerDigest>()

// Host-only work memo; neither its contents nor eviction affect hashes, sizes or VM fuel.
// Keys distinguish primitive CBOR values from container references, including float wrappers.
type DigestAtom = null | boolean | string | readonly ['integer', number] | readonly ['float', string] | readonly ['ref', string, number]
const VALUE_DIGEST_MAX_ENTRIES = 4096
const VALUE_DIGEST_MAX_BYTES = 4 * 1024 * 1024
const VALUE_DIGEST_MAX_KEY_LENGTH = 32 * 1024
const valueDigests = new Map<string, ContainerDigest>()
let valueDigestBytes = 0

function digestMemoWeight(key: string): number { return key.length * 2 + 256 }

function findValueDigest(key: string): ContainerDigest | undefined {
  const digest = valueDigests.get(key)
  if (digest !== undefined) { valueDigests.delete(key); valueDigests.set(key, digest) }
  return digest
}

function rememberValueDigest(key: string, digest: ContainerDigest): void {
  if (key.length > VALUE_DIGEST_MAX_KEY_LENGTH) return
  valueDigests.set(key, digest)
  valueDigestBytes += digestMemoWeight(key)
  while (valueDigests.size > VALUE_DIGEST_MAX_ENTRIES || valueDigestBytes > VALUE_DIGEST_MAX_BYTES) {
    const oldest = valueDigests.keys().next().value!
    valueDigests.delete(oldest)
    valueDigestBytes -= digestMemoWeight(oldest)
  }
}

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
  if (typeof v === 'boolean' || typeof v === 'string') return { nodes: 1, height: 0, normalized: true, size: primitiveSize(v) }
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
      if (prev !== undefined && !(prev < key)) normalized = false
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
    return Object.freeze({ hash: bytesToHex(hashDomainSync('topic', bytes)), bytes: bytes.length })
  }
  return containerDigest(value).summary
}

function containerDigest(value: Readonly<Record<string, JsonValue>> | readonly JsonValue[]): ContainerDigest {
  const cached = digests.get(value)
  if (cached !== undefined) return cached
  let childBytes = 0
  let links = 0
  let keyTextLength = 0
  const atoms: DigestAtom[] = []
  const child = (v: JsonValue): CborValue => {
    if (v === null || typeof v !== 'object') {
      const encoded = primitiveCbor(v)
      if (typeof v === 'string') keyTextLength += v.length
      atoms.push(typeof v === 'number' ? Number.isSafeInteger(v) ? ['integer', v] : ['float', JSON.stringify(v)] : v)
      return encoded
    }
    const d = containerDigest(v)
    childBytes += d.summary.bytes
    links++
    keyTextLength += d.summary.hash.length
    atoms.push(['ref', d.summary.hash, d.summary.bytes])
    return d.raw
  }
  let shallow: CborValue
  let key: string | null
  if (Array.isArray(value)) {
    shallow = (value as readonly JsonValue[]).map(child)
    // Sparse arrays must still reach the canonical encoder's rejection, never alias [null].
    key = atoms.length === value.length && keyTextLength <= VALUE_DIGEST_MAX_KEY_LENGTH ? JSON.stringify(['array', atoms]) : null
  } else {
    const rec = value as Readonly<Record<string, JsonValue>>
    const keys = Object.keys(rec)
    // The canonical encoder orders map keys itself.
    shallow = new Map<CborMapKey, CborValue>(keys.map(k => {
      keyTextLength += k.length
      return [k, child(rec[k]!)] as const
    }))
    key = null
    if (keyTextLength <= VALUE_DIGEST_MAX_KEY_LENGTH) {
      const entries = keys.map((k, i) => [k, atoms[i]!] as const)
      entries.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      key = JSON.stringify(['object', entries])
    }
  }
  if (key !== null) {
    const equivalent = findValueDigest(key)
    if (equivalent !== undefined) { digests.set(value, equivalent); return equivalent }
  }
  const encoded = encodeCanonicalCbor(shallow)
  const raw = hashDomainSync('topic', encoded)
  const summary = Object.freeze({ hash: bytesToHex(raw), bytes: encoded.length - HASH_BSTR_BYTES * links + childBytes })
  const digest = { summary, raw }
  digests.set(value, digest)
  if (key !== null) rememberValueDigest(key, digest)
  return digest
}
