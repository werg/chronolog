import {
  assertCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  JSON_VALUE_LIMITS,
  equalBytes,
  encodeCanonicalCbor,
  type CborMapKey,
  type CborValue,
  compareEntryKeys,
  setOwn,
} from '@chronolog/canonical'
import { computeCasHash, type CasNode, type CasPartition, type ContentAddressedStore } from './cas.js'
import { CasContentInvalidError, CasMissingNodeError } from './cas-errors.js'
import { derivationNodeShapeError, type DERIVATION_PROFILES } from './derivation-shape.js'

const HEX32 = /^[0-9a-f]{64}$/u
const CAS_REF_RE = /^cas:sha256-([0-9a-f]{64})$/u

export const CAS_BLOB_CHUNK_BYTES = 65_536
export const CAS_BLOB_FANOUT = 64

export type ChronologBuiltinName =
  | 'chronolog:crypto'
  | 'chronolog:cas'
  | 'chronolog:blob'
  | 'chronolog:sqlite'
  | 'chronolog:wasm'
  | 'chronolog:pages'
  | 'chronolog:prolly'
  | 'chronolog:derive'

const ALLOWED_BUILTINS = new Set<string>([
  'chronolog:crypto',
  'chronolog:cas',
  'chronolog:blob',
  'chronolog:sqlite',
  'chronolog:wasm',
  'chronolog:pages',
  'chronolog:prolly',
  // Declaring it grants nothing: the invocation's `derive` host does (see quickjs-sandbox)
  'chronolog:derive',
])

export type ChronologPackageRuntime = 'esm-quickjs' | 'wasm-pure' | 'hybrid' | 'wasi-proc-v3'
export type ChronologWasmAbi = 'chronolog-wasm/v1' | 'wasi-proc-v3'

/** Portable JSON metadata, with no dependency from records on the protocol package. */
export type ChronologToolSchema = null | boolean | number | string
  | readonly ChronologToolSchema[] | { readonly [key: string]: ChronologToolSchema }

export interface ChronologPackageToolMeta {
  /** Optional chronolog-tool/v1 discovery schema. Metadata never grants a capability. */
  readonly schema?: ChronologToolSchema
  /** Named executable entrypoints relative to package files (e.g. `{ python3: 'bin/python3.wasm' }`). */
  readonly bin?: Readonly<Record<string, string>>
  /** Optional immutable CAS `chronolog-tree/v1` mounted read-only at `/pkg/<name>/lib`. */
  readonly libRoot?: string
  /** Default environment variables merged when spawning this tool. */
  readonly env?: Readonly<Record<string, string>>
  /** Short human/agent description. */
  readonly description?: string
  /**
   * What each run of one of this package's commands may use, at any spawn depth: its memory
   * maximum (bytes, a multiple of 64 KiB, at most 4 GiB) and its fuel budget. The run's
   * descriptor caps both: a larger request runs with the cap, and the budget comes out of the
   * fuel the spawning process has left.
   */
  readonly limits?: ChronologProgramLimits
  /**
   * Stoppable builds of commands, by command name: a stored continuation program compiled with
   * `polls: 'io+fuel'` from the command's `bin` file. A job compiled the same way runs a command
   * that has one as a process of its own (docs/WASI_PROCESSES.md), which a signal stops between
   * two fuel slices; a command without one runs to completion inside the job's step.
   */
  readonly continuation?: Readonly<Record<string, string>>
  /**
   * Builds pinned with the package, by build key (`buildKey`, 64 hex): a stored program each,
   * such as the one-shot build of its entry and of the side modules it loads
   * (`chronolog-build/wasi-proc-v3/v1`). A run takes one instead of building it, as far as its
   * caller's verification policy lets it; the package's pin is what vouches for it. The refs are
   * lazy: not links of the package, so no closure, prefetch or copy of the package carries them,
   * and a build is fetched only by a run that takes it.
   */
  readonly builds?: Readonly<Record<string, string>>
}

/** A package's per-program limits (`tool.limits`). */
export interface ChronologProgramLimits {
  readonly maxMemoryBytes?: number
  readonly maxFuel?: number
}

const WASM_PAGE_BYTES = 65_536

function normalizeProgramLimits(raw: unknown): ChronologProgramLimits {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw new Error('PKG_TOOL_LIMITS_INVALID')
  const { maxMemoryBytes, maxFuel, ...rest } = raw as Record<string, unknown>
  if (Object.keys(rest).length > 0 || (maxMemoryBytes === undefined && maxFuel === undefined)) throw new Error('PKG_TOOL_LIMITS_INVALID')
  if (maxMemoryBytes !== undefined && (!Number.isSafeInteger(maxMemoryBytes) || (maxMemoryBytes as number) < WASM_PAGE_BYTES ||
      (maxMemoryBytes as number) % WASM_PAGE_BYTES !== 0 || (maxMemoryBytes as number) > 2 ** 32)) {
    throw new Error('PKG_TOOL_LIMITS_INVALID')
  }
  if (maxFuel !== undefined && (!Number.isSafeInteger(maxFuel) || (maxFuel as number) < 1)) throw new Error('PKG_TOOL_LIMITS_INVALID')
  return {
    ...(maxFuel === undefined ? {} : { maxFuel: maxFuel as number }),
    ...(maxMemoryBytes === undefined ? {} : { maxMemoryBytes: maxMemoryBytes as number }),
  }
}

export interface ChronologPackageNode {
  readonly format: 'chronolog-pkg/v1'
  readonly name?: string
  readonly version?: string
  readonly runtime: ChronologPackageRuntime
  /** Normalized POSIX relative paths (e.g. "index.js", "lib/util.js") -> cas:sha256-<64-hex> */
  readonly files: Readonly<Record<string, string>>
  /** Subpath exports (e.g. "." -> "index.js", "./rls" -> "rls.js") */
  readonly exports: Readonly<Record<string, string>>
  /** Scoped bare dependencies -> cas:sha256-<64-hex> */
  readonly dependencies: Readonly<Record<string, string>>
  /** Capability allowlist for THIS package only */
  readonly builtins: readonly ChronologBuiltinName[]
  /** Optional WASM module entry (required when runtime === 'wasm-pure') */
  readonly wasm?: { readonly entry: string; readonly abi: ChronologWasmAbi }
  /** Optional executable tool metadata for `runtime === 'wasi-proc-v3'` `/pkg/<name>` packages. */
  readonly tool?: ChronologPackageToolMeta
}

/**
 * How a derivation's `fn` is evaluated. `external` records a build made by a tool Chronolog cannot
 * pin or re-run (e.g. a host bundler); such a node is always `verifiable: false`.
 */
export type DerivationProfile = typeof DERIVATION_PROFILES[number]

/** A public input: a plain CAS reference (a link of the node). */
export interface DerivationPublicInput {
  readonly name: string
  readonly ref: string
}

/**
 * A private input, salted so a public node never lets anyone confirm a guessed private object:
 * `salted = sha256(salt ‖ hash)` with `salt` derived (HKDF) from the key of epoch
 * `epoch` of key group `group`, and `sealed` the hash under the same key (deterministic AES-256-GCM, nonce from
 * `salted`). Members open and check it; everyone else sees only `salted`. Not a CAS link.
 */
export interface DerivationSaltedInput {
  readonly name: string
  /** 64-hex `sha256(salt ‖ hash)`. */
  readonly salted: string
  /** Hex AES-256-GCM ciphertext of the 32-byte input hash (48 bytes). */
  readonly sealed: string
  readonly group: string
  readonly epoch: string
}

export type DerivationInput = DerivationPublicInput | DerivationSaltedInput

/**
 * `chronolog-drv/v2`: one model for every derivation (reducer packages, page publications,
 * state and control snapshots, notary checkpoints): a pinned function applied to inputs and
 * parameters. Whoever claims that a node has an output says so by a command in a log.
 */
export interface ChronologDerivationNode {
  readonly format: 'chronolog-drv/v2'
  readonly profile: DerivationProfile
  /** The pinned builder or replay function (cas:sha256-<64-hex>). */
  readonly fn: string
  /** Inputs sorted by unique `name`; private ones salted. */
  readonly inputs: readonly DerivationInput[]
  /** Canonical deterministic JSON-compatible parameters. */
  readonly params: Readonly<Record<string, unknown>>
  readonly limits: {
    readonly maxMemoryBytes: number
    readonly maxFuel: number
  }
  /** False when the output cannot be recomputed (non-pinned tool); such claims are trust-only. */
  readonly verifiable: boolean
}

export function isSaltedDerivationInput(input: DerivationInput): input is DerivationSaltedInput {
  return 'salted' in input
}

/** Named public input refs. Throws `DRV_INPUT_SALTED:<name>` when a salted input would be needed. */
export function derivationInputRefs(drv: ChronologDerivationNode): Readonly<Record<string, string>> {
  return Object.fromEntries(drv.inputs.map(input => {
    if (isSaltedDerivationInput(input)) throw new Error(`DRV_INPUT_SALTED:${input.name}`)
    return [input.name, input.ref]
  }))
}

/** One public input's ref, or undefined when absent (throws when it is salted). */
export function derivationInput(drv: ChronologDerivationNode, name: string): string | undefined {
  const input = drv.inputs.find(i => i.name === name)
  if (input === undefined) return undefined
  if (isSaltedDerivationInput(input)) throw new Error(`DRV_INPUT_SALTED:${name}`)
  return input.ref
}

export interface ChronologTreeNode {
  readonly format: 'chronolog-tree/v1'
  /** Sorted normalized POSIX paths -> cas:sha256-<64-hex> */
  readonly entries: Readonly<Record<string, string>>
}

export interface CasEncryptedBlobChunkRef {
  readonly hash: string
  readonly bytes: number
  readonly plainBytes: number
}

export interface CasEncryptedBlobManifest {
  readonly releaseKey?: string
  readonly format: 'chronolog-enc-blob/v1'
  readonly applicationId: string
  readonly epoch: string
  readonly bytes: number
  readonly mediaType: string
  readonly stageId?: string
  /** Key group whose epoch key encrypts the chunks (64-hex); absent for the default group. */
  readonly group?: string
  readonly chunks: readonly CasEncryptedBlobChunkRef[]
}

export function casRef(hash: string): string {
  if (!HEX32.test(hash)) throw new Error(`CAS_HASH_INVALID:${hash}`)
  return `cas:sha256-${hash}`
}

export function parseCasRef(ref: string): string {
  const match = CAS_REF_RE.exec(ref)
  if (match === null) throw new Error(`CAS_REF_INVALID:${ref}`)
  return match[1]!
}

export function tryParseCasRef(ref: string): string | null {
  const match = CAS_REF_RE.exec(ref)
  return match === null ? null : match[1]!
}

export function normalizePosixPath(input: string): string {
  if (typeof input !== 'string' || input.length === 0 || input.length > 512) {
    throw new Error(`CAS_PATH_INVALID:${String(input)}`)
  }
  const normalized = input.replaceAll('\\', '/').replace(/^\.\//u, '')
  if (normalized.startsWith('/') || normalized.endsWith('/') || normalized.includes('\0')) {
    throw new Error(`CAS_PATH_INVALID:${input}`)
  }
  const parts = normalized.split('/')
  for (const part of parts) {
    if (part.length === 0 || part === '.' || part === '..') {
      throw new Error(`CAS_PATH_INVALID:${input}`)
    }
  }
  return parts.join('/')
}

/** Resolve a relative specifier (./foo.js, ../bar.js) against a POSIX file path inside a package. */
export function resolvePackageRelativePath(baseFilePath: string, relativeSpecifier: string): string {
  const baseParts = normalizePosixPath(baseFilePath).split('/')
  baseParts.pop()
  for (const seg of relativeSpecifier.split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') {
      if (baseParts.length === 0) throw new Error(`PACKAGE_PATH_ESCAPE:${baseFilePath}:${relativeSpecifier}`)
      baseParts.pop()
    } else {
      baseParts.push(seg)
    }
  }
  if (baseParts.length === 0) throw new Error(`PACKAGE_PATH_EMPTY:${baseFilePath}:${relativeSpecifier}`)
  return normalizePosixPath(baseParts.join('/'))
}

function unknownToCbor(value: unknown, depth = 0): CborValue {
  if (depth > 32) throw new Error('CAS_OBJECT_TOO_DEEP')
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('CAS_OBJECT_NON_FINITE_NUMBER')
    if (Number.isSafeInteger(value)) return BigInt(Object.is(value, -0) ? 0 : value)
    return new Map<CborMapKey, CborValue>([['$f', JSON.stringify(value)]])
  }
  if (value instanceof Uint8Array) return value
  if (Array.isArray(value)) return value.map(item => unknownToCbor(item, depth + 1))
  if (typeof value === 'object') {
    const rec = value as Record<string, unknown>
    const map = new Map<CborMapKey, CborValue>()
    const keys = Object.keys(rec).filter(k => rec[k] !== undefined)
    // `{ $f: text }` is a number: an object whose only key is `$f` is written `{ $f: [value] }`
    if (keys.length === 1 && keys[0] === '$f') return new Map<CborMapKey, CborValue>([['$f', [unknownToCbor(rec.$f, depth + 1)]]])
    for (const k of Object.keys(rec).sort()) {
      const v = rec[k]
      if (v !== undefined) map.set(k, unknownToCbor(v, depth + 1))
    }
    return map
  }
  throw new Error('CAS_OBJECT_UNSUPPORTED_VALUE')
}

function cborToUnknown(value: CborValue): unknown {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value
  if (typeof value === 'bigint') {
    if (value < BigInt(Number.MIN_SAFE_INTEGER) || value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('CAS_OBJECT_INTEGER_OUT_OF_RANGE')
    }
    return Number(value)
  }
  if (value instanceof Uint8Array) return value.slice()
  if (Array.isArray(value)) return value.map(cborToUnknown)
  if (value instanceof Map) {
    if (value.size === 1 && value.has('$f')) {
      const raw = (value as ReadonlyMap<CborMapKey, CborValue>).get('$f')
      if (typeof raw === 'string') {
        const n = Number(raw)
        if (!Number.isFinite(n)) throw new Error('CAS_OBJECT_NON_FINITE_NUMBER')
        if (Number.isSafeInteger(n) || JSON.stringify(n) !== raw) throw new Error('CAS_OBJECT_FLOAT_INVALID')
        return n
      }
      if (Array.isArray(raw)) {
        if (raw.length !== 1) throw new Error('CAS_OBJECT_FLOAT_INVALID')
        return { $f: cborToUnknown(raw[0] as CborValue) }
      }
    }
    return Object.fromEntries([...value as ReadonlyMap<CborMapKey, CborValue>].map(([k, v]) => {
      if (typeof k !== 'string') throw new Error('CAS_OBJECT_KEY_INVALID')
      return [k, cborToUnknown(v)]
    }))
  }
  throw new Error('CAS_OBJECT_UNSUPPORTED_CBOR')
}

// ---------------------------------------------------------------------------
// chronolog-blob/v1 — Chunked Merkle-DAG file storage
// ---------------------------------------------------------------------------

export interface BlobTreeNode {
  readonly format: 'chronolog-blob/v1'
  readonly bytes: number
  readonly children: readonly { readonly hash: string; readonly bytes: number }[]
}

function encodeBlobTreeNode(node: BlobTreeNode): { readonly bytes: Uint8Array; readonly links: readonly string[] } {
  const childArr: CborValue[] = node.children.map(c => [c.hash, BigInt(c.bytes)])
  const bytes = encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
    ['bytes', BigInt(node.bytes)],
    ['children', childArr],
    ['format', 'chronolog-blob/v1'],
  ]))
  const links = [...new Set(node.children.map(c => c.hash))].sort()
  return { bytes, links }
}

/**
 * A node of a chunked blob, null for any other. What follows the content a node names needs every one of
 * its links: a child they leave out does not arrive with the node, so it would be read on one device and
 * waited for on another. Such a node is none, here and for packages and trees below.
 */
export function tryDecodeBlobTreeNode(rawBytes: Uint8Array, links: readonly string[]): BlobTreeNode | null {
  if (links.length === 0) return null
  try {
    const decoded = assertCanonicalCbor(rawBytes, DEFAULT_DECODE_LIMITS)
    if (!(decoded instanceof Map)) return null
    const map = decoded as ReadonlyMap<CborMapKey, CborValue>
    if (map.get('format') !== 'chronolog-blob/v1') return null
    const totalBytes = map.get('bytes')
    const rawChildren = map.get('children')
    if (typeof totalBytes !== 'bigint' || totalBytes < 0n || !Array.isArray(rawChildren) || rawChildren.length === 0) {
      return null
    }
    const children: { readonly hash: string; readonly bytes: number }[] = []
    for (const item of rawChildren) {
      if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string' || typeof item[1] !== 'bigint') {
        return null
      }
      if (!HEX32.test(item[0]) || item[1] < 0n) return null
      children.push({ hash: item[0], bytes: Number(item[1]) })
    }
    const linked = new Set(links)
    if (!children.every(child => linked.has(child.hash))) return null
    return { format: 'chronolog-blob/v1', bytes: Number(totalBytes), children }
  } catch {
    return null
  }
}

/** Compute the exact chronolog-blob/v1 CAS root hash for bytes without writing to a store. */
export function computeBlobDagHash(bytes: Uint8Array): string {
  if (bytes.byteLength <= CAS_BLOB_CHUNK_BYTES) {
    return computeCasHash(bytes, [])
  }
  let level: { readonly hash: string; readonly bytes: number }[] = []
  for (let offset = 0; offset < bytes.byteLength; offset += CAS_BLOB_CHUNK_BYTES) {
    const slice = bytes.subarray(offset, Math.min(bytes.byteLength, offset + CAS_BLOB_CHUNK_BYTES))
    level.push({ hash: computeCasHash(slice, []), bytes: slice.byteLength })
  }
  while (level.length > 1) {
    const nextLevel: { readonly hash: string; readonly bytes: number }[] = []
    for (let i = 0; i < level.length; i += CAS_BLOB_FANOUT) {
      const group = level.slice(i, i + CAS_BLOB_FANOUT)
      const total = group.reduce((acc, item) => acc + item.bytes, 0)
      const encoded = encodeBlobTreeNode({ format: 'chronolog-blob/v1', bytes: total, children: group })
      nextLevel.push({ hash: computeCasHash(encoded.bytes, encoded.links), bytes: total })
    }
    level = nextLevel
  }
  return level[0]!.hash
}

/** So many nodes of one blob are on their way into the store at a time (4 MiB of chunks): it writes them together. */
const PUT_WINDOW = 64

/** `put` of each of `items`, at most `PUT_WINDOW` at a time, in their order. */
async function putAll<T, R>(items: readonly T[], put: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = []
  for (let at = 0; at < items.length; at += PUT_WINDOW) out.push(...await Promise.all(items.slice(at, at + PUT_WINDOW).map(put)))
  return out
}

/** Store arbitrary bytes into CAS as a leaf (<=64 KiB) or 64-way chunked chronolog-blob/v1 Merkle tree. A node is stored once those it names are. */
export async function putBlobDag(
  cas: Pick<ContentAddressedStore, 'put'>,
  bytes: Uint8Array,
  partition: CasPartition = 'public',
): Promise<{ readonly hash: string; readonly bytes: number }> {
  if (bytes.byteLength <= CAS_BLOB_CHUNK_BYTES) {
    const hash = await cas.put(bytes, [], partition)
    return { hash, bytes: bytes.byteLength }
  }
  const slices = Array.from({ length: Math.ceil(bytes.byteLength / CAS_BLOB_CHUNK_BYTES) }, (_, i) => bytes.subarray(i * CAS_BLOB_CHUNK_BYTES, (i + 1) * CAS_BLOB_CHUNK_BYTES))
  let level = await putAll(slices, async slice => ({ hash: await cas.put(slice, [], partition), bytes: slice.byteLength }))
  while (level.length > 1) {
    const groups = Array.from({ length: Math.ceil(level.length / CAS_BLOB_FANOUT) }, (_, i) => level.slice(i * CAS_BLOB_FANOUT, (i + 1) * CAS_BLOB_FANOUT))
    level = await putAll(groups, async children => {
      const total = children.reduce((acc, item) => acc + item.bytes, 0)
      const encoded = encodeBlobTreeNode({ format: 'chronolog-blob/v1', bytes: total, children })
      return { hash: await cas.put(encoded.bytes, encoded.links, partition), bytes: total }
    })
  }
  return { hash: level[0]!.hash, bytes: bytes.byteLength }
}

/** Return the exact byte length of a leaf or chunked chronolog-blob/v1 root in O(1). */
export async function statBlobDag(
  cas: ContentAddressedStore,
  rootHash: string,
  partition: CasPartition | 'any' = 'any',
): Promise<{ readonly hash: string; readonly bytes: number; readonly chunked: boolean } | null> {
  const node = await cas.get(rootHash, partition)
  if (node === null) return null
  const tree = tryDecodeBlobTreeNode(node.bytes, node.links)
  if (tree !== null) return { hash: rootHash, bytes: tree.bytes, chunked: true }
  return { hash: rootHash, bytes: node.bytes.byteLength, chunked: false }
}

/**
 * Read the full bytes of a leaf or chunked chronolog-blob/v1 DAG from CAS.
 * `canonical: true` requires a finite `maxBytes` and validates the exact bounded tree topology
 * and explicit links produced by `putBlobDag`. Use it for untrusted computation inputs.
 */
export async function readBlobDag(
  cas: ContentAddressedStore,
  rootHash: string,
  partition: CasPartition | 'any' = 'any',
  options: { readonly maxBytes?: number; readonly canonical?: boolean } = {},
): Promise<Uint8Array | null> {
  if (options.canonical === true) return readCanonicalBlobDag(cas, rootHash, partition, options.maxBytes)
  const root = await cas.get(rootHash, partition)
  if (root === null) return null
  const tree = tryDecodeBlobTreeNode(root.bytes, root.links)
  if (tree === null) {
    if (options.maxBytes !== undefined && root.bytes.byteLength > options.maxBytes) {
      throw new Error('CAS_BLOB_READ_LIMIT_EXCEEDED')
    }
    return root.bytes
  }
  if (options.maxBytes !== undefined && tree.bytes > options.maxBytes) {
    throw new Error('CAS_BLOB_READ_LIMIT_EXCEEDED')
  }
  const out = new Uint8Array(tree.bytes)
  let offset = 0
  const walkChildren = async (children: readonly { readonly hash: string }[]): Promise<void> => {
    const nodes = await cas.getMany(children.map(c => c.hash), partition, { view: true })
    for (let i = 0; i < children.length; i++) {
      const node = nodes[i] ?? null
      // With nothing under the root here, naming the root brings the file at once, not one subtree per try
      if (node === null) throw new CasMissingNodeError(children[i]!.hash, partition, children === tree.children && nodes.every(n => n === null) ? rootHash : undefined)
      const sub = tryDecodeBlobTreeNode(node.bytes, node.links)
      if (sub === null) {
        if (offset + node.bytes.byteLength > out.byteLength) throw new CasContentInvalidError('CAS_BLOB_SIZE_MISMATCH')
        out.set(node.bytes, offset)
        offset += node.bytes.byteLength
        continue
      }
      await walkChildren(sub.children)
    }
  }
  await walkChildren(tree.children)
  if (offset !== out.byteLength) throw new CasContentInvalidError('CAS_BLOB_INCOMPLETE')
  return out
}

function decodeCanonicalBlobBranch(node: CasNode): BlobTreeNode {
  // A canonical 64-child node is under 5 KiB, even with safe-integer byte counts. Check
  // before CBOR decoding so a false zero-byte claim cannot hide unbounded metadata work.
  if (node.bytes.byteLength > 8192 || node.links.length === 0 || node.links.length > CAS_BLOB_FANOUT) {
    throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
  }
  const tree = tryDecodeBlobTreeNode(node.bytes, node.links)
  if (tree === null || !Number.isSafeInteger(tree.bytes) || tree.bytes <= 0 ||
      tree.children.length > CAS_BLOB_FANOUT || tree.children.some(child => !Number.isSafeInteger(child.bytes) || child.bytes <= 0)) {
    throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
  }
  const encoded = encodeBlobTreeNode(tree)
  if (!equalBytes(node.bytes, encoded.bytes) || node.links.length !== encoded.links.length ||
      node.links.some((link, index) => link !== encoded.links[index])) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
  return tree
}

export interface BlobDagReader {
  readonly byteLength: number
  /** The blob's root, where the content is one. */
  readonly root?: string
  /** Copy up to target.byteLength bytes, returning zero at or beyond EOF. */
  readInto(offset: number, target: Uint8Array): number
}

/**
 * Open a raw leaf or canonical chronolog-blob/v1 for synchronous random access. File size
 * comes from the root. Only intersecting paths are fetched, and each visited branch must
 * match the child sizes, fanout and explicit links of putBlobDag. Cache at most one decoded
 * interior node per height, local to this reader and its partition. No leaf buffers escape.
 */
export function openBlobDagSync(
  cas: ContentAddressedStore,
  rootHash: string,
  partition: CasPartition | 'any',
  onMissing: (hash: string) => never,
): BlobDagReader {
  const load = (hash: string): CasNode => cas.getSyncView(hash, partition) ?? onMissing(hash)
  const root = load(rootHash)
  const tree = root.links.length === 0 ? null : decodeCanonicalBlobBranch(root)
  const byteLength = tree?.bytes ?? root.bytes.byteLength
  const depth = tree === null ? 0 : blobDagHeight(byteLength)
  if (tree !== null && depth === 0) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
  const cache: { readonly hash: string; readonly tree: BlobTreeNode }[] = []
  if (tree !== null) cache[depth] = { hash: rootHash, tree }
  function copy(hash: string, size: number, height: number, offset: number, target: Uint8Array): void {
    if (height === 0) {
      const leaf = depth === 0 ? root : load(hash)
      if (leaf.links.length !== 0 || leaf.bytes.byteLength !== size) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
      target.set(leaf.bytes.subarray(offset, offset + target.byteLength))
      return
    }
    let entry = cache[height]
    if (entry?.hash !== hash) {
      entry = { hash, tree: decodeCanonicalBlobBranch(load(hash)) }
      cache[height] = entry
    }
    const capacity = CAS_BLOB_CHUNK_BYTES * CAS_BLOB_FANOUT ** (height - 1)
    const children = entry.tree.children
    if (entry.tree.bytes !== size || children.length !== Math.ceil(size / capacity)) {
      throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
    }
    let written = 0
    while (written < target.byteLength) {
      const index = Math.floor((offset + written) / capacity)
      const child = children[index]!
      const start = index * capacity
      if (child.bytes !== Math.min(capacity, size - start)) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
      const pos = offset + written - start
      const take = Math.min(child.bytes - pos, target.byteLength - written)
      copy(child.hash, child.bytes, height - 1, pos, target.subarray(written, written + take))
      written += take
    }
  }
  return {
    byteLength,
    root: rootHash,
    readInto(offset, target) {
      if (!Number.isSafeInteger(offset) || offset < 0) throw new Error('CAS_BLOB_OFFSET_INVALID')
      const take = Math.min(Math.max(0, byteLength - offset), target.byteLength)
      if (take > 0) copy(rootHash, byteLength, depth, offset, target.subarray(0, take))
      return take
    },
  }
}

/**
 * Strict reads have O(payload bytes) work even when a malicious DAG repeats an interior node.
 * Depth comes from the root's bounded byte length, never from attacker-chosen nesting. A raw
 * linkless leaf is also accepted, including larger code blobs stored without chunking.
 */
async function readCanonicalBlobDag(
  cas: ContentAddressedStore,
  rootHash: string,
  partition: CasPartition | 'any',
  maxBytes: number | undefined,
): Promise<Uint8Array | null> {
  if (typeof maxBytes !== 'number' || !Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new Error('CAS_BLOB_READ_LIMIT_REQUIRED')
  if (!HEX32.test(rootHash)) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
  const root = await cas.get(rootHash, partition)
  if (root === null) return null
  if (root.links.length === 0) {
    if (root.bytes.byteLength > maxBytes) throw new Error('CAS_BLOB_READ_LIMIT_EXCEEDED')
    return root.bytes
  }
  const tree = decodeCanonicalBlobBranch(root)
  if (tree.bytes > maxBytes) throw new Error('CAS_BLOB_READ_LIMIT_EXCEEDED')
  const depth = blobDagHeight(tree.bytes)
  if (depth === 0) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
  const out = new Uint8Array(tree.bytes)
  let offset = 0
  const walkChildren = async (
    current: BlobTreeNode,
    expectedBytes: number,
    height: number,
  ): Promise<void> => {
    const capacity = CAS_BLOB_CHUNK_BYTES * CAS_BLOB_FANOUT ** (height - 1)
    const childCount = Math.ceil(expectedBytes / capacity)
    if (current.bytes !== expectedBytes || current.children.length !== childCount) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
    const nodes = await cas.getMany(current.children.map(c => c.hash), partition, { view: true })
    for (let index = 0; index < childCount; index++) {
      const child = current.children[index]!
      const size = Math.min(capacity, expectedBytes - index * capacity)
      if (child.bytes !== size) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
      const node = nodes[index] ?? null
      if (node === null) throw new CasMissingNodeError(child.hash, partition)
      if (height - 1 === 0) {
        if (node.links.length !== 0 || node.bytes.byteLength !== size) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
        out.set(node.bytes, offset)
        offset += size
      } else {
        await walkChildren(decodeCanonicalBlobBranch(node), size, height - 1)
      }
    }
  }
  await walkChildren(tree, tree.bytes, depth)
  return out
}

/** Stream chunks of a leaf or chunked chronolog-blob/v1 DAG from CAS. */
export async function* streamBlobDag(
  cas: ContentAddressedStore,
  rootHash: string,
  partition: CasPartition | 'any' = 'any',
): AsyncIterable<Uint8Array> {
  const root = await cas.get(rootHash, partition)
  if (root === null) throw new CasMissingNodeError(rootHash, partition)
  const tree = tryDecodeBlobTreeNode(root.bytes, root.links)
  if (tree === null) {
    if (root.bytes.byteLength > 0) yield root.bytes
    return
  }
  const stack: string[] = tree.children.map(c => c.hash).reverse()
  while (stack.length > 0) {
    const nextHash = stack.pop()!
    const node = await cas.get(nextHash, partition)
    if (node === null) throw new CasMissingNodeError(nextHash, partition)
    const sub = tryDecodeBlobTreeNode(node.bytes, node.links)
    if (sub === null) {
      if (node.bytes.byteLength > 0) yield node.bytes
    } else {
      for (let i = sub.children.length - 1; i >= 0; i--) stack.push(sub.children[i]!.hash)
    }
  }
}

export interface BlobDagLeaf { readonly hash: string; readonly bytes: number }
/** Interior structure of a chronolog-blob/v1 DAG: everything a peer needs to verify leaves one by one. */
export interface BlobDagIndex {
  readonly hash: string
  readonly bytes: number
  /** Interior tree-node payloads in breadth-first order (root first); empty for a single-leaf blob. */
  readonly nodes: readonly Uint8Array[]
  readonly leaves: readonly BlobDagLeaf[]
}

/** Read the interior nodes and ordered leaf list of a local blob DAG without touching leaf bytes. */
export async function blobDagIndex(
  cas: ContentAddressedStore,
  rootHash: string,
  partition: CasPartition | 'any' = 'any',
): Promise<BlobDagIndex | null> {
  const root = await cas.get(rootHash, partition)
  if (root === null) return null
  const tree = tryDecodeBlobTreeNode(root.bytes, root.links)
  if (tree === null) return { hash: rootHash, bytes: root.bytes.byteLength, nodes: [], leaves: [{ hash: rootHash, bytes: root.bytes.byteLength }] }
  const nodes: Uint8Array[] = [root.bytes], leaves: BlobDagLeaf[] = []
  let level: BlobTreeNode[] = [tree]
  for (let height = blobDagHeight(tree.bytes); height > 1; height--) {
    const next: BlobTreeNode[] = []
    for (const parent of level) {
      for (const child of parent.children) {
        const node = await cas.get(child.hash, partition)
        if (node === null) throw new CasMissingNodeError(child.hash, partition)
        const sub = tryDecodeBlobTreeNode(node.bytes, node.links)
        if (sub === null) throw new Error('CAS_BLOB_SHAPE_INVALID')
        nodes.push(node.bytes); next.push(sub)
      }
    }
    level = next
  }
  for (const parent of level) leaves.push(...parent.children)
  return { hash: rootHash, bytes: tree.bytes, nodes, leaves }
}

/** Number of tree levels above the leaves of the canonical chronolog-blob/v1 DAG for `bytes`. */
function blobDagHeight(bytes: number): number {
  let count = Math.ceil(bytes / CAS_BLOB_CHUNK_BYTES), height = 0
  while (count > 1) { count = Math.ceil(count / CAS_BLOB_FANOUT); height++ }
  return height
}

/**
 * Authenticate peer-supplied interior nodes against `rootHash` (each node hashed once) and return the
 * canonical leaf list, so each leaf can be verified by its own hash as it arrives. Rejects any shape
 * `putBlobDag` would not produce for `bytes`.
 */
export function verifyBlobDagIndex(
  rootHash: string,
  bytes: number,
  nodes: readonly Uint8Array[],
): { readonly leaves: readonly BlobDagLeaf[]; readonly interior: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly links: readonly string[] }[] } {
  if (!HEX32.test(rootHash) || !Number.isSafeInteger(bytes) || bytes < 0) throw new Error('CAS_BLOB_INDEX_INVALID')
  const leafCount = Math.ceil(bytes / CAS_BLOB_CHUNK_BYTES)
  if (leafCount <= 1) {
    if (nodes.length !== 0) throw new Error('CAS_BLOB_INDEX_INVALID')
    return { leaves: [{ hash: rootHash, bytes }], interior: [] }
  }
  const interior: { hash: string; bytes: Uint8Array; links: readonly string[] }[] = []
  let cursor = 0, level: { readonly hash: string; readonly bytes: number }[] = [{ hash: rootHash, bytes }]
  for (let height = blobDagHeight(bytes); height > 0; height--) {
    const next: { readonly hash: string; readonly bytes: number }[] = []
    for (const expected of level) {
      const raw = nodes[cursor++]
      if (raw === undefined) throw new Error('CAS_BLOB_INDEX_INVALID')
      const links = [...new Set(blobTreeChildren(raw).map(child => child.hash))].sort()
      const tree = tryDecodeBlobTreeNode(raw, links)
      if (tree === null || tree.bytes !== expected.bytes || computeCasHash(raw, links) !== expected.hash) throw new Error('CAS_BLOB_INDEX_INVALID')
      if (tree.children.reduce((sum, child) => sum + child.bytes, 0) !== tree.bytes || tree.children.length > CAS_BLOB_FANOUT) throw new Error('CAS_BLOB_INDEX_INVALID')
      interior.push({ hash: expected.hash, bytes: raw, links })
      next.push(...tree.children)
    }
    level = next
  }
  if (cursor !== nodes.length || level.length !== leafCount) throw new Error('CAS_BLOB_INDEX_INVALID')
  for (let index = 0; index < leafCount; index++) {
    const expected = index === leafCount - 1 ? bytes - index * CAS_BLOB_CHUNK_BYTES : CAS_BLOB_CHUNK_BYTES
    if (level[index]!.bytes !== expected) throw new Error('CAS_BLOB_INDEX_INVALID')
  }
  return { leaves: level, interior }
}

function blobTreeChildren(raw: Uint8Array): readonly { readonly hash: string }[] {
  try {
    const decoded = assertCanonicalCbor(raw, DEFAULT_DECODE_LIMITS)
    const children = decoded instanceof Map ? (decoded as ReadonlyMap<CborMapKey, CborValue>).get('children') : undefined
    if (!Array.isArray(children)) return []
    return children.map(item => ({ hash: Array.isArray(item) && typeof item[0] === 'string' ? item[0] : '' }))
  } catch { return [] }
}

/**
 * Synchronous full read of a leaf or chunked chronolog-blob/v1 (for QuickJS/WASM sync loading).
 * A child fault names its immediate parent for bounded sibling read-ahead on retry.
 */
export function readBlobDagSync(
  cas: ContentAddressedStore,
  rootHash: string,
  partition: CasPartition | 'any',
  onMissing: (hash: string, parent?: string) => never,
): Uint8Array {
  const root = cas.getSync(rootHash, partition)
  if (root === null) onMissing(rootHash)
  const tree = tryDecodeBlobTreeNode(root.bytes, root.links)
  if (tree === null) return root.bytes
  const out = new Uint8Array(tree.bytes)
  let offset = 0
  const stack = tree.children.map(c => ({ hash: c.hash, parent: rootHash })).reverse()
  while (stack.length > 0) {
    const { hash: h, parent } = stack.pop()!
    const node = cas.getSyncView !== undefined ? cas.getSyncView(h, partition) : cas.getSync(h, partition)
    if (node === null) onMissing(h, parent)
    const sub = tryDecodeBlobTreeNode(node.bytes, node.links)
    if (sub === null) {
      if (offset + node.bytes.byteLength > out.byteLength) throw new CasContentInvalidError('CAS_BLOB_SIZE_MISMATCH')
      out.set(node.bytes, offset)
      offset += node.bytes.byteLength
    } else {
      for (let i = sub.children.length - 1; i >= 0; i--) stack.push({ hash: sub.children[i]!.hash, parent: h })
    }
  }
  if (offset !== out.byteLength) throw new CasContentInvalidError('CAS_BLOB_INCOMPLETE')
  return out
}

// ---------------------------------------------------------------------------
// chronolog-enc-blob/v1 — Epoch-encrypted chunked Merkle-DAG blob manifest
// ---------------------------------------------------------------------------

export function encodeEncBlobManifest(manifest: CasEncryptedBlobManifest): {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
} {
  if (manifest.format !== 'chronolog-enc-blob/v1') throw new Error('ENC_BLOB_FORMAT_INVALID')
  if (!HEX32.test(manifest.applicationId)) throw new Error('ENC_BLOB_APP_ID_INVALID')
  if (!HEX32.test(manifest.epoch)) throw new Error('ENC_BLOB_EPOCH_INVALID')
  if (!Number.isSafeInteger(manifest.bytes) || manifest.bytes < 0) throw new Error('ENC_BLOB_BYTES_INVALID')
  if (typeof manifest.mediaType !== 'string' || manifest.mediaType.length === 0 || manifest.mediaType.length > 256) {
    throw new Error('ENC_BLOB_MEDIA_TYPE_INVALID')
  }
  const chunkEntries: CborValue[] = []
  const linkSet = new Set<string>()
  for (const chunk of manifest.chunks) {
    if (!HEX32.test(chunk.hash) || !Number.isSafeInteger(chunk.bytes) || chunk.bytes <= 0 || !Number.isSafeInteger(chunk.plainBytes) || chunk.plainBytes <= 0) {
      throw new Error('ENC_BLOB_CHUNK_INVALID')
    }
    chunkEntries.push([chunk.hash, BigInt(chunk.bytes), BigInt(chunk.plainBytes)])
    linkSet.add(chunk.hash)
  }
  const map = new Map<CborMapKey, CborValue>([
    ['applicationId', manifest.applicationId],
    ['bytes', BigInt(manifest.bytes)],
    ['chunks', chunkEntries],
    ['epoch', manifest.epoch],
    ['format', 'chronolog-enc-blob/v1'],
    ['mediaType', manifest.mediaType],
  ])
  if (manifest.releaseKey !== undefined) {
    if (!HEX32.test(manifest.releaseKey)) throw new Error('ENC_BLOB_RELEASE_KEY_INVALID')
    map.set('releaseKey', manifest.releaseKey)
  }
  if (manifest.stageId !== undefined) map.set('stageId', manifest.stageId)
  if (manifest.group !== undefined) {
    if (!HEX32.test(manifest.group)) throw new Error('ENC_BLOB_GROUP_INVALID')
    map.set('group', manifest.group)
  }
  return { bytes: encodeCanonicalCbor(map), links: [...linkSet].sort() }
}

export function decodeEncBlobManifest(rawBytes: Uint8Array): CasEncryptedBlobManifest {
  const decoded = assertCanonicalCbor(rawBytes, DEFAULT_DECODE_LIMITS)
  if (!(decoded instanceof Map)) throw new Error('ENC_BLOB_MANIFEST_INVALID')
  const map = decoded as ReadonlyMap<CborMapKey, CborValue>
  if (map.get('format') !== 'chronolog-enc-blob/v1') {
    throw new Error('ENC_BLOB_MANIFEST_INVALID')
  }
  const applicationId = map.get('applicationId')
  const epoch = map.get('epoch')
  const bytes = map.get('bytes')
  const mediaType = map.get('mediaType')
  const stageId = map.get('stageId')
  const group = map.get('group')
  const releaseKey = map.get('releaseKey')
  if (releaseKey !== undefined && (typeof releaseKey !== 'string' || !HEX32.test(releaseKey))) throw new Error('ENC_BLOB_RELEASE_KEY_INVALID')
  const rawChunks = map.get('chunks')
  if (
    typeof applicationId !== 'string' || !HEX32.test(applicationId) ||
    typeof epoch !== 'string' || !HEX32.test(epoch) ||
    typeof bytes !== 'bigint' || bytes < 0n ||
    typeof mediaType !== 'string' || mediaType.length === 0 ||
    (group !== undefined && (typeof group !== 'string' || !HEX32.test(group))) ||
    !Array.isArray(rawChunks)
  ) {
    throw new Error('ENC_BLOB_MANIFEST_INVALID')
  }
  const chunks: CasEncryptedBlobChunkRef[] = rawChunks.map(item => {
    if (!Array.isArray(item) || item.length !== 3 || typeof item[0] !== 'string' || typeof item[1] !== 'bigint' || typeof item[2] !== 'bigint') {
      throw new Error('ENC_BLOB_CHUNK_INVALID')
    }
    if (!HEX32.test(item[0]) || item[1] <= 0n || item[2] <= 0n) throw new Error('ENC_BLOB_CHUNK_INVALID')
    return { hash: item[0], bytes: Number(item[1]), plainBytes: Number(item[2]) }
  })
  return {
    format: 'chronolog-enc-blob/v1',
    applicationId,
    epoch,
    bytes: Number(bytes),
    mediaType,
    ...(typeof releaseKey === 'string' ? { releaseKey } : {}),
    ...(typeof stageId === 'string' ? { stageId } : {}),
    ...(typeof group === 'string' ? { group } : {}),
    chunks,
  }
}

// ---------------------------------------------------------------------------
// chronolog-pkg/v1 — Executable Package Merkle-DAG
// ---------------------------------------------------------------------------

function normalizeToolSchema(input: unknown): ChronologToolSchema {
  let remaining = JSON_VALUE_LIMITS.maxNodes
  function visit(value: unknown, depth: number): ChronologToolSchema {
    if (--remaining < 0 || depth > JSON_VALUE_LIMITS.maxDepth) throw new Error('PKG_TOOL_SCHEMA_LIMIT')
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
    if (typeof value === 'number' && Number.isFinite(value)) return Object.is(value, -0) ? 0 : value
    if (Array.isArray(value)) return Array.from(value, item => visit(item, depth + 1))
    if (typeof value !== 'object' || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
      throw new Error('PKG_TOOL_SCHEMA_INVALID')
    }
    const entries = Object.entries(value)
    // A singleton string $f is reserved by the CAS JSON/CBOR codec for fractional values.
    if (entries.length === 1 && entries[0]![0] === '$f' && typeof entries[0]![1] === 'string') {
      throw new Error('PKG_TOOL_SCHEMA_RESERVED_FLOAT')
    }
    return Object.fromEntries(entries.map(([k, v]) => [k, visit(v, depth + 1)]))
  }
  return visit(input, 0)
}

export function assertValidPackageNode(pkg: ChronologPackageNode): ChronologPackageNode {
  if (pkg.format !== 'chronolog-pkg/v1') throw new Error('PKG_FORMAT_INVALID')
  if (pkg.runtime !== 'esm-quickjs' && pkg.runtime !== 'wasm-pure' && pkg.runtime !== 'hybrid' && pkg.runtime !== 'wasi-proc-v3') {
    throw new Error(`PKG_RUNTIME_INVALID:${String(pkg.runtime)}`)
  }
  if (pkg.name !== undefined && (typeof pkg.name !== 'string' || pkg.name.length === 0 || pkg.name.length > 256)) {
    throw new Error('PKG_NAME_INVALID')
  }
  if (pkg.version !== undefined && (typeof pkg.version !== 'string' || pkg.version.length === 0 || pkg.version.length > 128)) {
    throw new Error('PKG_VERSION_INVALID')
  }
  const files: Record<string, string> = {}
  for (const [rawPath, ref] of Object.entries(pkg.files).sort(compareEntryKeys)) {
    const path = normalizePosixPath(rawPath)
    setOwn(files, path, casRef(parseCasRef(ref)))
  }
  if (Object.keys(files).length === 0) throw new Error('PKG_FILES_EMPTY')

  const exportsMap: Record<string, string> = {}
  for (const [subpath, target] of Object.entries(pkg.exports).sort(compareEntryKeys)) {
    if (subpath !== '.' && !subpath.startsWith('./')) throw new Error(`PKG_EXPORT_SUBPATH_INVALID:${subpath}`)
    const normTarget = normalizePosixPath(target)
    if (!Object.hasOwn(files, normTarget)) throw new Error(`PKG_EXPORT_MISSING_FILE:${subpath}:${normTarget}`)
    exportsMap[subpath] = normTarget
  }
  if (pkg.runtime !== 'wasm-pure' && pkg.runtime !== 'wasi-proc-v3' && Object.keys(exportsMap).length === 0) {
    throw new Error('PKG_EXPORTS_EMPTY')
  }

  const dependencies: Record<string, string> = {}
  for (const [spec, ref] of Object.entries(pkg.dependencies).sort(compareEntryKeys)) {
    if (typeof spec !== 'string' || spec.length === 0 || spec.length > 256 || spec.startsWith('.') || spec.startsWith('/')) {
      throw new Error(`PKG_DEPENDENCY_SPEC_INVALID:${spec}`)
    }
    setOwn(dependencies, spec, casRef(parseCasRef(ref)))
  }

  const builtinsSet = new Set<ChronologBuiltinName>()
  for (const b of pkg.builtins) {
    if (!ALLOWED_BUILTINS.has(b)) throw new Error(`PKG_BUILTIN_INVALID:${String(b)}`)
    builtinsSet.add(b)
  }
  const builtins = [...builtinsSet].sort()

  let wasm: { readonly entry: string; readonly abi: ChronologWasmAbi } | undefined
  if (pkg.wasm !== undefined) {
    const entry = normalizePosixPath(pkg.wasm.entry)
    if (!Object.hasOwn(files, entry)) throw new Error(`PKG_WASM_ENTRY_MISSING:${entry}`)
    if (pkg.wasm.abi !== 'chronolog-wasm/v1' && pkg.wasm.abi !== 'wasi-proc-v3') throw new Error(`PKG_WASM_ABI_INVALID:${String(pkg.wasm.abi)}`)
    wasm = { entry, abi: pkg.wasm.abi }
  } else if (pkg.runtime === 'wasm-pure') {
    throw new Error('PKG_WASM_ENTRY_REQUIRED')
  }

  let tool: ChronologPackageToolMeta | undefined
  if (pkg.tool !== undefined) {
    const raw = pkg.tool
    let bin: Record<string, string> | undefined
    if (raw.bin !== undefined) {
      bin = {}
      for (const [cmdName, relPath] of Object.entries(raw.bin).sort(compareEntryKeys)) {
        if (!/^[A-Za-z0-9._+-]{1,64}$/u.test(cmdName)) throw new Error(`PKG_TOOL_BIN_INVALID:${cmdName}`)
        const normTarget = normalizePosixPath(relPath)
        if (!Object.hasOwn(files, normTarget)) throw new Error(`PKG_TOOL_BIN_MISSING_FILE:${cmdName}:${normTarget}`)
        setOwn(bin, cmdName, normTarget)
      }
    }
    let libRoot: string | undefined
    if (raw.libRoot !== undefined) {
      libRoot = casRef(parseCasRef(raw.libRoot))
    }
    let env: Record<string, string> | undefined
    if (raw.env !== undefined) {
      env = {}
      for (const [k, v] of Object.entries(raw.env).sort(compareEntryKeys)) {
        if (k.length === 0 || k.length > 128 || typeof v !== 'string' || v.length > 4096) throw new Error(`PKG_TOOL_ENV_INVALID:${k}`)
        setOwn(env, k, v)
      }
    }
    let description: string | undefined
    if (raw.description !== undefined) {
      if (typeof raw.description !== 'string' || raw.description.length > 512) throw new Error('PKG_TOOL_DESCRIPTION_INVALID')
      description = raw.description
    }
    const limits = raw.limits === undefined ? undefined : normalizeProgramLimits(raw.limits)
    let continuation: Record<string, string> | undefined
    if (raw.continuation !== undefined) {
      continuation = {}
      for (const [cmdName, ref] of Object.entries(raw.continuation).sort(compareEntryKeys)) {
        if (bin === undefined || !Object.hasOwn(bin, cmdName)) throw new Error(`PKG_TOOL_CONTINUATION_INVALID:${cmdName}`)
        setOwn(continuation, cmdName, casRef(parseCasRef(ref)))
      }
    }
    let builds: Record<string, string> | undefined
    if (raw.builds !== undefined) {
      builds = {}
      for (const [key, ref] of Object.entries(raw.builds).sort(compareEntryKeys)) {
        if (!/^[0-9a-f]{64}$/u.test(key)) throw new Error(`PKG_TOOL_BUILD_KEY_INVALID:${key}`)
        builds[key] = casRef(parseCasRef(ref))
      }
    }
    tool = {
      ...(raw.schema === undefined ? {} : { schema: normalizeToolSchema(raw.schema) }),
      ...(bin !== undefined ? { bin } : {}),
      ...(libRoot !== undefined ? { libRoot } : {}),
      ...(env !== undefined ? { env } : {}),
      ...(description !== undefined ? { description } : {}),
      ...(limits !== undefined ? { limits } : {}),
      ...(continuation !== undefined ? { continuation } : {}),
      ...(builds !== undefined ? { builds } : {}),
    }
  }

  return {
    format: 'chronolog-pkg/v1',
    ...(pkg.name === undefined ? {} : { name: pkg.name }),
    ...(pkg.version === undefined ? {} : { version: pkg.version }),
    runtime: pkg.runtime,
    files,
    exports: exportsMap,
    dependencies,
    builtins,
    ...(wasm === undefined ? {} : { wasm }),
    ...(tool === undefined ? {} : { tool }),
  }
}

export function encodePackageNode(pkg: ChronologPackageNode): {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
} {
  const clean = assertValidPackageNode(pkg)
  const linkSet = new Set<string>()
  const filesMap = new Map<CborMapKey, CborValue>()
  for (const [p, ref] of Object.entries(clean.files)) {
    filesMap.set(p, ref)
    linkSet.add(parseCasRef(ref))
  }
  const exportsMap = new Map<CborMapKey, CborValue>()
  for (const [k, v] of Object.entries(clean.exports)) exportsMap.set(k, v)
  const depsMap = new Map<CborMapKey, CborValue>()
  for (const [k, ref] of Object.entries(clean.dependencies)) {
    depsMap.set(k, ref)
    linkSet.add(parseCasRef(ref))
  }
  const map = new Map<CborMapKey, CborValue>([
    ['builtins', [...clean.builtins]],
    ['dependencies', depsMap],
    ['exports', exportsMap],
    ['files', filesMap],
    ['format', 'chronolog-pkg/v1'],
    ['runtime', clean.runtime],
  ])
  if (clean.name !== undefined) map.set('name', clean.name)
  if (clean.version !== undefined) map.set('version', clean.version)
  if (clean.wasm !== undefined) {
    map.set('wasm', new Map<CborMapKey, CborValue>([
      ['abi', clean.wasm.abi],
      ['entry', clean.wasm.entry],
    ]))
  }
  if (clean.tool !== undefined) {
    const toolMap = new Map<CborMapKey, CborValue>()
    if (clean.tool.bin !== undefined) {
      const binMap = new Map<CborMapKey, CborValue>()
      for (const [k, v] of Object.entries(clean.tool.bin)) binMap.set(k, v)
      toolMap.set('bin', binMap)
    }
    if (clean.tool.schema !== undefined) toolMap.set('schema', unknownToCbor(clean.tool.schema))
    if (clean.tool.description !== undefined) toolMap.set('description', clean.tool.description)
    if (clean.tool.env !== undefined) {
      const envMap = new Map<CborMapKey, CborValue>()
      for (const [k, v] of Object.entries(clean.tool.env)) envMap.set(k, v)
      toolMap.set('env', envMap)
    }
    if (clean.tool.libRoot !== undefined) {
      toolMap.set('libRoot', clean.tool.libRoot)
      linkSet.add(parseCasRef(clean.tool.libRoot))
    }
    if (clean.tool.limits !== undefined) {
      const limitsMap = new Map<CborMapKey, CborValue>()
      if (clean.tool.limits.maxFuel !== undefined) limitsMap.set('maxFuel', BigInt(clean.tool.limits.maxFuel))
      if (clean.tool.limits.maxMemoryBytes !== undefined) limitsMap.set('maxMemoryBytes', BigInt(clean.tool.limits.maxMemoryBytes))
      toolMap.set('limits', limitsMap)
    }
    if (clean.tool.continuation !== undefined) {
      const builds = new Map<CborMapKey, CborValue>()
      for (const [k, v] of Object.entries(clean.tool.continuation)) {
        builds.set(k, v)
        linkSet.add(parseCasRef(v))
      }
      toolMap.set('continuation', builds)
    }
    if (clean.tool.builds !== undefined) {
      // Lazy refs: not links (see `ChronologPackageToolMeta.builds`).
      const pinned = new Map<CborMapKey, CborValue>()
      for (const [k, v] of Object.entries(clean.tool.builds)) pinned.set(k, v)
      toolMap.set('builds', pinned)
    }
    map.set('tool', toolMap)
  }
  return { bytes: encodeCanonicalCbor(map), links: [...linkSet].sort() }
}

/** Encoded limits as numbers; `assertValidPackageNode` then checks them. */
function limitsRecord(m: ReadonlyMap<CborMapKey, CborValue>): Record<string, number> {
  const out: Record<string, number> = {}
  for (const [k, v] of m) {
    if (typeof k !== 'string' || typeof v !== 'bigint' || v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('PKG_TOOL_LIMITS_INVALID')
    setOwn(out, k, Number(v))
  }
  return out
}

/** With `links`, a package node names nothing they leave out. */
export function tryDecodePackageNode(rawBytes: Uint8Array, links?: readonly string[]): ChronologPackageNode | null {
  // Fast reject plain JS source text (CBOR maps have major type 5 => 0xa0..0xbf)
  if (rawBytes.byteLength === 0 || (rawBytes[0]! & 0xe0) !== 0xa0) return null
  try {
    const decoded = assertCanonicalCbor(rawBytes, DEFAULT_DECODE_LIMITS)
    if (!(decoded instanceof Map)) return null
    const map = decoded as ReadonlyMap<CborMapKey, CborValue>
    if (map.get('format') !== 'chronolog-pkg/v1') return null
    const runtime = map.get('runtime')
    const rawFiles = map.get('files')
    const rawExports = map.get('exports')
    const rawDeps = map.get('dependencies')
    const rawBuiltins = map.get('builtins')
    if (
      typeof runtime !== 'string' ||
      !(rawFiles instanceof Map) ||
      !(rawExports instanceof Map) ||
      !(rawDeps instanceof Map) ||
      !Array.isArray(rawBuiltins)
    ) {
      return null
    }
    const toStringRecord = (m: ReadonlyMap<CborMapKey, CborValue>): Record<string, string> => {
      const out: Record<string, string> = {}
      for (const [k, v] of m) {
        if (typeof k !== 'string' || typeof v !== 'string') throw new Error('PKG_MAP_INVALID')
        setOwn(out, k, v)
      }
      return out
    }
    const builtins = rawBuiltins.map(item => {
      if (typeof item !== 'string') throw new Error('PKG_BUILTIN_INVALID')
      return item as ChronologBuiltinName
    })
    const name = map.get('name')
    const version = map.get('version')
    const rawWasm = map.get('wasm')
    let wasm: { readonly entry: string; readonly abi: ChronologWasmAbi } | undefined
    if (rawWasm !== undefined) {
      if (!(rawWasm instanceof Map)) return null
      const wasmMap = rawWasm as ReadonlyMap<CborMapKey, CborValue>
      const entry = wasmMap.get('entry')
      const abi = wasmMap.get('abi')
      if (typeof entry !== 'string' || (abi !== 'chronolog-wasm/v1' && abi !== 'wasi-proc-v3')) return null
      wasm = { entry, abi }
    }
    const rawTool = map.get('tool')
    let tool: ChronologPackageToolMeta | undefined
    if (rawTool !== undefined) {
      if (!(rawTool instanceof Map)) return null
      const toolMap = rawTool as ReadonlyMap<CborMapKey, CborValue>
      const rawBin = toolMap.get('bin')
      const rawLibRoot = toolMap.get('libRoot')
      const rawEnv = toolMap.get('env')
      const rawDesc = toolMap.get('description')
      const rawSchema = toolMap.get('schema')
      const rawLimits = toolMap.get('limits')
      const rawBuilds = toolMap.get('continuation')
      const rawPinned = toolMap.get('builds')
      if (rawBuilds !== undefined && !(rawBuilds instanceof Map)) return null
      if (rawBin !== undefined && !(rawBin instanceof Map)) return null
      if (rawLimits !== undefined && !(rawLimits instanceof Map)) return null
      if (rawLibRoot !== undefined && typeof rawLibRoot !== 'string') return null
      if (rawEnv !== undefined && !(rawEnv instanceof Map)) return null
      if (rawDesc !== undefined && typeof rawDesc !== 'string') return null
      tool = {
        ...(rawSchema === undefined ? {} : { schema: cborToUnknown(rawSchema) as ChronologToolSchema }),
        ...(rawBin instanceof Map ? { bin: toStringRecord(rawBin as ReadonlyMap<CborMapKey, CborValue>) } : {}),
        ...(typeof rawLibRoot === 'string' ? { libRoot: rawLibRoot } : {}),
        ...(rawEnv instanceof Map ? { env: toStringRecord(rawEnv as ReadonlyMap<CborMapKey, CborValue>) } : {}),
        ...(typeof rawDesc === 'string' ? { description: rawDesc } : {}),
        ...(rawLimits instanceof Map ? { limits: limitsRecord(rawLimits as ReadonlyMap<CborMapKey, CborValue>) } : {}),
        ...(rawBuilds instanceof Map ? { continuation: toStringRecord(rawBuilds as ReadonlyMap<CborMapKey, CborValue>) } : {}),
        ...(rawPinned instanceof Map ? { builds: toStringRecord(rawPinned as ReadonlyMap<CborMapKey, CborValue>) } : {}),
      }
    }
    const pkg = assertValidPackageNode({
      format: 'chronolog-pkg/v1',
      ...(typeof name === 'string' ? { name } : {}),
      ...(typeof version === 'string' ? { version } : {}),
      runtime: runtime as ChronologPackageRuntime,
      files: toStringRecord(rawFiles as ReadonlyMap<CborMapKey, CborValue>),
      exports: toStringRecord(rawExports as ReadonlyMap<CborMapKey, CborValue>),
      dependencies: toStringRecord(rawDeps as ReadonlyMap<CborMapKey, CborValue>),
      builtins,
      ...(wasm === undefined ? {} : { wasm }),
      ...(tool === undefined ? {} : { tool }),
    })
    const named = [...Object.values(pkg.files), ...Object.values(pkg.dependencies), ...Object.values(pkg.tool?.continuation ?? {}), ...(pkg.tool?.libRoot === undefined ? [] : [pkg.tool.libRoot])]
    return links === undefined || allLinked(named, links) ? pkg : null
  } catch {
    return null
  }
}

function allLinked(refs: readonly string[], links: readonly string[]): boolean {
  const linked = new Set(links)
  return refs.every(ref => linked.has(parseCasRef(ref)))
}

export function decodePackageNode(rawBytes: Uint8Array, links?: readonly string[]): ChronologPackageNode {
  const pkg = tryDecodePackageNode(rawBytes, links)
  if (pkg === null) throw new Error('PKG_NODE_INVALID')
  return pkg
}

export interface PutPackageInput {
  readonly name?: string
  readonly version?: string
  readonly runtime?: ChronologPackageRuntime
  /** POSIX path -> raw UTF-8 string or Uint8Array bytes */
  readonly files?: Readonly<Record<string, string | Uint8Array>>
  /** Optional pre-stored POSIX path -> `cas:sha256-...` file refs (avoids re-chunking large binaries). */
  readonly fileRefs?: Readonly<Record<string, string>>
  readonly exports?: Readonly<Record<string, string>>
  readonly dependencies?: Readonly<Record<string, string>>
  readonly builtins?: readonly ChronologBuiltinName[]
  readonly wasm?: { readonly entry: string; readonly abi: ChronologWasmAbi }
  readonly tool?: ChronologPackageToolMeta
}

/** Store all package files (as chronolog-blob/v1) and its chronolog-pkg/v1 manifest into CAS. */
export async function putPackageDag(
  cas: ContentAddressedStore,
  input: PutPackageInput,
  partition: CasPartition = 'public',
): Promise<{ readonly hash: string; readonly ref: string; readonly manifest: ChronologPackageNode }> {
  const fileRefs: Record<string, string> = {}
  const enc = new TextEncoder()
  for (const [rawPath, ref] of Object.entries(input.fileRefs ?? {}).sort(compareEntryKeys)) {
    setOwn(fileRefs, normalizePosixPath(rawPath), casRef(parseCasRef(ref)))
  }
  for (const [rawPath, content] of Object.entries(input.files ?? {}).sort(compareEntryKeys)) {
    const path = normalizePosixPath(rawPath)
    const bytes = typeof content === 'string' ? enc.encode(content) : content
    const stored = await putBlobDag(cas, bytes, partition)
    setOwn(fileRefs, path, casRef(stored.hash))
  }
  const runtime = input.runtime ?? (input.wasm !== undefined && Object.keys(fileRefs).length === 1 ? 'wasm-pure' : 'esm-quickjs')
  const firstFile = Object.keys(fileRefs).sort()[0]
  const exportsMap = input.exports ?? (runtime === 'wasm-pure' || runtime === 'wasi-proc-v3' ? {} : (firstFile === undefined ? {} : { '.': firstFile }))
  const manifest = assertValidPackageNode({
    format: 'chronolog-pkg/v1',
    ...(input.name === undefined ? {} : { name: input.name }),
    ...(input.version === undefined ? {} : { version: input.version }),
    runtime,
    files: fileRefs,
    exports: exportsMap,
    dependencies: input.dependencies ?? {},
    builtins: input.builtins ?? [],
    ...(input.wasm === undefined ? {} : { wasm: input.wasm }),
    ...(input.tool === undefined ? {} : { tool: input.tool }),
  })
  const encoded = encodePackageNode(manifest)
  const hash = await cas.put(encoded.bytes, encoded.links, partition)
  return { hash, ref: casRef(hash), manifest }
}

// ---------------------------------------------------------------------------
// chronolog-tree/v1 — Canonical sorted source/directory tree in CAS
// ---------------------------------------------------------------------------

export function encodeTreeNode(tree: ChronologTreeNode): {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
} {
  if (tree.format !== 'chronolog-tree/v1') throw new Error('TREE_FORMAT_INVALID')
  const entriesMap = new Map<CborMapKey, CborValue>()
  const linkSet = new Set<string>()
  for (const [rawPath, ref] of Object.entries(tree.entries).sort(compareEntryKeys)) {
    const path = normalizePosixPath(rawPath)
    const hash = parseCasRef(ref)
    entriesMap.set(path, casRef(hash))
    linkSet.add(hash)
  }
  const map = new Map<CborMapKey, CborValue>([
    ['entries', entriesMap],
    ['format', 'chronolog-tree/v1'],
  ])
  return { bytes: encodeCanonicalCbor(map), links: [...linkSet].sort() }
}

/** With `links`, a tree node names nothing they leave out. One that is none is a `CasContentInvalidError`. */
export function decodeTreeNode(rawBytes: Uint8Array, links?: readonly string[]): ChronologTreeNode {
  let tree: ChronologTreeNode
  try { tree = parseTreeNode(rawBytes) } catch (error) { throw new CasContentInvalidError(error instanceof Error ? error.message : 'TREE_NODE_INVALID', { cause: error }) }
  if (links !== undefined && !allLinked(Object.values(tree.entries), links)) throw new CasContentInvalidError('TREE_LINKS_INVALID')
  return tree
}

function parseTreeNode(rawBytes: Uint8Array): ChronologTreeNode {
  const decoded = assertCanonicalCbor(rawBytes, DEFAULT_DECODE_LIMITS)
  if (!(decoded instanceof Map)) throw new Error('TREE_NODE_INVALID')
  const map = decoded as ReadonlyMap<CborMapKey, CborValue>
  if (map.get('format') !== 'chronolog-tree/v1') {
    throw new Error('TREE_NODE_INVALID')
  }
  const rawEntries = map.get('entries')
  if (!(rawEntries instanceof Map)) throw new Error('TREE_NODE_INVALID')
  const entries = Object.fromEntries([...rawEntries as ReadonlyMap<CborMapKey, CborValue>].map(([k, v]) => {
    if (typeof k !== 'string' || typeof v !== 'string') throw new Error('TREE_ENTRY_INVALID')
    return [normalizePosixPath(k), casRef(parseCasRef(v))]
  }))
  return { format: 'chronolog-tree/v1', entries }
}

export async function putTreeDag(
  cas: ContentAddressedStore,
  files: Readonly<Record<string, string | Uint8Array>>,
  partition: CasPartition = 'public',
): Promise<{ readonly hash: string; readonly ref: string; readonly tree: ChronologTreeNode }> {
  const entries: Array<readonly [string, string]> = []
  const enc = new TextEncoder()
  for (const [rawPath, content] of Object.entries(files).sort(compareEntryKeys)) {
    const path = normalizePosixPath(rawPath)
    const bytes = typeof content === 'string' ? enc.encode(content) : content
    const stored = await putBlobDag(cas, bytes, partition)
    entries.push([path, casRef(stored.hash)])
  }
  const tree: ChronologTreeNode = { format: 'chronolog-tree/v1', entries: Object.fromEntries(entries) }
  const encoded = encodeTreeNode(tree)
  const hash = await cas.put(encoded.bytes, encoded.links, partition)
  return { hash, ref: casRef(hash), tree }
}

// ---------------------------------------------------------------------------
// chronolog-drv/v2 — Content-Addressed Derivation
// ---------------------------------------------------------------------------

export function assertValidDerivationNode(drv: ChronologDerivationNode): ChronologDerivationNode {
  // Inputs are a set: validate (and keep) them in canonical name order.
  const rawInputs: readonly DerivationInput[] = drv.inputs
  const inputs = rawInputs instanceof Array ? [...rawInputs].sort((a, b) => a?.name < b?.name ? -1 : a?.name > b?.name ? 1 : 0) : rawInputs
  const error = derivationNodeShapeError({ ...drv, inputs })
  if (error !== null) throw new Error(error)
  return {
    format: 'chronolog-drv/v2',
    profile: drv.profile,
    fn: drv.fn,
    inputs: inputs.map(input => isSaltedDerivationInput(input)
      ? { name: input.name, salted: input.salted, sealed: input.sealed, group: input.group, epoch: input.epoch }
      : { name: input.name, ref: input.ref }),
    params: drv.params,
    limits: {
      maxMemoryBytes: drv.limits.maxMemoryBytes,
      maxFuel: drv.limits.maxFuel,
    },
    verifiable: drv.verifiable,
  }
}

/**
 * Canonical CBOR. `chronolog/publications` decodes it in consensus
 * (`std/programs/shared/drv-node.mjs`) and validate it with the same `derivationNodeShapeError`.
 */
export function encodeDerivationNode(drv: ChronologDerivationNode): {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
} {
  const clean = assertValidDerivationNode(drv)
  const linkSet = new Set<string>([parseCasRef(clean.fn)])
  const inputs: CborValue[] = clean.inputs.map(input => {
    if (isSaltedDerivationInput(input)) {
      return new Map<CborMapKey, CborValue>([
        ['epoch', input.epoch], ['group', input.group], ['name', input.name], ['salted', input.salted], ['sealed', input.sealed],
      ])
    }
    linkSet.add(parseCasRef(input.ref))
    return new Map<CborMapKey, CborValue>([['name', input.name], ['ref', input.ref]])
  })
  const map = new Map<CborMapKey, CborValue>([
    ['fn', clean.fn],
    ['format', 'chronolog-drv/v2'],
    ['inputs', inputs],
    ['limits', new Map<CborMapKey, CborValue>([
      ['maxFuel', BigInt(clean.limits.maxFuel)],
      ['maxMemoryBytes', BigInt(clean.limits.maxMemoryBytes)],
    ])],
    ['params', unknownToCbor(clean.params)],
    ['profile', clean.profile],
    ['verifiable', clean.verifiable],
  ])
  return { bytes: encodeCanonicalCbor(map), links: [...linkSet].sort() }
}

/** Decode canonical metadata; when supplied, verify its exact explicit dependency links too. */
export function decodeDerivationNode(rawBytes: Uint8Array, links?: readonly string[]): ChronologDerivationNode {
  const decoded = assertCanonicalCbor(rawBytes, DEFAULT_DECODE_LIMITS)
  if (!(decoded instanceof Map)) throw new Error('DRV_NODE_INVALID')
  const map = decoded as ReadonlyMap<CborMapKey, CborValue>
  if (map.get('format') !== 'chronolog-drv/v2' || map.size !== 7) {
    throw new Error('DRV_NODE_INVALID')
  }
  const profile = map.get('profile')
  const fn = map.get('fn')
  const rawInputs = map.get('inputs')
  const rawParams = map.get('params')
  const rawLimits = map.get('limits')
  const verifiable = map.get('verifiable')
  if (
    typeof profile !== 'string' ||
    typeof fn !== 'string' ||
    !Array.isArray(rawInputs) ||
    !(rawParams instanceof Map) ||
    !(rawLimits instanceof Map) ||
    typeof verifiable !== 'boolean'
  ) {
    throw new Error('DRV_NODE_INVALID')
  }
  const inputs: DerivationInput[] = rawInputs.map(raw => {
    if (!(raw instanceof Map)) throw new Error('DRV_INPUT_INVALID')
    const m = raw as ReadonlyMap<CborMapKey, CborValue>
    const name = m.get('name')
    if (typeof name !== 'string') throw new Error('DRV_INPUT_INVALID')
    if (m.has('salted')) {
      const salted = m.get('salted'), sealed = m.get('sealed'), group = m.get('group'), epoch = m.get('epoch')
      if (m.size !== 5 || typeof salted !== 'string' || typeof sealed !== 'string' || typeof group !== 'string' || typeof epoch !== 'string') throw new Error('DRV_INPUT_INVALID')
      return { name, salted, sealed, group, epoch }
    }
    const ref = m.get('ref')
    if (m.size !== 2 || typeof ref !== 'string') throw new Error('DRV_INPUT_INVALID')
    return { name, ref }
  })
  const params = cborToUnknown(rawParams) as Record<string, unknown>
  const limitsMap = rawLimits as ReadonlyMap<CborMapKey, CborValue>
  const maxMemoryBytes = limitsMap.get('maxMemoryBytes')
  const maxFuel = limitsMap.get('maxFuel')
  if (typeof maxMemoryBytes !== 'bigint' || typeof maxFuel !== 'bigint') {
    throw new Error('DRV_LIMITS_INVALID')
  }
  const node = assertValidDerivationNode({
    format: 'chronolog-drv/v2',
    profile: profile as DerivationProfile,
    fn,
    inputs,
    params,
    limits: {
      maxMemoryBytes: Number(maxMemoryBytes),
      maxFuel: Number(maxFuel),
    },
    verifiable,
  })
  const encoded = encodeDerivationNode(node)
  if (!equalBytes(encoded.bytes, rawBytes)) throw new Error('DRV_NODE_NONCANONICAL')
  if (links !== undefined && (links.length !== encoded.links.length || links.some((link, index) => link !== encoded.links[index]))) {
    throw new Error('DRV_NODE_LINKS_INVALID')
  }
  return node
}

/**
 * Store a derivation node. A node stored in the public partition must not reveal private
 * inputs: an input this store holds only privately must be salted (`DRV_PRIVATE_INPUT_UNSALTED`).
 */
export async function putDerivationNode(
  cas: ContentAddressedStore,
  drv: ChronologDerivationNode,
  partition: CasPartition = 'public',
): Promise<{ readonly hash: string; readonly ref: string; readonly derivation: ChronologDerivationNode }> {
  const clean = assertValidDerivationNode(drv)
  if (partition === 'public') {
    for (const input of clean.inputs) {
      if (isSaltedDerivationInput(input)) continue
      const hash = parseCasRef(input.ref)
      if (!cas.hasSync(hash, 'public') && cas.hasSync(hash, 'any')) throw new Error(`DRV_PRIVATE_INPUT_UNSALTED:${input.name}`)
    }
  }
  const encoded = encodeDerivationNode(clean)
  const hash = await cas.put(encoded.bytes, encoded.links, partition)
  return { hash, ref: casRef(hash), derivation: clean }
}
