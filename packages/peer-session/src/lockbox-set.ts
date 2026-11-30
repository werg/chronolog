/**
 * Lockbox sets (`chronolog-lockbox-set/v1`): the flat lockboxes of one key-group epoch in public
 * CAS instead of inline in the rotation op, so a rotation over N recipients stays O(1) in op
 * bytes (well under `MAX_CONTROL_OP_BYTES`) whatever N. The op names the root by `boxesRef`;
 * `chronolog/groups` reads and validates every box exactly as inline ones and records the
 * recipients as the epoch's `activeMembers`. A reader finds its box by reading the root and the
 * one bucket node of its public key's first byte. Confidentiality is unchanged: the same HPKE
 * boxes to the same recipients, only stored elsewhere.
 *
 *   root   = { format: 'chronolog-lockbox-set/v1', epoch, buckets: { [pk.slice(0, 2)]: 'cas:sha256-<bucket>' } }
 *   bucket = { format: 'chronolog-lockboxes/v1', boxes: { [pk]: EpochKeyBox } }
 *
 * Nodes are UTF-8 JSON with sorted keys; the root links every bucket (`CasNode.links`), so a
 * subgraph pull fetches the whole set.
 */
import type { EpochKeyBox } from './genesis.js'

export const LOCKBOX_SET_FORMAT = 'chronolog-lockbox-set/v1'
export const LOCKBOX_BUCKET_FORMAT = 'chronolog-lockboxes/v1'
/** Lockbox maps above this many JSON bytes go to a CAS lockbox set instead of inline in the op. */
export const INLINE_LOCKBOX_BYTES = 32 * 1024

const CAS_PREFIX = 'cas:sha256-'
const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })

function sortedJson(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => v !== null && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v as Record<string, unknown>).sort().map(k => [k, (v as Record<string, unknown>)[k]]))
    : v)
}

/** Store `boxes` as a lockbox set for `epoch` through `put` (public CAS); returns the root's `cas:` ref. */
export async function writeLockboxSet(
  epoch: number,
  boxes: Readonly<Record<string, EpochKeyBox>>,
  put: (bytes: Uint8Array, links: readonly string[]) => Promise<string>,
): Promise<string> {
  const byBucket = new Map<string, Record<string, EpochKeyBox>>()
  for (const pk of Object.keys(boxes).sort()) {
    const b = pk.slice(0, 2)
    let bucket = byBucket.get(b)
    if (bucket === undefined) byBucket.set(b, bucket = {})
    bucket[pk] = boxes[pk]!
  }
  const buckets: Record<string, string> = {}
  const links: string[] = []
  for (const [b, bucketBoxes] of [...byBucket].sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))) {
    const hash = await put(encoder.encode(sortedJson({ format: LOCKBOX_BUCKET_FORMAT, boxes: bucketBoxes })), [])
    buckets[b] = `${CAS_PREFIX}${hash}`
    links.push(hash)
  }
  const root = await put(encoder.encode(sortedJson({ format: LOCKBOX_SET_FORMAT, epoch, buckets })), [...new Set(links)].sort())
  return `${CAS_PREFIX}${root}`
}

function hashOf(ref: unknown): string | null {
  return typeof ref === 'string' && ref.startsWith(CAS_PREFIX) && /^[0-9a-f]{64}$/u.test(ref.slice(CAS_PREFIX.length)) ? ref.slice(CAS_PREFIX.length) : null
}

function parseNode(bytes: Uint8Array): Record<string, unknown> | null {
  try {
    const v = JSON.parse(decoder.decode(bytes)) as unknown
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null
  } catch { return null }
}

/**
 * The box for `publicKey` in the lockbox set `ref`: `{ box }`, `{ box: null }` when the set holds
 * none (or is malformed), or `{ missing }` with the CAS hash to fetch first.
 */
export async function readLockboxFromSet(
  ref: string,
  publicKey: string,
  get: (hash: string) => Promise<Uint8Array | null>,
): Promise<{ readonly box: EpochKeyBox | null } | { readonly missing: string }> {
  const rootHash = hashOf(ref)
  if (rootHash === null) return { box: null }
  const rootBytes = await get(rootHash)
  if (rootBytes === null) return { missing: rootHash }
  const root = parseNode(rootBytes)
  const buckets = root?.format === LOCKBOX_SET_FORMAT ? root.buckets as Record<string, unknown> | undefined : undefined
  const bucketHash = hashOf(buckets?.[publicKey.slice(0, 2)])
  if (bucketHash === null) return { box: null }
  const bucketBytes = await get(bucketHash)
  if (bucketBytes === null) return { missing: bucketHash }
  const bucket = parseNode(bucketBytes)
  const boxes = bucket?.format === LOCKBOX_BUCKET_FORMAT ? bucket.boxes as Record<string, EpochKeyBox> | undefined : undefined
  const box = boxes !== undefined && Object.hasOwn(boxes, publicKey) ? boxes[publicKey]! : null
  return { box }
}

export const LOCKBOX_GRANT_FORMAT = 'chronolog-lockbox-grant/v1'
/** Groups whose latest epoch has at least this many holders grant `$keys` boxes through CAS grant nodes. */
export const CAS_GRANT_MIN_HOLDERS = 64

/**
 * Store one member's write-once grant boxes (`{ [epoch]: box }`) as a public-CAS grant node
 * (`grantGroupBoxes.epochBoxesRef`); returns its `cas:` ref. The `$keys` state then keeps a
 * `{ ref }` per granted epoch instead of the ~2.4 KB box itself.
 */
export async function writeLockboxGrant(
  member: string,
  epochBoxes: Readonly<Record<string, EpochKeyBox>>,
  put: (bytes: Uint8Array, links: readonly string[]) => Promise<string>,
): Promise<string> {
  return `${CAS_PREFIX}${await put(encoder.encode(sortedJson({ format: LOCKBOX_GRANT_FORMAT, member, boxes: epochBoxes })), [])}`
}

/**
 * The box a `$keys` epoch holds for a member: an inline box, or (`{ ref }`) the epoch's box in a
 * grant node. `{ missing }` names the CAS node to fetch first.
 */
export async function resolveGrantedBox(
  value: unknown,
  epoch: number,
  get: (hash: string) => Promise<Uint8Array | null>,
): Promise<{ readonly box: EpochKeyBox | null } | { readonly missing: string }> {
  if (value === null || typeof value !== 'object') return { box: null }
  const ref = (value as { readonly ref?: unknown }).ref
  if (ref === undefined) return { box: value as EpochKeyBox }
  const hash = hashOf(ref)
  if (hash === null) return { box: null }
  const bytes = await get(hash)
  if (bytes === null) return { missing: hash }
  const node = parseNode(bytes)
  const boxes = node?.format === LOCKBOX_GRANT_FORMAT ? node.boxes as Record<string, EpochKeyBox> | undefined : undefined
  return { box: boxes !== undefined && Object.hasOwn(boxes, String(epoch)) ? boxes[String(epoch)]! : null }
}
