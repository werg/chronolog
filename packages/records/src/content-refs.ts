import { parseCasRef } from './cas-objects.js'

const HASH = /^[0-9a-f]{64}$/u

/** What describes a map of all content that a program's tables name, by hash (`std/programs/shared/content-map.mjs`). */
const CONTENT_MAP = 'chronolog-content-map/v1'

/** A reference that is an object has at most so many fields, all of them plain, and so many characters in them: then it lies in one part of a state (docs/STATE_TREE.md). */
const REFERENCE_FIELDS = 16, REFERENCE_CHARACTERS = 1_024

function small(value: object): boolean {
  let characters = 0
  const fields = Object.entries(value)
  for (const [name, field] of fields) {
    if (field !== null && typeof field === 'object') return false
    characters += name.length + (typeof field === 'string' ? field.length : 0)
  }
  return fields.length <= REFERENCE_FIELDS && characters <= REFERENCE_CHARACTERS
}

/** The hash or id of the content `value` is the reference of: null when it is none, whatever it holds. */
export function contentHash(value: unknown): string | null {
  if (typeof value === 'string') return /^cas:sha256-[0-9a-f]{64}$/u.test(value) ? parseCasRef(value) : null
  if (value === null || typeof value !== 'object' || !('profile' in value) || !small(value)) return null
  const { profile, applicationId, id, hash } = value as Record<string, unknown>
  if (profile === 'authored-content-v1') return typeof applicationId === 'string' && HASH.test(applicationId) && typeof id === 'string' && HASH.test(id) ? id : null
  return (profile === 'chronolog-blob-v2' || profile === CONTENT_MAP) && typeof hash === 'string' && HASH.test(hash) ? hash : null
}

/** The bytes of `cas:` and `profile`: one of the two is in all that `contentHash` takes for a reference. */
const MARKS = ['cas:', 'profile'].map(mark => Uint8Array.from(mark, c => c.charCodeAt(0)))
/** Whether values whose texts and keys lie in these bytes in one piece can name content. Whoever has the bytes at hand needn't decode what has none. */
export function mayNameContent(bytes: Uint8Array): boolean {
  return MARKS.some(mark => {
    for (let at = bytes.indexOf(mark[0]!); at >= 0; at = bytes.indexOf(mark[0]!, at + 1)) if (mark.every((byte, i) => bytes[at + i] === byte)) return true
    return false
  })
}

/** The maps of content that `values` name. */
export function contentMaps(values: readonly unknown[]): readonly string[] {
  const maps = new Set<string>()
  const scan = (value: unknown): void => {
    if (value === null || typeof value !== 'object' || ArrayBuffer.isView(value)) return
    if ((value as { profile?: unknown }).profile === CONTENT_MAP) { const hash = contentHash(value); if (hash !== null) maps.add(hash) }
    for (const child of Object.values(value)) scan(child)
  }
  for (const value of values) scan(value)
  return [...maps]
}

/**
 * Explicit content references in immutable values: `cas:sha256-` references and authored-content
 * and blob descriptors. What retention follows, what a replay counts as its inputs, and what a
 * page-log fact declares it reads (the service holds a fact's declared content before settling it).
 */
export function contentResourceHashes(values: readonly unknown[]): readonly string[] {
  const hashes = new Set<string>()
  const scan = (value: unknown): void => {
    const own = contentHash(value)
    if (own !== null) hashes.add(own)
    // Bytes hold no references, and there may be many
    if (value !== null && typeof value === 'object' && !ArrayBuffer.isView(value)) for (const child of Object.values(value)) scan(child)
  }
  for (const value of values) scan(value)
  return [...hashes].sort()
}

/**
 * The encrypted manifest roots of the private content references (`authored-content-v1`) in
 * immutable values: the content ids a sealed page-log fact declares in clear. Only these: any
 * other reference may name plaintext.
 */
export function sealedContentIds(values: readonly unknown[]): readonly string[] {
  const ids = new Set<string>()
  const scan = (value: unknown): void => {
    if (value === null || typeof value !== 'object' || ArrayBuffer.isView(value)) return
    const own = contentHash(value)
    if (own !== null && (value as { profile?: unknown }).profile === 'authored-content-v1') ids.add(own)
    for (const child of Object.values(value)) scan(child)
  }
  for (const value of values) scan(value)
  return [...ids].sort()
}
