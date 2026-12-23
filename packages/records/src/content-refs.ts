import { parseCasRef } from './cas-objects.js'

const HASH = /^[0-9a-f]{64}$/u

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
  return profile === 'chronolog-blob-v2' && typeof hash === 'string' && HASH.test(hash) ? hash : null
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
