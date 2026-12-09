import { parseCasRef } from './cas-objects.js'

const HASH = /^[0-9a-f]{64}$/u

/**
 * Explicit content references in immutable values: `cas:sha256-` references and authored-content
 * and blob descriptors. What retention follows, what a replay counts as its inputs, and what a
 * page-log fact declares it reads (the service holds a fact's declared content before settling it).
 */
export function contentResourceHashes(values: readonly unknown[]): readonly string[] {
  const hashes = new Set<string>()
  const scan = (value: unknown): void => {
    if (typeof value === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(value)) hashes.add(parseCasRef(value))
    else if (Array.isArray(value)) for (const child of value) scan(child)
    else if (value !== null && typeof value === 'object') {
      const record = value as Record<string, unknown>
      if (record.profile === 'authored-content-v1' && typeof record.applicationId === 'string' && HASH.test(record.applicationId) && typeof record.id === 'string' && HASH.test(record.id)) hashes.add(record.id)
      if (record.profile === 'chronolog-blob-v2' && typeof record.hash === 'string' && HASH.test(record.hash)) hashes.add(record.hash)
      for (const child of Object.values(value)) scan(child)
    }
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
    if (Array.isArray(value)) for (const child of value) scan(child)
    else if (value !== null && typeof value === 'object') {
      const record = value as Record<string, unknown>
      if (record.profile === 'authored-content-v1' && typeof record.applicationId === 'string' && HASH.test(record.applicationId) && typeof record.id === 'string' && HASH.test(record.id)) ids.add(record.id)
      for (const child of Object.values(value)) scan(child)
    }
  }
  for (const value of values) scan(value)
  return [...ids].sort()
}
