import { parseCasRef } from '@chronolog/records'

const HASH = /^[0-9a-f]{64}$/u

/** Explicit content references in immutable values, including authored-content and blob descriptors. */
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
