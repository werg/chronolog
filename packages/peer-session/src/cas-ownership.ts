import { materializedCacheRoots, type KernelMaterializedCache } from '@chronolog/materializer'
import { sha256Sync, utf8 } from '@chronolog/canonical'
import type { ComputationResult } from '@chronolog/protocol'
import { BYTES_STORE_CONDITIONAL_BATCH_LIMIT, casRetentionOwner, parseCasRef, type BytesStore, type BytesStoreMutation, type CasRetentionChange, type ContentAddressedStore } from '@chronolog/records'

const MAX_ATTEMPTS = 32
const sameBytes = (a: Uint8Array | null, b: Uint8Array | null): boolean => a === null || b === null
  ? a === b : a.length === b.length && a.every((byte, index) => byte === b[index])

function inputHash(root: string): string {
  const hash = root.startsWith('cas:sha256-') ? parseCasRef(root) : root
  if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('SESSION_INPUT_ROOT_INVALID')
  return hash
}

/** Local receipt of completed monotonic ownership, never a grant or computation proof. */
export function inputRetentionDigest(roots: Iterable<string>): Uint8Array {
  const hashes = [...new Set([...roots].map(inputHash))].sort()
  return sha256Sync(utf8('chronolog-local-input-retention/v1\n' + hashes.join('\n')))
}

/** Independent immutable input buckets never replace roots another writer retained for this log. */
export function inputOwnership(logId: string, roots: Iterable<string>): readonly CasRetentionChange[] {
  const buckets = new Map<string, Set<string>>()
  for (const root of roots) {
    const hash = inputHash(root)
    const key = hash.slice(0, 2)
    let bucket = buckets.get(key)
    if (bucket === undefined) buckets.set(key, bucket = new Set())
    bucket.add(hash)
  }
  return [...buckets].map(([key, hashes]) => ({ owner: `log/${logId}/inputs/${key}`, roots: [...hashes] }))
}

/** A large origin may touch every bucket; every transaction stays within backend bounds. */
export async function retainDeclaredInputs(cas: ContentAddressedStore, logId: string, roots: Iterable<string>): Promise<void> {
  if (!cas.retention.supported) return
  const changes = inputOwnership(logId, roots)
  const size = BYTES_STORE_CONDITIONAL_BATCH_LIMIT - 1
  for (let index = 0; index < changes.length; index += size) {
    await cas.retention.commit({ owners: changes.slice(index, index + size) }, { durability: 'strict' })
  }
}

export function snapshotRoots(cache: KernelMaterializedCache, computation: ComputationResult | null): ReadonlySet<string> {
  const roots = new Set(materializedCacheRoots(cache))
  if (computation !== null) { roots.add(parseCasRef(computation.drvRef)); roots.add(parseCasRef(computation.outputRef)) }
  return roots
}

/**
 * Replace one stored reference and its availability roots atomically. Contention retries only
 * while the reference still has the caller's observed bytes; a sibling's new value wins.
 */
export async function replaceOwnedRecord(options: {
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  readonly key: string
  readonly expected: Uint8Array | null
  readonly writes: readonly BytesStoreMutation[]
  readonly roots: Iterable<string>
}): Promise<boolean> {
  const { cas, store, key } = options
  const writes = options.writes.map(({ key, value }) => ({ key, value: value === null ? null : Uint8Array.from(value) }))
  const expected = options.expected === null ? null : Uint8Array.from(options.expected)
  const roots = [...options.roots]
  if (!cas.retention.supported) {
    for (const { key: name, value } of writes) {
      if (value !== null) await store.put(name, value, { durability: 'relaxed' })
      else if (store.delete !== undefined) await store.delete(name, { durability: 'relaxed' })
      else await store.put(name, new Uint8Array(0), { durability: 'relaxed' })
    }
    return true // These backends cannot run destructive CAS collection.
  }
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const revision = await cas.retention.revision()
    if (!sameBytes(await store.get(key), expected)) return false
    if (await cas.retention.tryCommit(revision, {
      owners: [{ owner: `record/${key}`, roots, mode: 'replace' }], writes,
    }, { durability: 'strict' }) !== null) return true
  }
  throw new Error('SESSION_RETENTION_CONTENTION')
}

/** Read a shared reference and acquire its graph in the same generation, before any CAS reads. */
export async function holdOwnedRead<T>(cas: ContentAddressedStore, label: string, read: () => Promise<{
  readonly value: T
  readonly roots: Iterable<string>
}>): Promise<{ readonly value: T; readonly release: () => Promise<void> }> {
  if (!cas.retention.supported) return { value: (await read()).value, release: async () => undefined }
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const revision = await cas.retention.revision()
    const { value, roots } = await read()
    const owner = casRetentionOwner(revision, label)
    if (await cas.retention.tryCommit(revision, { owners: [{ owner, roots: [...roots], create: true }] }) === null) continue
    let released = false
    return { value, release: async () => {
      if (released) return
      released = true
      await cas.retention.commit({ owners: [{ owner, release: true }] })
    } }
  }
  throw new Error('SESSION_RETENTION_CONTENTION')
}
