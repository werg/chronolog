import type { ObjectStorageBucket, ObjectStoragePutOptions } from './object-bytes-store.js'

const utf8 = (text: string) => new TextEncoder().encode(text)

/** A bucket in memory. `ranges: false`: it answers with whole objects. */
export function createMemoryBucket(ranges = true) {
  const objects = new Map<string, { bytes: Uint8Array; etag: string; uploaded: Date }>()
  let seq = 0
  let getCount = 0
  let putCount = 0
  const getKeys: string[] = []
  const bucket: ObjectStorageBucket = {
    async get(key, options) {
      getCount++
      getKeys.push(key)
      const hit = objects.get(key)
      if (!hit) return null
      const copy = options?.range && ranges ? hit.bytes.slice(options.range.offset, options.range.offset + options.range.length) : hit.bytes.slice()
      return {
        etag: hit.etag,
        async arrayBuffer() { return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength) },
        async text() { return new TextDecoder().decode(copy) },
        async json<T>() { return JSON.parse(new TextDecoder().decode(copy)) as T },
      }
    },
    async put(key, value, options?: ObjectStoragePutOptions) {
      putCount++
      const existing = objects.get(key)
      if (options?.onlyIf?.etagMatches !== undefined && existing?.etag !== options.onlyIf.etagMatches) return null
      if (options?.onlyIf?.etagDoesNotMatch === '*' && existing !== undefined) return null
      const bytes = typeof value === 'string'
        ? utf8(value)
        : value instanceof Uint8Array
          ? value.slice()
          : new Uint8Array(value.slice(0))
      const etag = `e${++seq}`
      objects.set(key, { bytes, etag, uploaded: new Date() })
      return { etag }
    },
    async delete(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) objects.delete(k)
    },
    async list(options) {
      const prefix = options?.prefix ?? ''
      const matched = [...objects.entries()]
        .filter(([k]) => k.startsWith(prefix))
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([key, v]) => ({ key, uploaded: v.uploaded, size: v.bytes.length }))
      return { objects: matched, truncated: false }
    },
  }
  return {
    bucket,
    /** The same bucket as another process has it. */
    process: (): ObjectStorageBucket => ({ ...bucket }),
    objects,
    counts: () => ({ getCount, putCount, getKeys: [...getKeys] }),
    resetCounts: () => { getCount = 0; putCount = 0; getKeys.length = 0 },
  }
}
