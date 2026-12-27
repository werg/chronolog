import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { isCompressedCasBody } from './cas-body-encoding.js'
import { ContentAddressedStore } from './cas.js'
import { CONTENT_ANSWER_BYTES, giveContent, PortBytesStore, type ContentPort } from './content-port.js'

const page = (seed: number): Uint8Array => { const bytes = new Uint8Array(4096); for (let i = 0; i < 300; i++) bytes[(seed * 131 + i * 13) % 4096] = (seed + i) & 0xff; return bytes }
/** Two ends of a port, and what went over it. */
function ends() {
  const { port1, port2 } = new MessageChannel(), sent = { asks: 0, gives: 0, most: 0 }
  port1.addEventListener('message', ({ data }) => { if ((data as { contentAsk?: number }).contentAsk !== undefined) sent.asks += 1 })
  port2.addEventListener('message', ({ data }) => {
    const bytes = (data as { bytes?: Uint8Array }).bytes
    if (bytes !== undefined) { sent.gives += 1; sent.most = Math.max(sent.most, bytes.byteLength) }
  })
  port1.start(); port2.start()
  return { here: port1 as unknown as ContentPort, there: port2 as unknown as ContentPort, sent, close: () => { port1.close(); port2.close() } }
}

/** `toEqual` takes seconds for some megabytes. */
const same = (got: readonly (Uint8Array | undefined)[], want: readonly Uint8Array[]): boolean => got.length === want.length && got.every((bytes, i) => bytes !== undefined && Buffer.compare(bytes, want[i]!) === 0)

describe('content of another thread', () => {
  it('two thousand pages asked for at once are one question and one answer, each hashed once and none compressed again', async () => {
    const { here, there, sent, close } = ends()
    const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store }), pages = Array.from({ length: 2000 }, (_, i) => page(i))
    const hashes = await Promise.all(pages.map(bytes => writer.put(bytes, [], 'public')))
    giveContent(here, new ContentAddressedStore({ store }))
    const reader = new ContentAddressedStore({ store: new PortBytesStore(there) })
    reader.retainReads()
    resetPerfCounters()
    const got = await Promise.all([reader.getMany(hashes.slice(0, 128), 'public'), ...hashes.slice(128, 256).map(async hash => [await reader.get(hash, 'public')])])
    expect(same(got.flat().map(node => node?.bytes), pages.slice(0, 256))).toBe(true)
    expect(sent).toMatchObject({ asks: 1, gives: 1 })
    // The store reads 128 at a time: one question each
    expect(same((await reader.getMany(hashes, 'public')).map(node => node?.bytes), pages)).toBe(true)
    expect(sent.asks).toBeLessThanOrEqual(1 + Math.ceil((2000 - 256) / 128))
    const counts = perfCounters()
    // What this process hashed when it wrote them it compares: at most once each
    expect([counts['cas.hash'] ?? 0, counts['cas.deflate'] ?? 0, counts['cas.inflate']]).toEqual([expect.any(Number), 0, 2000])
    expect(counts['cas.hash'] ?? 0).toBeLessThanOrEqual(2000)
    // It holds what it read
    const { asks } = sent
    await reader.getMany(hashes, 'public')
    expect(sent.asks).toBe(asks)
    close()
  })

  it('an answer has bounded parts, says what is not there, and leaves the other side\'s bytes alone', async () => {
    const { here, there, sent, close } = ends()
    const big = (seed: number): Uint8Array => { const bytes = new Uint8Array(1024 * 1024); for (let i = 0, x = seed + 1; i < bytes.length; i++) { x = Math.imul(x, 1103515245) + 12345; bytes[i] = x >>> 16 } return bytes }
    const own = new Map<string, Uint8Array>([0, 1, 2, 3, 4, 5, 6, 7, 8].map(i => [`cas/pub/${String(i).repeat(64)}`, big(i)] as const))
    giveContent(here, { getStoredMany: async requests => requests.map(({ hash }) => own.get(`cas/pub/${hash}`) ?? null) })
    const store = new PortBytesStore(there), keys = [...own.keys(), `cas/pub/${'a'.repeat(64)}`]
    const got = await store.getMany(keys)
    expect(got.map(value => value?.byteLength ?? null)).toEqual([...Array<number>(9).fill(1024 * 1024), null])
    expect(got.every((value, i) => value === null || Buffer.compare(value, own.get(keys[i]!)!) === 0)).toBe(true)
    expect(sent).toMatchObject({ asks: 1, gives: 3, most: CONTENT_ANSWER_BYTES })
    close()
  })

  it('what it writes stays here, wrong bytes are refused, and whoever waits when it closes is told', async () => {
    const { here, there, sent, close } = ends()
    const hash = await new ContentAddressedStore({ store: new MemoryBytesStore() }).put(page(1), [], 'public')
    const stop = giveContent(here, { getStoredMany: async requests => requests.map(() => page(2)) })
    const store = new PortBytesStore(there), cas = new ContentAddressedStore({ store })
    await expect(cas.get(hash, 'public')).rejects.toThrow('CAS_CORRUPT')
    const mine = await cas.put(page(3), [], 'public'), before = sent.asks
    expect(isCompressedCasBody((await store.get(`cas/pub/${mine}`))!)).toBe(true)
    expect(await store.get('something else')).toBeNull()
    expect(sent.asks).toBe(before)
    stop()
    const waits = store.get(`cas/pub/${hash}`)
    setTimeout(() => { store.close(new Error('GONE')) }, 5)
    await expect(waits).rejects.toThrow('GONE')
    await expect(store.get(`cas/pub/${hash}`)).rejects.toThrow('GONE')
    close()
  })
})
