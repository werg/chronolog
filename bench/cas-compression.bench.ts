/**
 * CAS body compression benchmark: stored size, write and cold-read throughput, and transfer
 * size, with at-rest compression on (`deflate-raw`) and off, over memory and node:sqlite stores.
 *
 *   pnpm tsx bench/cas-compression.bench.ts
 *   pnpm tsx bench/cas-compression.bench.ts --pages 1024 --json bench/results/cas-compression.json
 *
 * Workloads are 4 KiB nodes (MerklePageFile pages: guest RAM, SQLite-CAS) plus 64 KiB content
 * chunks: `ram` (mostly zero pages with sparse words, like untouched or freshly zeroed guest
 * memory), `heap` (small integers and pointers), `text` (this repository's sources), `code`
 * (x86-64 machine code from the local libc when present), `cipher` (random bytes, as encrypted
 * content), and `mix` (the first five in RAM-like proportions). Hashes are checked equal across
 * modes on every run.
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { performance } from 'node:perf_hooks'
import { readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { ownedTempDir } from '../tools/lib/owned-temp.mjs'
import { join } from 'node:path'
import { randomBytes } from 'node:crypto'
import { ContentAddressedStore, MemoryBytesStore, type BytesStore, type CasCompression } from '../packages/records/src/index.js'
import { NativeBytesStore } from '../packages/records/src/native.js'

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const PAGES = Number(arg('pages', '1024'))
const jsonOut = process.argv.includes('--json') ? arg('json', 'cas-compression.json') : undefined
const PAGE = 4096

function ramPage(seed: number): Uint8Array {
  const page = new Uint8Array(PAGE)
  const words = seed % 4 === 0 ? 0 : 16 + (seed % 48)
  const view = new DataView(page.buffer)
  for (let i = 0; i < words; i++) view.setUint32(((seed * 977 + i * 389) % (PAGE / 4)) * 4, (seed * 2654435761 + i) >>> 0, true)
  return page
}
function heapPage(seed: number): Uint8Array {
  const page = new Uint8Array(PAGE), view = new DataView(page.buffer)
  for (let i = 0; i < PAGE / 8; i++) {
    const kind = (seed + i) % 4
    view.setBigUint64(i * 8, kind === 0 ? 0x5555_0000_1000n + BigInt(((seed * 31 + i) % 4096) * 16) : kind === 1 ? BigInt((seed + i) % 256) : 0n, true)
  }
  return page
}
async function textSource(): Promise<Uint8Array> {
  const dir = join(import.meta.dirname, '../packages/records/src')
  const files = (await readdir(dir)).filter(name => name.endsWith('.ts')).sort()
  return Buffer.concat(await Promise.all(files.map(name => readFile(join(dir, name)))))
}
async function codeSource(): Promise<Uint8Array | null> {
  for (const path of ['/usr/lib/x86_64-linux-gnu/libc.so.6', '/lib/x86_64-linux-gnu/libc.so.6', '/usr/lib/libc.so.6']) {
    if (existsSync(path)) return new Uint8Array(await readFile(path))
  }
  return null
}
const slicePages = (source: Uint8Array, count: number, from = 0): Uint8Array[] =>
  Array.from({ length: count }, (_, i) => source.slice(from + ((i * PAGE) % (source.byteLength - from - PAGE)), from + ((i * PAGE) % (source.byteLength - from - PAGE)) + PAGE))

interface Result {
  readonly workload: string; readonly store: string; readonly compression: CasCompression
  readonly nodes: number; readonly plainBytes: number; readonly storedBytes: number; readonly ratio: number
  readonly writeMBps: number; readonly coldReadMBps: number; readonly transferBytes: number
}

async function run(workload: string, pages: readonly Uint8Array[], storeName: string, open: () => Promise<BytesStore & { close?(): Promise<void> }>, compression: CasCompression): Promise<Result & { hashes: string[] }> {
  const store = await open()
  const cas = new ContentAddressedStore({ store, compression })
  const plainBytes = pages.reduce((sum, page) => sum + page.byteLength, 0)
  let t = performance.now()
  // A reducer's batch: staged synchronously, then flushed in 126-node store transactions.
  const batch = cas.beginBatch()
  const hashes = pages.map(page => cas.putSync(page, [], 'public'))
  await cas.flushBatch(batch)
  const writeMs = performance.now() - t
  let storedBytes = 0
  for (const key of await store.keys!('cas/pub/')) storedBytes += (await store.get(key))!.byteLength
  // Cold read: a fresh store instance faults every node in from the store.
  const reader = new ContentAddressedStore({ store, compression })
  reader.markPartial()
  t = performance.now()
  for (const hash of hashes) await reader.get(hash, 'public', { cache: false })
  const readMs = performance.now() - t
  const sent = await cas.collectSubgraph([...new Set(hashes)], { allowedPartition: 'public', compression, maxNodes: hashes.length, maxBytes: 1 << 30 })
  const transferBytes = sent.reduce((sum, node) => sum + node.bytes.byteLength, 0)
  await store.close?.()
  return {
    workload, store: storeName, compression, nodes: pages.length, plainBytes, storedBytes, ratio: storedBytes / plainBytes,
    writeMBps: plainBytes / writeMs / 1e3, coldReadMBps: plainBytes / readMs / 1e3, transferBytes, hashes,
  }
}

const text = await textSource(), code = await codeSource()
const workloads: Record<string, Uint8Array[]> = {
  ram: Array.from({ length: PAGES }, (_, i) => ramPage(i)),
  heap: Array.from({ length: PAGES }, (_, i) => heapPage(i)),
  text: slicePages(text, PAGES),
  ...(code === null ? {} : { code: slicePages(code, PAGES, 160 * 1024) }),
  cipher: Array.from({ length: PAGES }, () => new Uint8Array(randomBytes(PAGE))),
  'chunk64k-cipher': Array.from({ length: Math.max(1, PAGES / 16) }, () => new Uint8Array(randomBytes(64 * 1024))),
}
// Guest-RAM-like proportions: half sparse/zero pages, the rest heap, code and text.
workloads.mix = Array.from({ length: PAGES }, (_, i) => {
  const pick = i % 10
  return pick < 5 ? workloads.ram![i]! : pick < 7 ? workloads.heap![i]! : pick < 9 && workloads.code !== undefined ? workloads.code[i]! : workloads.text![i]!
})

const directory = ownedTempDir('chronolog-cas-compress-bench-')
const results: Result[] = []
try {
  let fileIndex = 0
  for (const [workload, pages] of Object.entries(workloads)) {
    const reference: string[][] = []
    for (const compression of ['none', 'deflate-raw'] as const) {
      for (const [storeName, open] of [
        ['memory', async () => new MemoryBytesStore()],
        ['native', async () => NativeBytesStore.open(join(directory, `s${fileIndex++}.sqlite`))],
      ] as const) {
        const { hashes, ...result } = await run(workload, pages, storeName, open, compression)
        reference.push(hashes)
        results.push(result)
      }
    }
    if (reference.some(hashes => hashes.join() !== reference[0]!.join())) throw new Error(`hash mismatch in ${workload}`)
  }
} finally {
  await rm(directory, { recursive: true, force: true })
}

console.log('workload        store   compression  nodes  plain KiB  stored KiB  ratio  write MB/s  cold read MB/s  transfer KiB')
for (const r of results) {
  console.log([
    r.workload.padEnd(15), r.store.padEnd(7), r.compression.padEnd(12), String(r.nodes).padStart(5),
    (r.plainBytes / 1024).toFixed(0).padStart(10), (r.storedBytes / 1024).toFixed(0).padStart(11), r.ratio.toFixed(3).padStart(6),
    r.writeMBps.toFixed(1).padStart(11), r.coldReadMBps.toFixed(1).padStart(15), (r.transferBytes / 1024).toFixed(0).padStart(13),
  ].join(' '))
}
if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify(results, null, 2) + '\n')
