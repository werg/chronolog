/**
 * Memories as the runtime names them, for `proofs/wasm-native/state` to compare with.
 *   npx tsx bench/pausing/pages.ts > proofs/wasm-native/state/tests/pages.txt
 * A line is one commit: how many pages the memory has, the pages written since the line before with the byte that fills them, and `memoryRoot`. `new` starts with an empty memory.
 */
import { MemoryBytesStore } from '../../packages/records/src/bytes-store.js'
import { ContentAddressedStore } from '../../packages/records/src/cas.js'
import { MerklePageFile } from '../../packages/records/src/merkle-pages.js'

const PAGE = 4096
let seed = 7
const random = (below: number): number => { seed = Math.imul(seed ^ seed >>> 15, 0x2c1b3c6d) + 0x9e3779b9 >>> 0; return ((seed ^ seed >>> 13) >>> 0) % below }
const out: string[] = []
// Borders of the depth: 1, 64 and 4096 pages. Wasm grows by 16 at a time, other numbers show that the rule isn't its
for (const sizes of [[1], [1, 2], [16, 64], [64, 65], [16, 16, 80, 4096], [4096, 4097], [1, 4097, 5000], [16, 5008, 9000], [0, 16], [300, 300, 300, 300], [16, 16, 16, 16, 16, 32, 32, 32], [64, 64, 64, 128, 128, 128]]) {
  const file = new MerklePageFile({ cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), dbRoot: null, pageSize: PAGE, partition: 'private', onMissingCas: hash => { throw new Error(`missing ${hash}`) } })
  out.push('new')
  for (const [step, pages] of sizes.entries()) {
    file.truncate(pages * PAGE)
    const written = new Map<number, number>()
    if (pages > 0) for (let i = [0, 1, 3, 40][(step + sizes.length) % 4]!; i > 0; i--) {
      const at = random(2) === 0 ? random(pages) : pages - 1 - random(Math.min(pages, 70))
      // Few values, so that pages are the same or become zero again
      written.set(at, random(4))
    }
    for (const [at, value] of written) file.writeFrom(at * PAGE, new Uint8Array(PAGE).fill(value))
    out.push([pages, ...[...written].sort((a, b) => a[0] - b[0]).map(([at, value]) => `${at}:${value}`), file.commit()].join(' '))
  }
}
console.log(out.join('\n'))
