// Writing many seats at once, with the tree as the package ships it (WebAssembly), slots and halves in JavaScript: an upper bound for a browser.
// node --import ./home/ts.ts measure/bulk.ts
import { randomBytes } from 'node:crypto'
import { loadavg } from 'node:os'
import { Tree, type NotShown } from '@chronolog/state-tree'
import { NO_END, seatOf, slotsOf } from '../home/seat.ts'

const median = (list: number[]): number => list.slice().sort((a, b) => a - b)[list.length >> 1] ?? 0
function expectTree(next: Tree | NotShown): Tree {
  if (!(next instanceof Tree)) throw new Error('STATE_TREE_MISSING')
  return next
}

for (const count of [1000, 10_000, 100_000]) {
  const devices = Array.from({ length: count }, () => new Uint8Array(randomBytes(32)))
  const fact = new Uint8Array(randomBytes(32))
  const record = new Uint8Array(64)
  const half = (n: number, f: Uint8Array, more: readonly (readonly [number, number])[]): Uint8Array =>
    slotsOf({ fact: f, seat: n, devices: [devices[n]!], cohorts: [[0, NO_END], [7, NO_END], ...more] }).root
  const halves = devices.map((_, n) => half(n, fact, []))
  const own = (n: number, bit: number): Uint8Array => {
    const r = record.slice()
    r.set(devices[n]!)
    r[32] = bit
    return r
  }
  const edits = (make: (n: number) => Uint8Array) => devices.map((_, n) => ({ path: ['seats', n] as (string | number)[], record: make(n) }))
  let tree = expectTree(Tree.of({ seats: [] }).with(edits(n => seatOf(own(n, 1), halves[n]!))))
  const unnamed: number[] = []
  const both: number[] = []
  const inTree: number[] = []
  for (let i = 0; i < (count > 10_000 ? 1 : 3); i++) {
    let t = performance.now()
    let e = edits(n => seatOf(own(n, 3 + 2 * i), halves[n]!))
    const t2 = performance.now()
    tree = expectTree(tree.with(e))
    void tree.root
    unnamed.push(performance.now() - t)
    inTree.push(performance.now() - t2)
    const f = new Uint8Array(randomBytes(32))
    t = performance.now()
    e = edits(n => seatOf(own(n, 4 + 2 * i), half(n, f, [[8, NO_END]])))
    tree = expectTree(tree.with(e))
    void tree.root
    both.push(performance.now() - t)
  }
  console.log(`${count} seats: only the unnamed half ${median(unnamed).toFixed(0)} ms (of it the tree, in WebAssembly ${median(inTree).toFixed(0)} ms); 4 slots anew ${median(both).toFixed(0)} ms; load ${(loadavg()[0] ?? 0).toFixed(0)}, node ${process.version}`)
}
