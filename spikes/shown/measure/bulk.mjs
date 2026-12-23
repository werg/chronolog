// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
/* global console, performance, process */
// Writing many seats at once, with the tree as the package ships it (WebAssembly), slots and halves in JavaScript: an upper bound for a browser.
// node --experimental-transform-types --import ./home/ts.mjs measure/bulk.mjs
import { randomBytes } from 'node:crypto'
import { loadavg } from 'node:os'
import { Tree } from '@chronolog/state-tree'
import { NO_END, seatOf, slotsOf } from '../home/seat.mjs'

const median = (list) => list.sort((a, b) => a - b)[list.length >> 1]
for (const count of [1000, 10_000, 100_000]) {
  const devices = Array.from({ length: count }, () => new Uint8Array(randomBytes(32)))
  const fact = new Uint8Array(randomBytes(32)), record = new Uint8Array(64)
  const half = (n, f, more) => slotsOf({ fact: f, seat: n, devices: [devices[n]], cohorts: [[0, NO_END], [7, NO_END], ...more] }).root
  const halves = devices.map((_, n) => half(n, fact, []))
  const own = (n, bit) => { const r = record.slice(); r.set(devices[n]); r[32] = bit; return r }
  const edits = (make) => devices.map((_, n) => ({ path: ['seats', n], record: make(n) }))
  let tree = Tree.of({ seats: [] }).with(edits((n) => seatOf(own(n, 1), halves[n])))
  const unnamed = [], both = [], inTree = []
  for (let i = 0; i < (count > 10_000 ? 1 : 3); i++) {
    let t = performance.now()
    let e = edits((n) => seatOf(own(n, 3 + 2 * i), halves[n]))
    const t2 = performance.now()
    tree = tree.with(e)
    void tree.root
    unnamed.push(performance.now() - t)
    inTree.push(performance.now() - t2)
    const f = new Uint8Array(randomBytes(32))
    t = performance.now()
    e = edits((n) => seatOf(own(n, 4 + 2 * i), half(n, f, [[8, NO_END]])))
    tree = tree.with(e)
    void tree.root
    both.push(performance.now() - t)
  }
  console.log(`${count} seats: only the unnamed half ${median(unnamed).toFixed(0)} ms (of it the tree, in WebAssembly ${median(inTree).toFixed(0)} ms); 4 slots anew ${median(both).toFixed(0)} ms; load ${loadavg()[0].toFixed(0)}, node ${process.version}`)
}
