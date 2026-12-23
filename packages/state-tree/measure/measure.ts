/** What the tree costs in WebAssembly, in Node or a browser: the same work as rust/core/tree/examples/measure.rs. */
import { check, Tree } from '../src/index.js'
import { TreeModule } from '../src/module.js'
import { TREE_CHECK_WASM_BASE64 } from '../src/tree-check-wasm.js'
import { TREE_WASM_BASE64 } from '../src/tree-wasm.js'

const LIMITS = { maxBytes: 1 << 24, maxNodes: 1 << 20 }

export async function measure(entries = 100_000): Promise<Record<string, number>> {
  const out: Record<string, number> = {}
  const time = <T>(what: string, repeat: number, run: () => T): T => {
    const start = performance.now()
    for (let i = 1; i < repeat; i++) run()
    const last = run()
    out[what] = (performance.now() - start) / repeat
    return last
  }
  // Start-up, from the text in the bundle to the first answer
  for (const [name, text] of [['tree', TREE_WASM_BASE64], ['tree-check', TREE_CHECK_WASM_BASE64]] as const) {
    const start = performance.now()
    for (let i = 0; i < 10; i++) {
      // eslint-disable-next-line no-restricted-syntax -- compiles anew each time, to be timed
      const module = await WebAssembly.compile(Uint8Array.from(atob(text), c => c.charCodeAt(0)))
      new TreeModule(module).run(e => e.nodes())
    }
    out[`start ${name}`] = (performance.now() - start) / 10
  }
  const key = (i: number): string => `k${String(i).padStart(6, '0')}`
  const rows: Record<string, { n: number; to: string }> = {}
  for (let i = 0; i < entries; i++) rows[key(i)] = { n: 1_000_000 + i, to: 'shop' }
  const tree = time('build', 1, () => Tree.of({ rows }))
  for (const [count, repeat] of [[1, 2000], [100, 50], [10_000, 1], [5000, 4]] as const) {
    const edits = Array.from({ length: count }, (_, i) => ({ path: ['rows', key(i * 7919 % entries), 'n'], value: 1_000_007 + i }))
    time(`change ${count}`, repeat, () => { (tree.with(edits) as Tree).release() })
    if (count !== 5000) continue
    const witness = tree.record(t => { (t.with(edits) as Tree).release() })
    out['witness bytes'] = witness.length
    time('witness: open', 10, () => { Tree.open(tree.root, witness, LIMITS).release() })
    time('witness: open and change', 10, () => {
      const part = Tree.open(tree.root, witness, LIMITS)
      const end = part.with(edits) as Tree
      end.release()
      part.release()
    })
  }
  const path = ['rows', key(77), 'n']
  const proof = tree.prove(path)
  const { root } = tree
  out['proof bytes'] = proof.length
  time('check a path', 2000, () => check(root, path, proof))
  // As a page does it: a new state that shares what stayed the same
  const next = { rows: { ...rows, [key(5)]: { n: 1, to: 'me' } } }
  time('compare and change 1', 5, () => { tree.next({ rows }, next).release() })
  tree.release()
  return out
}
