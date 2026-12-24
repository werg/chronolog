import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { noRows } from '@chronolog/kernel'
import { expect, it } from 'vitest'
import { DomainTree } from '../../peer-session/src/domain-tree.js'
import { type FoldedEntry, type LogRows, logRowsAfter, NO_LOG_ROWS } from '../../peer-session/src/log-rows.js'

const idOf = (i: number) => i.toString(16).padStart(64, '0')
/** What a domain says of itself as of now. */
const NOW = { withdrawn: 2, chain: null }

/** Entries in the order of a fold: some written in authored order, then batches whose cuts only rise. */
const folds = fc.record({ steps: fc.array(fc.record({ dt: fc.integer({ min: 0, max: 900 }), size: fc.integer({ min: 1, max: 4 }) }), { maxLength: 40 }), ordered: fc.integer({ min: 0, max: 40 }) }).map(({ steps, ordered }) => {
  const out: FoldedEntry[] = []
  let t = 10_000
  for (const [i, { dt, size }] of steps.entries()) {
    // A batch takes nothing dated before the orderer's time began
    t += i === ordered ? dt + 501 : dt
    if (i < ordered) { out.push({ id: idOf(out.length + 1), t }); continue }
    const floorMs = t - 500, reachedMs = floorMs - 1
    for (let n = 0; n < size; n++) out.push({ id: idOf(out.length + 1), t: floorMs + (n * 137) % 500, batch: { reachedMs } })
  }
  return out
})

it('says the same whether the entries are folded at once or from a state in between', async () => {
  await fc.assert(fc.asyncProperty(folds, fc.array(fc.nat(100), { maxLength: 4 }), async (entries, cuts) => {
    const whole = logRowsAfter(NO_LOG_ROWS, entries, NOW)
    const at = [...new Set(cuts.map(c => c % (entries.length + 1)))].sort((a, b) => a - b)
    let rows: LogRows = NO_LOG_ROWS, last = 0
    for (const next of [...at, entries.length]) { rows = logRowsAfter(rows, entries.slice(last, next), NOW); last = next }
    expect(rows).toEqual(whole)
    // The same root, and the same rows read back from it
    const kept = new Map<string, { bytes: Uint8Array; links: readonly { hash: string; name: string }[] }>()
    const tree = new DomainTree(), { ref, nodes } = tree.save(noRows(), whole)
    for (const node of nodes) kept.set(node.hash, node as never)
    const read = async (hashes: readonly string[]) => hashes.map(hash => ({ hash, ...kept.get(hash)! })) as never
    const reader = new DomainTree(undefined, { all: read, here: read, bad: () => undefined })
    expect(await reader.log(ref)).toEqual(whole)
    expect((await reader.open(ref)).log).toEqual(whole)
    expect(bytesToHex(new DomainTree().root(noRows(), rows))).toBe(ref.root)
    tree.close()
    reader.close()
  }), { numRuns: 100 })
})
