import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { noRows } from '@chronolog/kernel'
import { expect, it } from 'vitest'
import { guestLimitsOf } from '../../peer-session/src/datalog-authority.js'
import { DomainTree } from '../../peer-session/src/domain-tree.js'
import { guestQuotaExcluded, type GuestQuotaItem } from '../../peer-session/src/log-guest-quota.js'
import { type FoldedEntry, type LogRows, logRowsAfter, NO_LOG_ROWS } from '../../peer-session/src/log-rows.js'

const idOf = (i: number) => i.toString(16).padStart(64, '0')
/** What a domain says of itself as of now. */
const NOW = { withdrawn: 2, chain: null }
const limits = guestLimitsOf({ windowMs: 1_000, perKey: 3, perLog: 6, newKeyMs: 700, perNewKey: 1 })

/** Entries in the order of a fold: some written in authored order, then batches whose cuts only rise. */
const folds = fc.record({ steps: fc.array(fc.record({ dt: fc.integer({ min: 0, max: 900 }), key: fc.integer({ min: 0, max: 3 }), size: fc.integer({ min: 1, max: 4 }) }), { maxLength: 40 }), ordered: fc.integer({ min: 0, max: 40 }) }).map(({ steps, ordered }) => {
  const out: FoldedEntry[] = []
  let t = 10_000
  for (const [i, { dt, key, size }] of steps.entries()) {
    // A batch takes nothing dated before the orderer's time began
    t += i === ordered ? dt + 501 : dt
    if (i < ordered) { out.push({ id: idOf(out.length + 1), t, guest: key === 0 ? null : { t, key: idOf(key), account: key === 1 ? 'someone' : null, bytes: 100, limits } }); continue }
    const floorMs = t - 500, reachedMs = floorMs - 1
    for (let n = 0; n < size; n++) out.push({ id: idOf(out.length + 1), t: floorMs + (n * 137) % 500, guest: null, batch: { reachedMs } })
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

it('keeps every guest write that the limits of a later one still look at', async () => {
  await fc.assert(fc.asyncProperty(folds, fc.integer({ min: 0, max: 3_000 }), fc.integer({ min: 1, max: 3 }), async (entries, later, key) => {
    const own = entries.filter(e => e.batch === undefined), last = own.at(-1)?.t ?? 10_000
    const next: GuestQuotaItem = { id: 'f'.repeat(64), t: last + later, key: idOf(key), account: null, bytes: 100, limits }
    const decided = (rows: Iterable<readonly [string, FoldedEntry['guest']]>): GuestQuotaItem[] => [...rows].flatMap(([id, g]) => g === null ? [] : [{ id, ...g, decided: true as const }])
    const rows = logRowsAfter(NO_LOG_ROWS, own, NOW)
    expect(guestQuotaExcluded([...decided(rows.guests), next])).toEqual(guestQuotaExcluded([...decided(own.map(e => [e.id, e.guest])), next]))
  }), { numRuns: 300 })
})
