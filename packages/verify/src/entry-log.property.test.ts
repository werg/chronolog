import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { principalIdSync, bytesToHex, hexToBytes } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { encodeSentEntry, entryContents, entryCopy, entryId, entryRoot, sealEntries, type EntryPart } from '@chronolog/kernel'
import { DEFAULT_DOMAIN_PRIVACY } from '../../peer-session/src/domain-records.js'
import { EntryLogs, sealFor, votesDomain, votesRecord, type KeptEntry } from '../../peer-session/src/entry-log.js'
import type { DomainRecord } from '../../peer-session/src/log-session-types.js'

const LOG = 'aa'.repeat(32), GROUP = 'bb'.repeat(32), DOMAIN = votesDomain('team'), KEY = new Uint8Array(32).fill(7)
const record = votesRecord({ domain: 'team', topics: [], isDefaultDomain: false, lane: 'authored-order', privacy: { ...DEFAULT_DOMAIN_PRIVACY, content: { group: GROUP } }, uses: [] } as unknown as DomainRecord)
const authors = [1, 2, 3].map(n => { const seed = new Uint8Array(32).fill(n); return { seed, key: mldsa65PublicKeyFromSeedSync(seed) } })

/** Entry `n` by one of the authors, sealed for epoch 1: genuine, or with a signature of another author. */
async function made(n: number, author: number, genuine: boolean) {
  const head = { log: hexToBytes(LOG), domain: DOMAIN, by: principalIdSync(authors[author]!.key), at: 1_000 + n }, seed = new Uint8Array(32).fill(n), parts: EntryPart[] = [['request', String(n)]]
  const root = entryRoot(seed, parts), id = entryId(head, root), sealing = await sealFor(GROUP, 1, KEY, entryContents(seed, parts), id)
  const [seal] = sealEntries([entryCopy(id, sealing)], authors[genuine ? author : (author + 1) % 3]!.seed)
  return { id: bytesToHex(id), genuine, author, bytes: encodeSentEntry({ head, root, content: null, sealing, seal: seal! }) }
}

/** A device over a store: what it knows grows, and it can be started again. */
function device() {
  const known = new Set<number>(), store = new Map<string, KeptEntry>(), state = { key: false, now: 0 }, told: string[] = []
  const start = () => {
    const logs = new EntryLogs({
      logId: LOG, record: () => record, learn: () => undefined, again: () => undefined, held: () => undefined, unreadable: () => undefined, coming: () => Promise.resolve(), judge: () => Promise.resolve('take'), ready: () => Promise.resolve(), behind: () => false, settled: () => false,
      keyOf: by => authors.find((a, i) => known.has(i) && bytesToHex(principalIdSync(a.key)) === (typeof by === 'string' ? by : bytesToHex(by)))?.key ?? null,
      seedOf: () => null, groupKey: () => Promise.resolve(state.key ? KEY : null), newestKey: () => null, isFuture: (_, at) => at > state.now,
      keep: row => { store.set(row.copy, row) }, drop: row => { store.delete(row.copy) }, tried: () => Promise.resolve(new Set<string>()), stored: () => Promise.resolve(), taken: () => Promise.resolve(),
    })
    logs.on((_, entries) => { told.push(...entries.map(e => e.id)) })
    return logs
  }
  return { known, store, state, told, start }
}

const step = fc.oneof(
  { weight: 6, arbitrary: fc.record({ kind: fc.constant('take' as const), which: fc.array(fc.nat(9), { minLength: 1, maxLength: 4 }), from: fc.constantFrom('peer' as const, 'service' as const) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('learn' as const), author: fc.nat(2) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constantFrom('key' as const, 'time' as const, 'start' as const) }) },
)

describe('entries as a device keeps them', () => {
  it('whatever comes when, a device ends with the genuine ones it got, each told once a start, and no false one is ever given on', async () => {
    const entries = await Promise.all(Array.from({ length: 10 }, (_, n) => made(n, n % 3, n % 4 !== 3)))
    await fc.assert(fc.asyncProperty(fc.array(step, { maxLength: 25 }), async steps => {
      const d = device(), got = new Set<number>()
      let logs = d.start()
      const row = (n: number): KeptEntry => ({ domain: DOMAIN, label: GROUP, id: '', copy: '', at: 0, entry: entries[n]!.bytes })
      for (const s of steps) {
        if (s.kind === 'take') { for (const n of s.which) got.add(n); await logs.take(DOMAIN, s.which.map(row), s.from) }
        else if (s.kind === 'learn') { d.known.add(s.author); await logs.lookAgain() }
        else if (s.kind === 'key') { d.state.key = true; await logs.lookAgain() }
        else if (s.kind === 'time') { d.state.now = 5_000; await logs.lookAgain() }
        else { logs = d.start(); d.told.length = 0; await logs.take(DOMAIN, [...d.store.values()], 'store') }
        const given = logs.bytes(DOMAIN, logs.items(DOMAIN).map(i => i.id)).map(bytesToHex)
        expect(given.sort()).toEqual([...got].filter(n => entries[n]!.genuine && d.known.has(entries[n]!.author) && 1_000 + n <= d.state.now).map(n => bytesToHex(entries[n]!.bytes)).sort())
        expect(new Set(d.told).size).toBe(d.told.length)
      }
      for (const n of [0, 1, 2]) d.known.add(n)
      Object.assign(d.state, { key: true, now: 5_000 })
      await logs.lookAgain()
      const right = [...got].filter(n => entries[n]!.genuine).map(n => entries[n]!.id).sort()
      expect(logs.of(DOMAIN).map(e => e.id).sort()).toEqual(right)
      expect(d.told.slice().sort()).toEqual(right)
      expect(d.store.size).toBe(right.length)
    }), { numRuns: 40 })
  }, 60_000)
})
