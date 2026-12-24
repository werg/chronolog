/**
 * What one payment costs each device while many vote together (docs/FINALITY.md, "Votes by tag"): sessions of all voters in one process, each linked to
 * those 1, 2, 4, … further on the ring of ids, as a page's mesh does. Bytes and work are measured. How long a payment takes isn't: that is as many exchanges as
 * it is hops to everybody and back, over links that take no time here.
 *
 *   npx tsx bench/many-voters.bench.ts 24 100 200
 */
import { bytesToHex } from '@chronolog/canonical'
import { decodeAnyEntry } from '@chronolog/kernel'
import { all, linkedSessions, write } from '../packages/peer-session/src/linked-sessions.fixture.js'

const PAYMENTS = 5, TOGETHER = 20
// What the sessions wait for by the clock on the wall doesn't keep a process alive
const awake = setInterval(() => {}, 1_000)
/** What an open vote says, by the names of its parts. */
const partsOf = (vote: Uint8Array): string[] => { const entry = decodeAnyEntry(vote); return 'parts' in entry ? entry.parts.map(([name]) => String(name).split('/')[0]!) : [] }
for (const n of process.argv.slice(2).map(Number)) {
  const began = Date.now(), near = (a: number, b: number) => { const d = Math.min((a - b + n) % n, (b - a + n) % n); return (d & (d - 1)) === 0 }
  const { devices, until, sent } = await linkedSessions(n, 0, near, {}, ['one', 'two', ...Array.from({ length: TOGETHER }, (_, i) => `account-${i}`)]), links = devices.reduce((sum, d) => sum + d.stops.size, 0) / n
  const counted = (from: number) => {
    const bytes: Record<string, number> = {}
    for (const { message: { t }, bytes: b } of sent) bytes[t] = (bytes[t] ?? 0) + b / n
    const most = new Map<string, number>()
    for (const { from: { id }, bytes: b } of sent) most.set(id, (most.get(id) ?? 0) + b)
    const signed: Record<string, number> = {}, seen = new Set<string>()
    for (const { message: m } of sent) if (m.t === 'votes') for (const v of m.votes) {
      const name = bytesToHex(v.subarray(-64)), kind = `${String(m.d)}: ${partsOf(v).filter(p => p !== 'after' && p !== 'under').join(' ')}`
      if (!seen.has(name)) { seen.add(name); signed[kind] = (signed[kind] ?? 0) + 1 }
    }
    sent.length = 0
    return { kB: Math.round(Object.values(bytes).reduce((a, b) => a + b, 0) / 100) / 10, mostKB: Math.round(Math.max(...most.values()) / 100) / 10, byKind: Object.fromEntries(Object.entries(bytes).map(([t, b]) => [t, Math.round(b / 100) / 10])), signed, cpuMs: Math.round((process.cpuUsage().user / 1000 - from) / n) }
  }
  const cpu = () => process.cpuUsage().user / 1000
  sent.length = 0
  let from = cpu()
  // In steps of 10 ms until all have it as in: with a step longer than an exchange may take, voters would think it lost and agree in rounds
  const settle = async (...ids: string[]) => { await until(all(devices, 'accepted', ...ids), 10); return () => until(all(devices, 'final', ...ids), 1_000) }
  const first = await settle(await write(devices[0]!, 'one', 'first'))
  console.log(JSON.stringify({ n, links, openedS: Math.round((Date.now() - began) / 1000), what: 'the first one, signed, with the keys of every two', ...counted(from) }))
  await first()
  sent.length = 0
  const byTag: ReturnType<typeof counted>[] = []
  for (let i = 0; i < PAYMENTS; i++) {
    from = cpu()
    const id = await write(devices[(i * 7) % n]!, 'one', `x${i}`)
    await until(all(devices, 'accepted', id), 10)
    byTag.push(counted(from))
  }
  const of = (f: (x: (typeof byTag)[number]) => number) => byTag.map(f).sort((a, b) => a - b)[PAYMENTS >> 1]
  console.log(JSON.stringify({ n, what: `each of ${PAYMENTS} that follow, until all have it as in (median)`, kB: of(x => x.kB), mostKB: of(x => x.mostKB), cpuMs: of(x => x.cpuMs), byKind: byTag[2]!.byKind }))
  // Each in an account of its own, and by a device of its own as far as there are so many
  from = cpu()
  const together = await Promise.all(Array.from({ length: TOGETHER }, (_, i) => write(devices[(i * 5) % n]!, `account-${i}`, 'y')))
  await until(all(devices, 'accepted', ...together), 10)
  const load = counted(from)
  console.log(JSON.stringify({ n, what: `each of ${TOGETHER} at the same moment, in accounts of their own`, kB: Math.round(load.kB / TOGETHER * 10) / 10, mostKB: Math.round(load.mostKB / TOGETHER * 10) / 10, cpuMs: Math.round(load.cpuMs / TOGETHER), byKind: load.byKind, signed: load.signed }))
  const last = await settle(await write(devices[1]!, 'two', 'last'))
  sent.length = 0
  from = cpu()
  await last()
  console.log(JSON.stringify({ n, what: 'the closing that settles all of them for good: once in each closing interval that has a payment', ...counted(from), rssMB: Math.round(process.memoryUsage().rss / 2 ** 20) }))
  for (const d of devices) await d.session.close()
}
clearInterval(awake)
