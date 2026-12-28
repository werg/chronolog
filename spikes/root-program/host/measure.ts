/** What an ordinary write costs through the root program, against today's code on the same rights. All in µs for one write; one run takes about a minute. */
import { authorityCounters, resetAuthorityCounters } from '@chronolog/authority'
import { loadavg } from 'node:os'
import { Machine, HOST_HASH, HOST_NODES, MEMO, ROOTS, UNCHECKED, WHY, type Bring } from './kernel.ts'
import { bytesOf, metered, set } from './modules.ts'
import { CREATOR_KEY, doorState, inputOf, pageOf, rootState, rowsOf, said, today, topicRow, WHO, Out, workState, type Write } from './page.ts'
import { mapOf, Nodes, record } from './tree.ts'

const ROUNDS = Number(process.argv[2] ?? 15), WRITES = 1000, ROOMS = 1000, SIZES = (process.argv[3] ?? '1,100,10000').split(',').map(Number)
const now = (): number => performance.now()
interface Spread { readonly median: number; readonly low: number; readonly high: number }
const spread = (xs: number[]): Spread => { const s = [...xs].sort((a, b) => a - b), at = (q: number): number => s[Math.min(s.length - 1, Math.floor(q * s.length))]!; return { median: at(0.5), low: at(0.1), high: at(0.9) } }
const f = (n: number): string => n.toFixed(n < 10 ? 2 : n < 100 ? 1 : 0)
const text = ({ median, low, high }: Spread): string => `${f(median)} (${f(low)}–${f(high)})`
const line = (...cells: unknown[]): void => console.log(cells.join(' | '))
let sink = 0
/** One round is all writes once; the time of one write in each round. */
function timed(n: number, round: () => void, rounds = ROUNDS): Spread {
  for (let i = 0; i < 4; i++) round()
  return spread(Array.from({ length: rounds }, () => { const t = now(); round(); return (now() - t) * 1000 / n }))
}
let seed = 7
const random = (n: number): number => { seed = Math.imul(seed ^ seed >>> 15, 0x2c1b3c6d) + 0x9e3779b9 | 0; return (seed >>> 0) % n }

const plain = set(false), meter = set(true)
console.log(`node ${process.version}, load at the start ${loadavg().map(f).join(' ')}; ${ROUNDS} rounds of ${WRITES} writes; median (10%–90%), µs a write`)
type Level = 1 | 2 | 'rights twice'
for (const people of SIZES) {
  const page = pageOf(people), nodes = new Nodes(), work = workState(nodes, 1), rooms = Array.from({ length: ROOMS }, (_, i) => topicRow(`rooms/${i}`, work)), rights = rowsOf(page)
  const states: Record<Level, Uint8Array> = {
    1: rootState(nodes, rights, rooms), 2: rootState(nodes, rights, [topicRow('rooms', doorState(nodes, page, rooms))]),
    'rights twice': rootState(nodes, rights, [topicRow('rooms', rootState(nodes, rights, rooms))]),
  }
  const writes = Array.from({ length: WRITES }, (): Write => ({ by: page.keys[random(people)]!.id, at: 5, cap: 'write', topic: `rooms/${random(ROOMS)}` }))
  const chain = (level: Level, mode: number, modules = plain, bring: Bring = 'path'): Machine[] => {
    const all = (level === 1 ? [modules.root, modules.work] : level === 2 ? [modules.root, modules.door, modules.work] : [modules.root, modules.root, modules.work]).map(m => new Machine(m, nodes, mode, bring))
    all.forEach((m, i) => { m.below = all[i + 1] ?? null })
    return all
  }
  console.log(`\n## ${people} people: ${rights.length} rows of rights, ${nodes.count} nodes in all states here (${(nodes.bytes / 1e6).toFixed(1)} MB)`)

  // Today
  const view = await today(page), first = now()
  view.can(writes[0]!.by, 'write', 'rooms/1', 5)
  const firstMs = now() - first
  resetAuthorityCounters()
  for (const w of writes) if (!view.can(w.by, w.cap, w.topic, w.at)) throw new Error('today refuses')
  const lookups = authorityCounters.lookups / WRITES
  const old = timed(WRITES, () => { for (const w of writes) sink += +view.can(w.by, w.cap, w.topic, w.at) })
  const entries = writes.map(w => ({ by: w.by }) as never)
  const rest = timed(WRITES, () => { for (const [i, w] of writes.entries()) sink += +(view.guest(entries[i]!, w.topic, '/', w.at, w.at) === undefined) + +(view.account(w.by, w.at) === undefined) + +(view.approved(entries[i]!, w.topic, w.at, '/') === undefined) })
  line('today: can', text(old), `${lookups} lookups`)
  line('today: guest, account, approved', text(rest))
  line('today: the first right on a device that has the rules', `${f(firstMs * 1000)}`)

  for (const level of (people === 1 ? [1, 2] : [1, 2, 'rights twice']) as Level[]) {
    const state = states[level], inputs = writes.map(w => inputOf(state, w))
    console.log(`\n### ${level === 1 ? 'the root and a topic' : level === 2 ? 'the root, a kernel with one condition, a topic' : 'the root, the whole rights once more, a topic'}`)
    const check = (all: Machine[]): Machine[] => { for (const i of inputs) { const s = said(all[0]!.step(i)); if (!s.yes) throw new Error(WHY[s.why]) } return all }
    const warm = (name: string, mode: number, modules = plain, phases = false): Spread => {
      const all = check(chain(level, mode, modules)), root = all[0]!
      all.forEach(m => m.clearCounts())
      for (const i of inputs) root.step(i)
      const c = all.map(m => m.counts()), sum = (k: 'hashes' | 'steps' | 'rows' | 'kept'): string => c.map(x => (x[k] / WRITES).toFixed(1)).join('+')
      const t = timed(WRITES, phases ? () => { for (const i of inputs) sink += root.phases(i)[0]! } : () => { for (const i of inputs) sink += root.step(i)[0]! })
      line(`warm: ${name}`, text(t), `rows ${sum('rows')}, kept ${sum('kept')}, steps ${sum('steps')}, hashes ${sum('hashes')}`)
      return t
    }
    const base = warm('hash inside', HOST_NODES)
    warm('hash by the host', HOST_NODES | HOST_HASH)
    const kept = warm('hash inside, places of rows kept', HOST_NODES | MEMO)
    if (level === 1) warm('the same, the host calls admit, topic, settle', HOST_NODES | MEMO, plain, true)
    warm('metered', HOST_NODES, meter)
    warm('metered, places kept', HOST_NODES | MEMO, meter)

    // Every write puts its new root into the state
    for (const [name, mode, modules] of [['a new root after every write', HOST_NODES, plain], ['a new root, places kept', HOST_NODES | MEMO, plain], ['a new root, metered', HOST_NODES, meter]] as const) {
      const all = check(chain(level, mode | ROOTS, modules)), root = all[0]!, times: number[] = [], keeps: number[] = []
      for (let round = 0; round < Math.min(ROUNDS, 12) + 2; round++) {
        all.forEach(m => { m.x.forget(); m.set(mode) })
        for (const i of inputs) root.step(i)
        all.forEach(m => { m.x.fresh(); m.set(mode | ROOTS) })
        let state_ = state
        const t = now()
        for (const i of inputs) { i.set(state_); const s = root.step(i); state_ = s.slice(14, 46) }
        const t1 = now()
        const copied = all.map(m => m.u8.slice(...m.freshRange()))
        sink += copied.length
        if (round > 1) { times.push((t1 - t) * 1000 / WRITES); keeps.push((now() - t1) * 1000 / WRITES) }
        for (const i of inputs) i.set(state)
      }
      line(`warm: ${name}`, text(spread(times)), `and ${text(spread(keeps))} to copy the new nodes out`)
    }

    // Cold: the modules are compiled and warm, but have no node
    for (const [name, mode, bring] of [
      ['a host call for each node', HOST_NODES, 'path'], ['called again for each node', 0, 'node'], ['called again for each way', 0, 'path'],
      ['a host call for each node, hash by the host', HOST_NODES | HOST_HASH, 'path'], ['a host call for each node, unchecked', HOST_NODES | UNCHECKED, 'path'],
    ] as const) {
      const all = check(chain(level, mode, plain, bring)), root = all[0]!, times: number[] = []
      all.forEach(m => { m.clearCounts(); m.rounds = m.brought = m.asked = 0 })
      const n = 400
      for (let i = 0; i < n; i++) { for (const m of all) m.x.forget(); const t = now(); sink += root.step(inputs[i]!)[0]!; times.push((now() - t) * 1000) }
      const c = all.map(m => m.counts())
      line(`cold: ${name}`, text(spread(times)), `nodes ${c.map(x => (x.nodes / n).toFixed(0)).join('+')}, hashes ${c.map(x => (x.hashes / n).toFixed(0)).join('+')}, called again ${all.map(m => (m.rounds / n).toFixed(1)).join('+')}`)
    }

    // Where the time goes, warm
    if (level !== 'rights twice') for (const [name, mode, total] of [['nothing kept', HOST_NODES, base], ['places kept', HOST_NODES | MEMO, kept]] as const) {
      const all = check(chain(level, mode)), root = all[0]!, input = inputs[0]!, len = input.length
      const cross = timed(WRITES, () => { for (let i = 0; i < WRITES; i++) { root.put(input); sink += root.x.nothing(len) + root.answer(64)[0]! } }).median * all.length
      const price = timed(1, () => { sink += root.x.spin(20000) }).median / 20000
      all.forEach(m => m.clearCounts())
      for (const i of inputs) root.step(i)
      const hashes = all.reduce((n, m) => n + m.counts().hashes, 0) / WRITES * price
      all.forEach(m => m.clearCounts())
      let reads = 0
      for (let r = 0; r < 3; r++) for (const i of inputs) { root.step(i); for (const m of all) { const t = now(); for (let k = 0; k < 20; k++) sink += m.x.again(); reads += (now() - t) * 1000 / 20 } }
      reads /= 3 * WRITES
      // `again` hashes each place anew; that is under hashing already
      const placeHashes = mode & MEMO ? 0 : all.reduce((n, m) => n + m.counts().rows, 0) / (3 * WRITES * 21) * price
      const reading = Math.max(0, reads - placeHashes)
      line(`split, ${name}`, `crossing ${f(cross)}, reading ${f(reading)}, hashing ${f(hashes)} (${(price * 1000).toFixed(0)} ns each), deciding and the rest ${f(total.median - cross - reading - hashes)}`)
    }
  }

  // One right changes, then ten writes
  if (people > 1) {
    const [root] = chain(1, HOST_NODES | MEMO) as [Machine], topicsTop = mapOf(nodes, rooms), inputs = writes.map(w => inputOf(states[1], w)), times: number[] = []
    let top = mapOf(nodes, rights)
    for (const i of inputs) root.step(i)
    const person = rights.filter(r => r.table === WHO && r.key[0] === 2)
    for (let round = 0; round < 60; round++) {
      const row = person[random(person.length)]!, value = Uint8Array.from(row.value), some = inputs.slice(round * 10, round * 10 + 10)
      value[0]! ^= 64
      const t = now()
      top = root.commit(top, WHO, [[row.key, value]])
      root.keep()
      const state = record(nodes, top, topicsTop)
      for (const i of some) { i.set(state); sink += root.step(i)[0]! }
      times.push((now() - t) * 1000)
    }
    line('one right changes, then ten writes: all of it', text(spread(times)))
  }
}

console.log('\n## The modules')
const fresh = (b: Uint8Array): Uint8Array<ArrayBuffer> => { const id = new TextEncoder().encode(`${Math.random()}`.slice(0, 18).padEnd(18)); return Uint8Array.from([...b, 0, id.length + 2, 1, 0x78, ...id]) }
const { gzipSync } = await import('node:zlib')
const page = pageOf(10000), nodes = new Nodes(), state = rootState(nodes, rowsOf(page), [topicRow('rooms', workState(nodes, 1))])
const input = inputOf(state, { by: page.keys[77]!.id, at: 5, cap: 'write', topic: 'rooms' })
for (const name of ['root', 'door', 'work'] as const) for (const profile of ['release', 'small']) {
  const bytes = bytesOf(name, profile), with_ = metered(bytes)
  line(`${name}, ${profile === 'release' ? 'fast' : 'small'}`, `${bytes.length} bytes, gzip ${gzipSync(bytes).length}, metered ${with_.length}`)
}
for (const [name, make] of [['plain', (b: Uint8Array) => b], ['metered', metered]] as const) {
  const bytes = make(bytesOf('root')), ms = (run: () => void): Spread => spread(Array.from({ length: 25 }, () => { const t = now(); run(); return (now() - t) * 1000 }))
  const compile = ms(() => { new WebAssembly.Module(fresh(bytes)) }), m = new WebAssembly.Module(fresh(bytes)), worker = new Machine(plain.work, nodes, HOST_NODES)
  const instance = ms(() => { new Machine(m, nodes, HOST_NODES) })
  const start = ms(() => { const one = new Machine(new WebAssembly.Module(fresh(bytes)), nodes, HOST_NODES); one.below = worker; sink += one.step(input)[0]! })
  const again = ms(() => { const one = new Machine(m, nodes, HOST_NODES); one.below = worker; sink += one.step(input)[0]! })
  line(`root, ${name}`, `compile ${text(compile)}, a new instance ${text(instance)}, compile to first answer among 10,000 ${text(start)}, new instance and first answer ${text(again)}`)
}
line('metering the root', text(spread(Array.from({ length: 25 }, () => { const t = now(); metered(bytesOf('root')); return (now() - t) * 1000 }))))
void CREATOR_KEY; void Out
console.log(`load at the end ${loadavg().map(f).join(' ')}${sink === 0.5 ? ' ' : ''}`)
