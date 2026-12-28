/** Whether every device charges the same: with nodes at hand or none, asked for in either way, hashed here or there, in one call or three, and near the end of the fuel. */
import { Machine, HOST_HASH, HOST_NODES, MEMO, ROOTS, WHY, type Bring } from './kernel.ts'
import { set } from './modules.ts'
import { conditionRow, doorState, idOf, inputOf, pageOf, rootState, rowsOf, said, topicRow, workState, type Write } from './page.ts'
import { Nodes } from './tree.ts'

let seed = 3
const random = (n: number): number => { seed = Math.imul(seed ^ seed >>> 15, 0x2c1b3c6d) + 0x9e3779b9 | 0; return (seed >>> 0) % n }
const meter = set(true), page = pageOf(1000), nodes = new Nodes(), work = workState(nodes, 50)
const rooms = Array.from({ length: 50 }, (_, i) => topicRow(`rooms/${i}`, work))
// Team is the second set that the page names. In `vault` two have to agree, `rooms/3` is sealed
const rights = [...rowsOf(page), conditionRow('rooms/4', ['write'], [[2, 16]]), conditionRow('rooms/3', ['write'], [])]
const states = [rootState(nodes, rights, [...rooms, topicRow('vault', work)]), rootState(nodes, rights, [topicRow('rooms', doorState(nodes, pageOf(500), rooms))])]
interface Kind { readonly name: string; readonly mode: number; readonly cold: boolean; readonly bring?: Bring; readonly phases?: boolean }
const KINDS: readonly Kind[] = [
  { name: 'warm', mode: HOST_NODES, cold: false },
  { name: 'warm, places kept', mode: HOST_NODES | MEMO, cold: false },
  { name: 'warm, hash by the host', mode: HOST_NODES | HOST_HASH, cold: false },
  { name: 'cold, a host call for each node', mode: HOST_NODES, cold: true },
  { name: 'cold, called again for each node', mode: 0, cold: true, bring: 'node' },
  { name: 'cold, called again for each way', mode: MEMO, cold: true, bring: 'path' },
  { name: 'three calls, cold', mode: 0, cold: true, phases: true },
  { name: 'three calls, warm', mode: HOST_NODES | MEMO, cold: false, phases: true },
]
const known = page.keys.map(k => k.id), counter = (m: Machine): bigint => (m.x as unknown as { __chronolog_fuel: WebAssembly.Global })['__chronolog_fuel'].value as bigint
let compared = 0
const reasons = new Map<string, number>(), instructions = new Map<string, bigint>()
for (const [level, state] of states.entries()) {
  const machines = KINDS.map(k => {
    const all = (level === 0 ? [meter.root, meter.work] : [meter.root, meter.door, meter.work]).map(m => new Machine(m, nodes, k.mode | ROOTS, k.bring))
    all.forEach((m, i) => { m.below = all[i + 1] ?? null })
    return all
  })
  const compare = (w: Write): ReturnType<typeof said> => {
    const input = inputOf(state, w)
    let first = ''
    for (const [i, kind] of KINDS.entries()) {
      const all = machines[i]!, root = all[0]!
      if (kind.cold) for (const m of all) m.x.forget()
      const before = all.reduce((n, m) => n + counter(m), 0n)
      const answer = Buffer.from(kind.phases ? root.phases(input) : root.step(input)).toString('hex')
      instructions.set(kind.name, (instructions.get(kind.name) ?? 0n) + before - all.reduce((n, m) => n + counter(m), 0n))
      if (first === '') first = answer
      if (answer !== first) throw new Error(`${kind.name} answers otherwise than ${KINDS[0]!.name}, level ${level + 1}: ${JSON.stringify(w)}\n${first}\n${answer}`)
      compared++
    }
    const s = said(Buffer.from(first, 'hex'))
    reasons.set(s.yes ? 'yes' : WHY[s.why]!, (reasons.get(s.yes ? 'yes' : WHY[s.why]!) ?? 0) + 1)
    return s
  }
  for (let i = 0; i < 1500; i++) {
    const topic = random(12) === 0 ? (random(2) === 0 ? 'vault' : 'nowhere') : `rooms/${random(52)}`
    const w: Write = {
      by: random(10) === 0 ? idOf(5000 + i) : known[random(known.length)]!, at: 5, cap: random(8) === 0 ? 'bind' : 'write', topic, account: random(55), n: 1,
      unsigned: random(30) === 0, along: Array.from({ length: random(3) }, () => known[random(known.length)]!),
    }
    const { fuel, yes, why } = compare(w)
    if (fuel === 0) throw new Error('nothing charged')
    // With just that much it goes the same way; with one less, or any less, it is refused for that, and all of it is gone
    const same = compare({ ...w, fuel })
    if (same.yes !== yes || same.why !== why || same.fuel !== fuel) throw new Error('exactly enough')
    for (const less of [fuel - 1, random(fuel)]) { const s = compare({ ...w, fuel: less }); if (s.yes || WHY[s.why] !== 'fuel' || s.fuel !== less) throw new Error(`less than enough: ${JSON.stringify({ less, fuel, s })}`) }
  }
}
console.log(`${compared} answers compared byte for byte (yes or no, why, facts, fuel, new root): all alike. Outcomes: ${[...reasons].map(([r, n]) => `${r} ${n}`).join(', ')}`)
for (const [name, n] of instructions) console.log(`   ${name}: ${(Number(n) / (compared / KINDS.length)).toFixed(0)} units by counted instructions for one write`)
