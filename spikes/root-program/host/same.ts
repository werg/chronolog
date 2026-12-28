/** Whether the root program decides as today's code does, on random rights; and a few cases that have a known answer. */
import { NEVER, PAGE, SIGNED_IN, ANYONE, type RoleDefinition } from '@chronolog/authority'
import { Tree } from '@chronolog/state-tree'
import { Machine, HOST_HASH, HOST_NODES, MEMO, ROOTS, WHY } from './kernel.ts'
import { modules } from './modules.ts'
import { CREATOR_KEY, conditionRow, doorState, idOf, inputOf, pageOf, rootState, rowsOf, said, today, topicRow, word, workState, type Key, type Page, type Write } from './page.ts'
import { cborBytes, keyOf, mapOf, Nodes } from './tree.ts'

let seed = Number(process.argv[2] ?? 1)
const random = (n: number): number => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) % n }
const pick = <T>(xs: readonly T[]): T => xs[random(xs.length)]!
const some = <T>(xs: readonly T[], most: number): T[] => Array.from({ length: random(most + 1) }, () => pick(xs))

const TOPICS = ['a', 'a/b', 'a/b/c', 'a/d', 'e', 'e/f'], PLACES = [...TOPICS, 'a/*', 'a/b/*', 'e/*'], GROUPS = ['grp:g', 'grp:h', 'grp:i', 'grp:j']
const TIMES = [10, 20, 30], CAPS = ['read', 'write', 'introduce', 'bind', 'govern', 'moderate', 'shop.sell'], ROLES = ['owner', 'admin', 'writer', 'reader']
const until = (): number | undefined => (random(3) === 0 ? pick(TIMES) : undefined)
/** `own`: roles beside the standard ones, some of which govern without having all the rest. */
function randomPage(own: boolean): Page {
  const roles: RoleDefinition[] = own ? ['x', 'y'].map(name => ({ name, label: name, caps: [...new Set(some(CAPS, 4))].sort() })) : []
  const names = [...ROLES, ...roles.map(r => r.name)]
  const keys: Key[] = [CREATOR_KEY, ...Array.from({ length: 6 }, (_, i): Key => ({ id: idOf(i), ...(i < 5 ? { account: `a${i % 4}` } : {}), ...(random(12) === 0 ? { state: pick(['revoked', 'banned'] as const) } : {}) }))]
  const people = ['acct:a0', 'acct:a1', 'acct:a2', 'acct:a3', `pid:${idOf(5)}`, `pid:${idOf(0)}`, `pid:${idOf(9)}`]
  const seen = new Set<string>(), once = <T extends readonly unknown[]>(rows: T[], by: number): T[] => rows.filter(r => { const k = r.slice(0, by).join(); return seen.has(k) ? false : (seen.add(k), true) })
  return {
    keys, roles, gone: random(6) === 0 ? { [pick(['a1', 'a2'])]: pick(['removed', 'banned'] as const) } : {},
    cuts: [...new Set(some(PLACES, 2))].map(p => `topic:${p}`),
    grants: once(Array.from({ length: 2 + random(7) }, () => [pick([...people, ...GROUPS, ...GROUPS, SIGNED_IN, ANYONE]), pick(names), random(2) === 0 ? PAGE : `topic:${pick(PLACES)}`, until()] as const), 3) as Page['grants'],
    // A group only goes into a later one: no circles
    members: once(Array.from({ length: 2 + random(8) }, () => { const g = random(4); return [GROUPS[g]!, pick([...people, ...people, SIGNED_IN, ...GROUPS.slice(0, g)]), until()] as const }), 2).map(([g, m, u]) => (u === undefined ? [g, m] : [g, m, u]) as Page['members'][number]),
  }
}

interface Setup { readonly root: Machine; readonly state: Uint8Array }
const setup = (page: Page, mode: number, bring: 'node' | 'path' = 'path', more: Parameters<typeof rootState>[1] = [], anyRow = false): Setup => {
  const nodes = new Nodes(), work = workState(nodes, 4)
  const state = rootState(nodes, [...rowsOf(page, anyRow), ...more], TOPICS.map(t => topicRow(t, work)))
  const root = new Machine(modules.root, nodes, mode, bring)
  root.below = new Machine(modules.work, nodes, mode, bring)
  return { root, state }
}
const show = (page: Page): string => JSON.stringify(page, (_, v: unknown) => (typeof v === 'string' ? v.replace(/^(pid:)?([0-9a-f]{6})[0-9a-f]{58}$/u, '$1$2') : v))

const cases = Number(process.argv[3] ?? 400)
for (const own of [false, true]) {
  let asked = 0, yeses = 0, others = 0, apart = 0
  const differ: string[] = []
  for (let c = 0; c < cases; c++) {
    const page = randomPage(own), view = await today(page)
    CAPS.forEach(word)
    const mode = pick([HOST_NODES, HOST_NODES | MEMO, 0, HOST_HASH]), bring = pick(['node', 'path'] as const)
    const { root, state } = setup(page, mode, bring), other = setup(page, mode, bring, [], true)
    for (let i = 0; i < 24; i++) {
      const w: Write = { by: pick([...page.keys.map(k => k.id), idOf(8), idOf(9)]), at: pick([5, 10, 11, 20, 25, 30, 31]), cap: pick(CAPS), topic: pick(TOPICS) }
      const old = view.can(w.by, w.cap, w.topic, w.at), { yes, why } = said(root.step(inputOf(state, w)))
      asked++
      if (old) yeses++
      if (!yes && ![2, 3, 4].includes(why)) throw new Error(`refused for ${WHY[why]}`)
      if (said(other.root.step(inputOf(other.state, w))).yes !== yes) others++
      if (yes === old) continue
      // The one difference there should be: they govern the page and hold the power above a cut, but not both through one set. Without the cut, today says yes too
      if (yes && view.can(w.by, 'govern', PAGE, w.at) && (await today({ ...page, cuts: [] })).can(w.by, w.cap, w.topic, w.at)) apart++
      else differ.push(`${yes ? 'new yes, today no' : 'new no, today yes'} (${WHY[why]}): ${JSON.stringify({ ...w, by: w.by.slice(0, 6) })} on ${show(page)}`)
    }
  }
  console.log(`${own ? 'with roles of the page itself' : 'with the standard roles'}: ${asked} questions on ${cases} pages, today ${yeses} yes; ${apart} differ because \`govern\` and the power come through different sets, ${differ.length} otherwise`)
  console.log(`   "visitor" ended by a row anywhere, and not only by one on the page, would decide ${others} otherwise`)
  if (differ.length > 0) { console.log(differ[0]); process.exitCode = 1 }
}

// Known answers
let done = 0
const equal = (a: unknown, b: unknown, what: string): void => { if (a !== b) throw new Error(`${what}: ${String(a)}, not ${String(b)}`); done++ }
const [ann, ben, cat, dan] = [idOf(0), idOf(1), idOf(2), idOf(3)] as const
const trio: Page = { keys: [CREATOR_KEY, ...[ann, ben, cat, dan].map((id, i) => ({ id, account: ['ann', 'ben', 'cat', 'ann'][i]! }))], grants: [['grp:team', 'writer', PAGE]], members: ['ann', 'ben', 'cat'].map(a => ['grp:team', `acct:${a}`] as const), cuts: [] }
const TEAM = 16 // the first set that a page names
for (const mode of [0, HOST_NODES, HOST_NODES | MEMO, HOST_NODES | HOST_HASH, HOST_NODES | ROOTS]) {
  const { root, state } = setup(trio, mode, 'path', [conditionRow('a', ['write'], [[2, TEAM]]), conditionRow('e/*', ['write'], [])])
  const ask = (w: Omit<Write, 'at' | 'cap'>): string => { const s = said(root.step(inputOf(state, { at: 5, cap: 'write', ...w }))); return s.yes ? `yes ${s.facts}` : WHY[s.why]! }
  equal(ask({ by: ann, topic: 'e' }), 'yes 1', `mode ${mode}: a member writes`)
  equal(ask({ by: ann, topic: 'e', unsigned: true }), 'not signed', `mode ${mode}: without the fact of the signature`)
  equal(ask({ by: idOf(7), topic: 'e' }), 'no power', `mode ${mode}: a stranger`)
  equal(ask({ by: ann, topic: 'a/b' }), 'condition', `mode ${mode}: two have to agree, one does`)
  equal(ask({ by: ann, topic: 'a/b', along: [dan] }), 'condition', `mode ${mode}: another key of the same person`)
  equal(ask({ by: ann, topic: 'a/b', along: [ben] }), 'yes 3', `mode ${mode}: two people, and both signatures are named`)
  equal(ask({ by: ann, topic: 'a/b', along: [ben, cat] }), 'yes 3', `mode ${mode}: a third isn't needed, and isn't named`)
  equal(ask({ by: CREATOR_KEY.id, topic: 'e/f' }), 'condition', `mode ${mode}: sealed, also for the owner`)
  equal(ask({ by: ann, topic: 'zz' }), 'no topic', `mode ${mode}: a topic that isn't there`)
  equal(ask({ by: ann, topic: 'e', fuel: 10 }), 'fuel', `mode ${mode}: more fuel than the entry names`)
}
// Roots: the tree is that of rust/core/tree, and what the modules write is what a whole build gives
{
  const nodes = new Nodes(), rows = rowsOf(pageOf(100)), tree = Tree.of(new Map(rows.map(r => [keyOf(r), r.value])))
  equal(Buffer.from(mapOf(nodes, rows)).toString('hex'), Buffer.from(tree.root).toString('hex'), 'the rows have the root that chronolog/state-tree/v1 gives them')
  void cborBytes
}
for (const levels of [1, 2]) {
  const page = pageOf(100), nodes = new Nodes(), empty = workState(nodes, 8), names = Array.from({ length: 20 }, (_, i) => `rooms/${i}`), rights = rowsOf(page)
  const whole = (works: Uint8Array[]): Uint8Array => {
    const topics = names.map((n, i) => topicRow(n, works[i]!))
    return rootState(nodes, rights, levels === 1 ? topics : [topicRow('rooms', doorState(nodes, page, topics))])
  }
  let state = whole(names.map(() => empty))
  const root = new Machine(modules.root, nodes, HOST_NODES | ROOTS), door = new Machine(modules.door, nodes, HOST_NODES | ROOTS), work = new Machine(modules.work, nodes, HOST_NODES | ROOTS)
  root.below = levels === 1 ? work : door
  door.below = work
  const sums = names.map(() => new Array<number>(8).fill(0))
  for (let i = 0; i < 500; i++) {
    const topic = random(20), account = random(8), n = random(100), w = { by: page.keys[1 + random(99)]!.id, at: 5, cap: 'write', topic: names[topic]!, account, n }
    const input = inputOf(state, w), s = said(i % 2 === 0 ? root.step(input) : root.phases(input))
    if (!s.yes) throw new Error(WHY[s.why])
    sums[topic]![account]! += n
    if (s.result !== BigInt(sums[topic]![account]!)) throw new Error('sum')
    state = s.root
  }
  const { Out, accountKey } = await import('./page.ts')
  const works = sums.map(of => mapOf(nodes, of.map((n, i) => ({ table: 1, key: accountKey(i), value: new Out().u64(n).done() }))))
  equal(Buffer.from(state).toString('hex'), Buffer.from(whole(works)).toString('hex'), `after 500 writes through ${levels} kernel${levels > 1 ? 's' : ''} the root is that of a whole build`)
}
console.log(`${done} known answers are right`)
void NEVER
