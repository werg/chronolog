/**
 * 1,000 writes at once, to different topics and to one: what each reads and writes, how many have to wait for another, and how fast several threads are.
 * The threads run ahead on the state before all of them. Then one thread looks for those that read what an earlier one wrote, runs these again, and puts
 * the new values into the tree.
 */
import { loadavg } from 'node:os'
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads'
import { fileURLToPath } from 'node:url'
import { Machine, APART, HOST_NODES, MEMO, ROOTS } from './kernel.ts'
import { set } from './modules.ts'
import { accountKey, inputOf, pageOf, rowsOf, said, TOPIC, topicRow, topicValue, workState } from './page.ts'
import { mapOf, Nodes, record } from './tree.ts'

const N = 1000, PEOPLE = 10_000, ROUNDS = 21
type Kind = 'different topics' | 'one topic, different accounts' | 'one topic, one account, each reads it' | 'one topic, one account, only added to'
const KINDS: readonly Kind[] = ['different topics', 'one topic, different accounts', 'one topic, one account, each reads it', 'one topic, one account, only added to']
const topicOf = (kind: Kind, i: number): string => (kind === 'different topics' ? `rooms/${i}` : 'hot')
const accountOf = (kind: Kind, i: number): number => (kind === 'one topic, different accounts' ? i : 0)

interface Start { readonly parts: ReturnType<Nodes['parts']>; readonly inputs: Record<Kind, readonly Uint8Array[]> }
/** The root only reads; the topic gives its new root where it is the only one that writes there. */
function pair(nodes: Nodes, kind: Kind): Machine {
  const modules = set(false), root = new Machine(modules.root, nodes, HOST_NODES | MEMO)
  root.below = new Machine(modules.work, nodes, HOST_NODES | MEMO | (kind === 'different topics' ? ROOTS : 0))
  return root
}

if (!isMainThread) {
  const { parts, inputs } = workerData as Start, nodes = Nodes.from(parts), machines = new Map(KINDS.map(k => [k, pair(nodes, k)])), warm = new Set<string>()
  const run = (kind: Kind, from: number, to: number): Uint8Array => {
    const root = machines.get(kind)!, out = new Uint8Array(41 * (to - from))
    for (let i = from, at = 0; i < to; i++, at += 41) {
      const a = root.step(inputs[kind][i]!)
      out[at] = a[0]!
      // The new root of the topic below is in its own answer; the result is at the end of both
      out.set(root.below!.answer(46).subarray(14, 46), at + 1)
      out.set(a.subarray(a.length - 8), at + 33)
    }
    return out
  }
  parentPort!.on('message', ({ kind, from, to }: { kind: Kind; from: number; to: number }) => {
    const key = `${kind} ${from} ${to}`
    if (!warm.has(key)) { warm.add(key); for (let i = 0; i < 6; i++) run(kind, from, to) }
    const out = run(kind, from, to)
    parentPort!.postMessage(out, [out.buffer as ArrayBuffer])
  })
  parentPort!.postMessage('ready')
} else {
  const page = pageOf(PEOPLE), nodes = new Nodes(), one = workState(nodes, 1), many = workState(nodes, N)
  const topics = [...Array.from({ length: N }, (_, i) => topicRow(`rooms/${i}`, one)), topicRow('hot', many)]
  const topicsTop = mapOf(nodes, topics), state = record(nodes, mapOf(nodes, rowsOf(page)), topicsTop)
  const inputs = Object.fromEntries(KINDS.map(kind => [kind, Array.from({ length: N }, (_, i) => inputOf(state, { by: page.keys[1 + i * 7919 % (PEOPLE - 1)]!.id, at: 5, cap: 'write', topic: topicOf(kind, i), account: accountOf(kind, i), n: i }))])) as unknown as Start['inputs']
  const text = (xs: number[]): string => { const s = xs.toSorted((a, b) => a - b), at = (q: number): string => s[Math.floor(q * (s.length - 1))]!.toFixed(2); return `${at(0.5)} (${at(0.1)}–${at(0.9)})` }
  console.log(`node ${process.version}, load ${loadavg().map(x => x.toFixed(1)).join(' ')}; ${N} writes among ${PEOPLE} people, places of rows kept; ms for all, median (10%–90%) of ${ROUNDS}`)

  const start: Start = { parts: nodes.parts(), inputs }, workers = Array.from({ length: 16 }, () => new Worker(fileURLToPath(import.meta.url), { workerData: start }))
  workers.forEach(w => w.on('error', e => { throw e }))
  const next = <T>(w: Worker): Promise<T> => new Promise(done => { w.once('message', done) })
  await Promise.all(workers.map(next))
  const number8 = (n: bigint): Uint8Array => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, n, true); return b }
  const names = Array.from({ length: N }, (_, i) => Buffer.from(`rooms/${i}`)), accounts = Array.from({ length: N }, (_, i) => accountKey(i))

  for (const kind of KINDS) {
    const here = pair(nodes, kind), root = here
    /** What every write came to when it ran ahead; then the order, and the commit. Gives how many ran again. */
    const finish = (answers: readonly Uint8Array[], apart = 0): { again: number; state: Uint8Array; tree: number } => {
      const rows: [Uint8Array, Uint8Array][] = [], work = root.below!
      let again = 0, i = 0
      root.committing = work.committing = 0
      if (kind === 'different topics') {
        for (const some of answers) for (let at = 0; at < some.length; at += 41, i++) {
          if (some[at] !== 1) throw new Error('not here')
          rows.push([names[i]!, topicValue(some.subarray(at + 1, at + 33))])
        }
      } else {
        let top = many
        work.set(HOST_NODES | MEMO | ROOTS | apart)
        const now = new Map<number, bigint>(), reads = kind === 'one topic, one account, each reads it'
        for (const some of answers) for (let at = 0; at < some.length; at += 41, i++) {
          const account = accountOf(kind, i), had = now.get(account)
          if (some[at] !== 1) throw new Error('not here')
          if (had !== undefined && reads) {
            // It read what an earlier one wrote: the topic's program runs again on the state as it is now. Its admission stands, as the rights are the same
            again++
            if (again === 1) top = work.commit(many, 1, [[accounts[account]!, number8(had)]])
            const input = inputs[kind][i]!.slice()
            input.set(top)
            const a = work.step(input)
            top = a.slice(14, 46)
            now.set(account, new DataView(a.buffer, a.byteOffset + a.length - 8, 8).getBigInt64(0, true))
          } else now.set(account, (had ?? 0n) + new DataView(some.buffer, some.byteOffset + at + 33, 8).getBigInt64(0, true))
        }
        rows.push([Buffer.from('hot'), topicValue(again > 0 ? top : work.commit(many, 1, [...now].map(([a, v]) => [accounts[a]!, number8(v)])))])
        work.set(HOST_NODES | MEMO)
      }
      root.set(HOST_NODES | MEMO | apart)
      const state = root.commit(topicsTop, TOPIC, rows)
      root.set(HOST_NODES | MEMO)
      return { again, state, tree: root.committing + work.committing }
    }
    const alone = (): Uint8Array[] => {
      const out = new Uint8Array(41 * N)
      for (let i = 0; i < N; i++) { const a = root.step(inputs[kind][i]!); out[41 * i] = a[0]!; out.set(root.below!.answer(46).subarray(14, 46), 41 * i + 1); out.set(a.subarray(a.length - 8), 41 * i + 33) }
      return [out]
    }
    const clean = (): void => { for (const m of [root, root.below!]) m.x.forget(); alone() }
    let expected = '', again = 0
    for (const [threads, apart] of [[0, APART], [0, 0], [1, 0], [2, 0], [4, 0], [8, 0], [16, 0]] as const) {
      const all: number[] = [], ends: number[] = [], trees: number[] = []
      for (let round = 0; round < ROUNDS + 3; round++) {
        if (round % 3 === 0) clean()
        const t = performance.now()
        let answers: Uint8Array[]
        if (threads === 0) answers = alone()
        else {
          const part = Math.ceil(N / threads)
          answers = await Promise.all(workers.slice(0, threads).map((w, k) => { const got = next<Uint8Array>(w); w.postMessage({ kind, from: k * part, to: Math.min(N, (k + 1) * part) }); return got }))
        }
        const t1 = performance.now(), done = finish(answers, apart), t2 = performance.now(), hex = Buffer.from(done.state).toString('hex')
        if (expected === '') expected = hex
        if (hex !== expected) throw new Error('another state')
        again = done.again
        if (round >= 3) { all.push(t2 - t); ends.push(t2 - t1); trees.push(done.tree) }
      }
      console.log(`${kind} | ${threads === 0 ? `this thread${apart ? ', each way by itself' : ''}` : `${threads} threads`} | ${text(all)} | of it order and commit ${text(ends)}, the tree alone ${text(trees)} | ran again ${again}`)
    }
  }
  // Only the last `said` check: the first write of each kind is let in
  for (const kind of KINDS) if (!said(pair(nodes, kind).step(inputs[kind][0]!)).yes) throw new Error('refused')
  console.log(`load ${loadavg().map(x => x.toFixed(1)).join(' ')}`)
  await Promise.all(workers.map(w => w.terminate()))
}
