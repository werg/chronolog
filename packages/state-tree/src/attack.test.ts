/**
 * The module's whole tree, its witness and the oracle against plain JavaScript values, over many small random states whose keys share long starts. `TREE_ROUNDS`
 * makes it run longer, `TREE_SEED` elsewhere. The harder attacks on the core are in rust/core/tree/tests/attack.rs.
 */
import { expect, it } from 'vitest'
import { keyOf, Tree, treeNodes } from './index.js'
import { check as checkAlone } from './check.js'
import * as oracle from './oracle/index.js'
import { modelKey, modelWritten } from './oracle/model.test-support.js'
import type { Path, Step } from './value.js'

const ROUNDS = 300 * Number(process.env.TREE_ROUNDS ?? 1)
const SEED = Number(process.env.TREE_SEED ?? 1)
const LIMITS = { maxBytes: 1 << 22, maxNodes: 1 << 16 }
const hex = (d: Uint8Array): string => Buffer.from(d).toString('hex')

/** mulberry32 */
function dice(seed: number): (sides: number) => number {
  let a = seed >>> 0
  return sides => {
    a = a + 0x6d2b79f5 >>> 0
    let t = Math.imul(a ^ a >>> 15, a | 1)
    t ^= t + Math.imul(t ^ t >>> 7, t | 61)
    return ((t ^ t >>> 14) >>> 0) % sides
  }
}

/** Keys side by side in a map of 30,000: they share some 15 bits and more. */
const near: readonly Step[] = (() => {
  const all = Array.from({ length: 30_000 }, (_, i): readonly [string, Step] => { const key = i % 2 ? `k${i}` : i; return [hex(oracle.digestBytes(oracle.placeOf(key))), key] })
  all.sort((a, b) => (a[0] < b[0] ? -1 : 1))
  return [...all.slice(500, 512), ...all.slice(20_000, 20_012), ...all.filter((_, i) => i % 1500 === 0)].map(e => e[1])
})()

type State = Map<Step, unknown> | unknown[]
it('one answer and one next root, by the whole tree, by a witness, by the oracle and by the model', async () => {
  const [one, two] = [new Uint8Array(32).fill(9), new Uint8Array(32).fill(10)]
  const name = (s: Step): string => (s instanceof Uint8Array ? `b${hex(s)}` : `${typeof s} ${String(s)}`)
  const count = { edits: 0, refused: 0, partial: 0, missing: 0, bent: 0, passed: 0 }
  for (let round = 0; round < ROUNDS; round++) {
    // The runner's own messages need a turn
    if (round % 20 === 0) await new Promise(resolve => setImmediate(resolve))
    const roll = dice(SEED * 1_000_003 + round)
    const pick = <T>(all: readonly T[]): T => all[roll(all.length)]!
    const plain = (): unknown => pick([null, true, roll(1000), -roll(1000), 1.5, 'x'.repeat(roll(50)), new Uint8Array(roll(50)), 2n ** 70n, 'é', ''])
    const value = (room: number, most: number): unknown => {
      const kind = room === 0 ? 0 : roll(4)
      if (kind < 2) return plain()
      return kind === 2 ? new Map(Array.from({ length: roll(most + 1) }, () => [pick(near), value(room - 1, 4)])) : Array.from({ length: roll(most + 1) }, () => value(room - 1, 4))
    }
    const secret = roll(3) === 0
    // The second key comes with the second change. Every change is to an entry of the root, so this says which key wrote what: the root's, and whole entries
    const [keys, theirKeys, models] = secret ? [[keyOf(one), keyOf(two)], oracle.stateKeys(one, two), [modelKey(one), modelKey(two)]] : [undefined, undefined, undefined]
    const late = new Set<string>()
    const by = (path: readonly unknown[]): number => (path.length === 0 ? (late.size > 0 ? 1 : 0) : late.has(name(path[0] as Step)) ? 1 : 0)
    let state: State = roll(2) ? new Map(Array.from({ length: roll(41) }, () => [pick(near), value(2, 6)])) : Array.from({ length: roll(41) }, () => value(2, 6))
    let tree = Tree.of(state, keys?.slice(0, 1))
    for (let i = 0; i < 3; i++) {
      if (i === 1 && keys) { const more = tree.withKeys(keys); tree.release(); tree = more }
      const root = tree.root
      const now = keys?.slice(0, i === 0 ? 1 : 2)
      expect(hex(root)).toBe(hex(modelWritten(state, models, by)))
      // Edits that make sense, on the plain value too
      const next: State = state instanceof Map ? new Map(state) : [...state]
      const edits: oracle.Edit[] = []
      if (next instanceof Map) {
        for (const step of new Set(Array.from({ length: 1 + roll(5) }, () => (next.size > 0 && roll(3) ? pick([...next.keys()]) : pick(near))))) {
          if (roll(2)) { next.delete(step); edits.push({ path: [step], gone: true }) } else { const v = value(1, 4); next.set(step, v); edits.push({ path: [step], value: v }) }
        }
      } else if (roll(2)) for (let n = Math.min(next.length, 1 + roll(4)); n > 0; n--) { next.pop(); edits.push({ path: [next.length], gone: true }) }
      else {
        for (let n = roll(4); n >= 0; n--) { const v = value(1, 4); edits.push({ path: [next.length], value: v }); next.push(v) }
        const old = (state as unknown[]).length
        if (old > 0) { const at = roll(old); const v = plain(); next[at] = v; edits.push({ path: [at], value: v }) }
      }
      edits.reverse()
      let after: Tree | undefined
      const witness = tree.record(t => { after = t.with(edits) as Tree }, { neighbours: true })
      if (i > 0 && edits.length > 0) { late.add('the root'); for (const e of edits) if ('gone' in e) late.delete(name(e.path[0]!)); else late.add(name(e.path[0]!)) }
      const want = hex(modelWritten(next, models, by))
      expect(hex(after!.root), `round ${round}`).toBe(want)
      const part = Tree.open(root, witness, LIMITS, now)
      const again = part.with(edits) as Tree
      expect(hex(again.root)).toBe(want)
      const theirs = oracle.openWitness(oracle.digestOf(root), witness, LIMITS, theirKeys && { state: theirKeys.slice(0, now!.length) }).with(edits) as oracle.StateView
      expect(hex(oracle.digestBytes(theirs.root))).toBe(want)
      count.edits += 1
      // An edit that makes no sense in between leaves everything as it was
      const nodes = treeNodes()
      expect(() => tree.with([...edits, { path: [pick(near), 'none', 'none'], value: 1 }])).toThrow('STATE_TREE_EDIT')
      expect([treeNodes(), hex(part.root), hex(again.root)]).toEqual([nodes, hex(root), want])
      count.refused += 1
      // Fewer nodes than the edits need
      const path: Path = [state instanceof Map ? pick(near) : roll(state.length + 2)]
      const proof = tree.prove(path, { neighbours: true })
      const little = Tree.open(root, proof, LIMITS, now)
      const maybe = little.with(edits)
      if (maybe instanceof Tree) { count.partial += 1; expect(hex(maybe.root)).toBe(want); maybe.release() } else count.missing += 1
      // Bent bytes: refused, or the same answer, and the same from all three readers
      const answer = checkAlone(root, path, proof)
      for (let n = 0; n < 6; n++) {
        const bent = proof.slice()
        for (let k = roll(3); k >= 0; k--) bent[roll(bent.length)] = pick([0, 1, 3, 4, 7, 8, 9, roll(256)])
        const read = (run: () => unknown): unknown => { try { return run() } catch (error) { expect((error as Error).message).toMatch(/^STATE_TREE_WITNESS/u); return 'refused' } }
        const got = read(() => checkAlone(root, path, bent))
        count.bent += 1
        if (got !== 'refused') { count.passed += 1; expect(got).toEqual(answer) }
        expect(read(() => { oracle.check(oracle.digestOf(root), path, bent); return 'taken' })).toBe(got === 'refused' ? got : 'taken')
      }
      for (const t of [little, again, part, tree]) t.release()
      tree = after!
      state = next
    }
    tree.release()
    expect(treeNodes()).toBe(0)
  }
  console.log(JSON.stringify(count))
}, 600_000)
