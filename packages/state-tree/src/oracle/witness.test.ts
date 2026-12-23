import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { type Digest, digestBytes, sameDigest } from './blake3.js'
import { EMPTY, KIND, type Path, placeOf, type Step, topDigest, turn, valueDigest } from './layout.js'
import { mapInnerDigest, mapLeafDigest, mapWith } from './map.js'
import { anyValue } from './model.test-support.js'
import { type Answer, check, checkWhole, openWitness, prove, proveWhole, recordWitness, StateView } from './witness.js'
import { closeMap, type Edit, type Keys, KeyError, keysAt, keysOfEdit, nodeAt, plainBytes, recordNode, stateKeys, type TreeNode, treeOf, writtenWith } from './tree.js'

const mineAlone = stateKeys(Uint8Array.from({ length: 32 }, (_, i) => 255 - i))
const keys: Keys = { state: mineAlone }
const rootKeys = mineAlone[0]!
/** For whoever knows how large the state is. */
const WIDE = { maxBytes: 1 << 24, maxNodes: 1 << 20 }
const step = fc.oneof(fc.constantFrom<Step>('a', 'b', 'c', 'a/b', '1', '', 0, 1, 2, 5, -1), fc.string({ maxLength: 2 }))
const path = fc.array(step, { maxLength: 5 })

/** What a value has at a path, by plain look-up: undefined when nothing is there. */
function look(value: unknown, at: Path): { readonly value: unknown } | undefined {
  let v = value
  for (const s of at) {
    if (Array.isArray(v)) {
      if (typeof s !== 'number' || s < 0 || s >= v.length) return undefined
      v = v[s]
    } else if (v instanceof Map) {
      if (!v.has(s)) return undefined
      v = v.get(s)
    } else if (typeof v === 'object' && v !== null && !(v instanceof Uint8Array)) {
      if (typeof s !== 'string' || !Object.hasOwn(v, s) || (v as Record<string, unknown>)[s] === undefined) return undefined
      v = (v as Record<string, unknown>)[s]
    } else return undefined
  }
  return { value: v }
}

/** Every path that leads somewhere in `value`. */
function pathsOf(value: unknown, at: Path = []): Path[] {
  const below = Array.isArray(value) ? value.map((v, i) => [i, v] as const)
    : value instanceof Map ? [...value as Map<Step, unknown>]
      : typeof value === 'object' && value !== null && !(value instanceof Uint8Array) ? Object.entries(value) : []
  return [at, ...below.flatMap(([s, v]) => pathsOf(v, [...at, s]))]
}

/** Whether an answer says what the value has there. */
function truthful(answer: Answer, value: unknown, at: Path): boolean {
  const there = look(value, at)
  if (there === undefined || answer.found === false) return there === undefined && answer.found === false
  const node = treeOf(there.value) as Exclude<TreeNode, { type: 'stub' | 'blind' }>
  if (answer.found === 'value') return node.type === 'value' && Buffer.compare(node.bytes, plainBytes(answer.value)) === 0
  return node.type === answer.found
}

const refused = (root: Digest, at: Path, proof: Uint8Array): boolean => {
  try { check(root, at, proof); return false } catch (error) {
    if (!/^STATE_TREE_(WITNESS|KEY)/u.test((error as Error).message)) throw error
    return true
  }
}

describe('a proof of one path', () => {
  it('shows what is there and what is not, public and private', async () => {
    await fc.assert(fc.asyncProperty(anyValue, fc.array(path, { maxLength: 4 }), fc.boolean(), async (value, others, isPrivate) => {
      const s = isPrivate ? keys : undefined
      const tree = treeOf(value, s && rootKeys)
      for (const at of [...pathsOf(value).slice(0, 40), ...others]) {
        expect(truthful(check(tree.digest, at, prove(tree, at, true)), value, at)).toBe(true)
      }
    }), { numRuns: 300 })
  })

  it('never says anything untrue about another path, and is refused under another root', async () => {
    await fc.assert(fc.asyncProperty(anyValue, anyValue, path, path, fc.boolean(), async (value, other, asked, shown, isPrivate) => {
      const s = isPrivate ? keys : undefined
      const tree = treeOf(value, s && rootKeys)
      const known = pathsOf(value)
      for (const from of [shown, known[known.length >> 1]!, known.at(-1)!]) {
        const proof = prove(tree, from, true)
        for (const at of [asked, ...known.slice(0, 20)]) {
          let answer: Answer
          try { answer = check(tree.digest, at, proof) } catch { continue }
          expect(truthful(answer, value, at)).toBe(true)
        }
        const root = treeOf(other, s && rootKeys).digest
        if (Buffer.compare(digestBytes(root), digestBytes(tree.digest)) !== 0) expect(refused(root, from, proof)).toBe(true)
      }
    }), { numRuns: 300 })
  })

  it('has one way to be written: any other bytes are refused', () => {
    const value = { a: { x: 1, y: [1, 2, 3, 'four', 5], z: null }, b: 'text', c: {}, d: [], long: 'x'.repeat(9000), ...Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`k${i}`, i])) }
    const paths: Path[] = [[], ['a'], ['a', 'y', 3], ['a', 'y', 9], ['a', 'nothing'], ['b', 'below'], ['c', 'x'], ['d', 0], ['long'], ['k7'], ['none'], ['a', 'z']]
    for (const s of [undefined, keys]) {
      const tree = treeOf(value, s && rootKeys)
      for (const at of paths) {
        const proof = prove(tree, at, true)
        // Every byte changed in two ways, every shorter one, and a longer one
        for (let i = 0; i < proof.length; i++) {
          for (const flip of [1, 0x80]) {
            const bad = proof.slice()
            bad[i]! ^= flip
            expect(refused(tree.digest, at, bad), `${JSON.stringify(at)} byte ${i}`).toBe(true)
          }
          expect(refused(tree.digest, at, proof.subarray(0, i))).toBe(true)
        }
        expect(refused(tree.digest, at, Uint8Array.from([...proof, 0]))).toBe(true)
      }
    }
  })

  it('takes a step as one key, whatever it contains', () => {
    // Somebody controls payment p1 and puts a payment of their own inside it
    const state = { payments: { p1: { to: 'me', amount: 1, note: { to: 'shop', amount: 1000 } } } }
    const tree = treeOf(state)
    expect(check(tree.digest, ['payments', 'p1/note'], prove(tree, ['payments', 'p1/note']))).toEqual({ found: false })
    expect(check(tree.digest, ['payments', 'p1/note'], prove(tree, ['payments', 'p1', 'note'])).found).toBe(false)
    const chosen: unknown = ['p1', 'note']
    expect(() => prove(tree, ['payments', chosen as string])).toThrow('STATE_TREE_KEY')
    expect(refused(tree.digest, ['payments', chosen as string], prove(tree, ['payments', 'p1', 'note']))).toBe(true)
    // A number and the text that spells it are two keys
    const byNumber = treeOf({ list: ['zero'], map: { 0: 'zero' } })
    expect(check(byNumber.digest, ['map', 0], prove(byNumber, ['map', 0]))).toEqual({ found: false })
    expect(check(byNumber.digest, ['list', '0'], prove(byNumber, ['list', '0']))).toEqual({ found: false })
    expect(check(byNumber.digest, ['list', 0], prove(byNumber, ['list', 0]))).toMatchObject({ found: 'value', value: 'zero' })
  })

  it('shows a record, and nothing below it', () => {
    const bytes = Uint8Array.from({ length: 64 }, (_, i) => i)
    const tree = closeMap(mapWith<TreeNode>(null, [{ place: placeOf('account'), value: recordNode(bytes) }]).root, 1)
    expect(check(tree.digest, ['account'], prove(tree, ['account']))).toMatchObject({ found: 'record', bytes })
    expect(check(tree.digest, ['account', 'x'], prove(tree, ['account', 'x']))).toEqual({ found: false })
    // A byte string is another state, also with the same bytes
    expect(checkWhole(tree.digest, ['account'], prove(tree, ['account']), bytes, WIDE)).toBe(false)
  })
})

describe('trees no honest maker builds', () => {
  const u64 = (n: number): number[] => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return [...b] }
  const place = placeOf('a')
  const value = plainBytes(1)
  const leaf = mapLeafDigest(place, valueDigest(value))
  const leafBytes = [8, ...digestBytes(place), 1, value.length, 0, 0, 0, ...value]
  const left = turn(place, 0) === 0
  /** An inner node with the entry on its own side. */
  const beside = (other: Digest, otherBytes: number[]): { digest: Digest; bytes: number[] } =>
    ({ digest: left ? mapInnerDigest(leaf, other) : mapInnerDigest(other, leaf), bytes: left ? [9, ...leafBytes, ...otherBytes] : [9, ...otherBytes, ...leafBytes] })

  it('refuses an entry alone in its part that is not written as one, also beside an unopened part', () => {
    const alone = beside(EMPTY, [7])
    for (const count of [1, 2]) {
      expect(() => check(topDigest(alone.digest, KIND.map, count), ['a'], Uint8Array.from([0, 3, ...u64(count), ...alone.bytes]))).toThrow('a part with one entry or none')
    }
    // Asked for a key on the empty side, the maker shows the other as a stub, to hide that it is one entry
    const missing = Array.from({ length: 50 }, (_, i) => `m${i}`).find(k => turn(placeOf(k), 0) !== turn(place, 0))!
    const stub = [0, ...digestBytes(leaf)]
    expect(() => check(topDigest(alone.digest, KIND.map, 2), [missing], Uint8Array.from([0, 3, ...u64(2), 9, ...(left ? [...stub, 7] : [7, ...stub])]))).toThrow('a part with one entry or none')
    const hollow = topDigest(mapInnerDigest(EMPTY, EMPTY), KIND.map, 0)
    expect(() => check(hollow, ['a'], Uint8Array.from([0, 3, ...u64(0), 9, 7, 7]))).toThrow('a part with one entry or none')
    expect(() => check(hollow, ['a'], Uint8Array.from([0, 3, ...u64(0), 0, ...new Array<number>(32).fill(0)]))).toThrow('an empty part is written as a closed one')
  })

  it('refuses an entry on the wrong side, where asking for its key would find nothing', () => {
    const others = Array.from({ length: 50 }, (_, i) => i).filter(i => turn(placeOf(i), 0) === turn(place, 0))
    const other = placeOf(others[0]!)
    const otherLeaf = mapLeafDigest(other, valueDigest(value))
    const swapped = beside(otherLeaf, [8, ...digestBytes(other), 1, value.length, 0, 0, 0, ...value])
    expect(() => check(topDigest(swapped.digest, KIND.map, 2), [others[0]!], Uint8Array.from([0, 3, ...u64(2), ...swapped.bytes]))).toThrow('not where its key belongs')
  })

  it('refuses a wrong count where it shows, and always with the whole', () => {
    const tree = treeOf({ a: 1, b: 2, c: 3 })
    if (tree.type !== 'map') throw new Error('unreachable')
    for (const count of [0, 1]) {
      const lying = closeMap(tree.root, count)
      expect(refused(lying.digest, ['a'], prove(lying, ['a']))).toBe(true)
    }
    const four = closeMap(tree.root, 4)
    expect(checkWhole(four.digest, [], prove(four, []), { a: 1, b: 2, c: 3 }, WIDE)).toBe(false)
    const all = recordWitness(four, w => { for (const k of ['a', 'b', 'c']) w.get([k]) })
    expect(refused(four.digest, ['a'], all)).toBe(true)
  })

  it('refuses an object, a list or a long text written as a plain value', () => {
    for (const hidden of ['a0', '80', 'a1616101', '1801', `791001${'78'.repeat(4097)}`]) {
      const bytes = Buffer.from(hidden, 'hex')
      const size = Buffer.alloc(4)
      size.writeUInt32LE(bytes.length)
      expect(() => check(valueDigest(bytes), [], Uint8Array.from([0, 1, ...size, ...bytes]))).toThrow('not in its one spelling')
    }
    const short = topDigest(leaf, KIND.text, 4096)
    expect(() => check(short, [], Uint8Array.from([0, 5, ...u64(4096), ...digestBytes(leaf)]))).toThrow('cut in pieces')
  })

  it('refuses what is nested too deep, before it runs out of stack', () => {
    // Lists of one item inside each other, and one map as a chain
    const nested = [0, ...Array.from({ length: 5000 }, () => [4, ...u64(1)]).flat(), 1, 1, 0, 0, 0, 1]
    expect(() => openWitness(leaf, Uint8Array.from(nested), { maxBytes: 1 << 20, maxNodes: 1 << 20 })).toThrow('too deep to have something in it')
    const chain = [0, 3, ...u64(2), ...Array.from({ length: 300 }, () => 9)]
    expect(() => openWitness(leaf, Uint8Array.from(chain), { maxBytes: 1 << 20, maxNodes: 1 << 20 })).toThrow('more turns than a place has bits')
  })
})

describe('a witness', () => {
  const edit = fc.oneof(
    fc.tuple(path.filter(p => p.length > 0), anyValue).map(([at, value]): Edit => ({ path: at, value })),
    path.filter(p => p.length > 0).map((at): Edit => ({ path: at, gone: true })),
  )

  it('gives the reads and the next root of the whole tree, over the nodes it has and no others', async () => {
    let changed = 0
    await fc.assert(fc.asyncProperty(anyValue, fc.array(path, { maxLength: 3 }), fc.array(edit, { maxLength: 4 }), fc.array(fc.nat(), { maxLength: 3 }), fc.boolean(), async (value, reads, edits, picks, isPrivate) => {
      const s = isPrivate ? keys : undefined
      const known = pathsOf(value).filter(p => p.length > 0)
      const all: Edit[] = [...edits, ...picks.flatMap((n, i): Edit[] => (known.length === 0 ? [] : [i === 0 ? { path: known[n % known.length]!, gone: true } : { path: known[n % known.length]!, value: { new: n } }]))]
      const work = (state: StateView): unknown[] => {
        const seen: unknown[] = reads.map(p => state.get(p))
        try {
          const next = state.with(all)
          seen.push(next instanceof StateView ? digestBytes(next.root) : next)
          // What the change made can be read again
          if (next instanceof StateView) { changed += 1; seen.push(...all.map(e => next.get(e.path))) }
        } catch (error) { seen.push((error as Error).message) }
        return seen
      }
      const tree = treeOf(value, s && rootKeys)
      let expected: unknown[] = []
      const bytes = recordWitness(tree, state => { expected = work(state) }, s, true)
      const limits = { maxBytes: bytes.length, maxNodes: bytes.length }
      const got = work(openWitness(tree.digest, bytes, limits, s))
      expect(got).toEqual(expected)
      expect(JSON.stringify(got, (_, v: unknown) => (typeof v === 'bigint' ? String(v) : v))).not.toContain('"found":"missing"')
    }), { numRuns: 500 })
    expect(changed).toBeGreaterThan(100)
  })

  it('makes the tree that the changed value has', () => {
    const before = { accounts: { ann: 5, bob: 7 }, log: ['a', 'b', 'c'], used: {} }
    const after = { accounts: { ann: 4, cid: 1 }, log: ['a', 'b', 'c', 'd', 'e'], used: { p1: true } }
    const edits: Edit[] = [
      { path: ['accounts', 'ann'], value: 4 }, { path: ['accounts', 'cid'], value: 1 }, { path: ['accounts', 'bob'], gone: true },
      { path: ['log', 4], value: 'e' }, { path: ['log', 3], value: 'd' }, { path: ['used', 'p1'], value: true },
    ]
    for (const s of [undefined, keys]) {
      const tree = treeOf(before, s && rootKeys)
      const next = new StateView(tree, s).with(edits)
      expect(next).toBeInstanceOf(StateView)
      expect(sameDigest((next as StateView).root, treeOf(after, s && rootKeys).digest)).toBe(true)
    }
  })

  it('answers "missing" where it was not told, for reads and for changes, and goes on', () => {
    const value = { accounts: Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`a${i}`, i])), other: { x: 1 } }
    const tree = treeOf(value)
    const w = openWitness(tree.digest, prove(tree, ['accounts', 'a7']), { maxBytes: 5000, maxNodes: 100 })
    expect(w.get(['accounts', 'a7'])).toMatchObject({ found: 'value', value: 7 })
    expect(w.get(['other', 'x']).found).toBe('missing')
    expect(w.with([{ path: ['accounts', 'a7'], value: 8 }, { path: ['accounts', 'a8'], value: 8 }])).toMatchObject({ found: 'missing' })
    const next = w.with([{ path: ['accounts', 'a7'], value: 8 }]) as StateView
    expect(sameDigest(next.root, treeOf({ ...value, accounts: { ...value.accounts, a7: 8 } }).digest)).toBe(true)
    expect(w.get(['accounts', 'a7'])).toMatchObject({ value: 7 })
    // When one of two entries goes, the other may move up, so taking away needs to know what stands beside
    const two = treeOf({ a: 1, b: 2 })
    expect(openWitness(two.digest, prove(two, ['a']), { maxBytes: 500, maxNodes: 100 }).with([{ path: ['a'], gone: true }])).toMatchObject({ found: 'missing' })
    const enough = recordWitness(two, s => s.with([{ path: ['a'], gone: true }]))
    const left = openWitness(two.digest, enough, { maxBytes: 500, maxNodes: 100 }).with([{ path: ['a'], gone: true }]) as StateView
    expect(sameDigest(left.root, treeOf({ b: 2 }).digest)).toBe(true)
  })

  it('keeps to its limits, and refuses edits that make no sense', () => {
    const tree = treeOf({ a: { b: 1 }, list: [1, 2] })
    const proof = prove(tree, ['a', 'b'])
    expect(() => openWitness(tree.digest, proof, { maxBytes: proof.length - 1, maxNodes: 100 })).toThrow('too many bytes')
    expect(() => openWitness(tree.digest, proof, { maxBytes: proof.length, maxNodes: 3 })).toThrow('too many nodes')
    const state = new StateView(tree)
    expect(() => state.with([{ path: ['a'], value: 1 }, { path: ['a', 'b'], value: 1 }])).toThrow('STATE_TREE_EDIT')
    expect(() => state.with([{ path: ['a', 'b'], value: 1 }, { path: ['a'], gone: true }])).toThrow('STATE_TREE_EDIT')
    for (const at of [['none', 'x'], ['a', 'b', 'c'], ['list', 'x']]) expect(() => state.with([{ path: at, value: 1 }])).toThrow('STATE_TREE_EDIT')
    expect(() => state.with([{ path: ['list', 0], gone: true }])).toThrow('STATE_TREE_EDIT')
    expect(() => state.with([{ path: ['list', 5], value: 1 }])).toThrow('STATE_TREE_GAP')
    // Keys: none, wrong ones, and one for a public state
    const mine = treeOf({ a: 1 }, rootKeys)
    for (const path of [['a'], []]) {
      expect(() => new StateView(mine).with([{ path, value: 2 }])).toThrow('STATE_TREE_EDIT')
      // Somebody else's key says nothing about the edit
      expect(() => new StateView(mine, { state: stateKeys(new Uint8Array(32)) }).with([{ path, value: 2 }])).toThrow(KeyError)
      expect(() => new StateView(tree, keys).with([{ path, value: 2 }])).toThrow('STATE_TREE_EDIT')
    }
  })
})

describe('a private state', () => {
  const state = { names: { alice: 1, bob: 2, carol: 3 }, votes: ['yes', 'no'], rows: { r: { x: 1 } } }
  const tree = treeOf(state, rootKeys)

  it('gives the keys of one edit, which are enough for it and for nothing beside it', () => {
    const edits: Edit[] = [{ path: ['names', 'alice'], value: 9 }, { path: ['votes', 2], value: 'yes' }, { path: ['rows', 's'], value: { y: [1] } }, { path: ['names', 'carol'], gone: true }]
    const some = keysOfEdit(tree, edits, mineAlone)
    expect(some.map(k => [k.path, k.key.inside !== undefined])).toEqual([
      [[], false], [['rows'], false], [['rows', 's'], true], [['names'], false], [['names', 'alice'], false], [['votes'], false], [['votes', 2], false],
    ].sort((a, b) => order(a[0] as Path, b[0] as Path)))
    const after = { names: { alice: 9, bob: 2 }, votes: ['yes', 'no', 'yes'], rows: { r: { x: 1 }, s: { y: [1] } } }
    expect(sameDigest((new StateView(tree, { edit: some }).with(edits) as StateView).root, treeOf(after, rootKeys).digest)).toBe(true)
    for (const less of some.map(k => some.filter(x => x !== k))) expect(() => new StateView(tree, { edit: less }).with(edits)).toThrow('STATE_TREE_EDIT')
    for (const beside of [{ path: ['names', 'bob'], value: 1 }, { path: ['votes', 0], value: 1 }, { path: ['rows', 'r', 'x'], value: 1 }]) {
      expect(() => new StateView(tree, { edit: some }).with([beside]), String(beside.path)).toThrow('STATE_TREE_EDIT')
    }
  })

  it('shows neighbours only with leave', () => {
    // A value that is there, and a map in which nothing is, show nobody else
    for (const path of [['names', 'bob'], ['names'], ['votes', 7], []] satisfies Path[]) expect(() => prove(tree, path)).not.toThrow()
    for (const path of [['names', 'zoe'], ['nothing'], ['rows', 'r', 'y']]) {
      expect(() => prove(tree, path), String(path)).toThrow('STATE_TREE_NEIGHBOUR')
      expect(check(tree.digest, path, prove(tree, path, true))).toEqual({ found: false })
    }
    const recorded = (edits: Edit[]) => (): unknown => recordWitness(tree, s => s.with(edits), keys)
    expect(recorded([{ path: ['names', 'bob'], value: 5 }])).not.toThrow()
    expect(recorded([{ path: ['names', 'zoe'], value: 5 }])).toThrow('STATE_TREE_NEIGHBOUR')
    expect(recorded([{ path: ['names', 'bob'], gone: true }])).toThrow('STATE_TREE_NEIGHBOUR')
    // All of a map's entries were asked for, so none is a neighbour
    expect(recorded([{ path: ['rows', 'r'], gone: true }])).not.toThrow()
  })
})

const order = (a: Path, b: Path): number => {
  const [x, y] = [a, b].map(p => p.map(s => Buffer.from(typeof s === 'string' ? `\x01${s}` : [3, Number(s)])))
  for (let i = 0; i < x!.length && i < y!.length; i++) { const o = Buffer.compare(x![i]!, y![i]!); if (o !== 0) return o }
  return x!.length - y!.length
}

describe('a state with several keys', () => {
  const [one, two] = [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)]
  const all = stateKeys(one, two)
  const value = { money: { a: 5, b: 6 }, n: 1 }
  const tree = treeOf(value, all[0])
  const after = (edits: readonly Edit[], from: TreeNode = tree): TreeNode => (new StateView(from, { state: all }).with(edits) as StateView).tree

  it('writes what an edit goes through and sets with the newest, and leaves the rest as it stands', () => {
    const next = after([{ path: ['money', 'a'], value: 7 }])
    expect(([[], ['money'], ['money', 'a'], ['money', 'b'], ['n']] satisfies Path[]).map(p => writtenWith(next, p, all))).toEqual([1, 1, 1, 0, 0])
    expect(nodeAt(next, ['money', 'b'])!.digest).toEqual(nodeAt(tree, ['money', 'b'])!.digest)
    // Also a value set to what it is, and what is around a key that was never there
    expect(nodeAt(after([{ path: ['n'], value: 1 }]), ['n'])!.digest).not.toEqual(nodeAt(tree, ['n'])!.digest)
    expect(after([{ path: ['x'], gone: true }]).digest).not.toEqual(tree.digest)
  })

  it('gives a judge the old secret where the place has another, and never reads what it lacks a key for as a refusal', () => {
    const edits: Edit[] = [{ path: ['money', 'a'], value: { x: 1 } }]
    const handed = keysOfEdit(tree, edits, all)
    expect(handed.map(k => [k.path, k.key.inside !== undefined, k.key.old !== undefined])).toEqual([[[], false, true], [['money'], false, true], [['money', 'a'], true, false]])
    const next = after(edits)
    expect((new StateView(tree, { edit: handed }).with(edits) as StateView).root).toEqual(next.digest)
    expect(keysOfEdit(next, edits, all).every(k => k.key.old === undefined)).toBe(true)
    for (const lacking of [[all[1]!], [all[0]!]]) {
      const from = lacking[0] === all[0] ? next : tree
      expect(() => new StateView(from, { state: lacking }).with(edits)).toThrow(KeyError)
      expect(() => keysOfEdit(from, edits, lacking)).toThrow(KeyError)
      expect(new StateView(from, { state: lacking }).covered(edits)).toBe(false)
    }
  })

  it('opens a part as a state of its own for whoever has its keys', () => {
    const inMoney: Edit[] = [{ path: ['b'], value: 9 }]
    const from = after([{ path: ['money', 'a'], value: 7 }])
    const part = nodeAt(from, ['money'])!.place
    const its = new StateView(part, { state: keysAt(from, ['money'], all) }).with(inMoney) as StateView
    expect(its.root).toEqual(nodeAt(after([{ path: ['money', 'b'], value: 9 }], from), ['money'])!.digest)
    expect(() => new StateView(from, { state: keysAt(from, ['money'], all) }).with(inMoney)).toThrow(KeyError)
  })
})

describe('a whole part', () => {
  it('is exactly the value, with nothing missing, added or changed', async () => {
    await fc.assert(fc.asyncProperty(anyValue, anyValue, fc.boolean(), async (value, other, isPrivate) => {
      const s = isPrivate ? keys : undefined
      const tree = treeOf(value, s && rootKeys)
      for (const at of pathsOf(value).slice(0, 12)) {
        const there = look(value, at)!.value
        // A public place says what is in it by its digest alone
        expect(checkWhole(tree.digest, at, isPrivate ? proveWhole(tree, at, there) : prove(tree, at), there, WIDE)).toBe(true)
        const same = Buffer.compare(digestBytes(treeOf(other).digest), digestBytes(treeOf(there).digest)) === 0
        expect(checkWhole(tree.digest, at, proveWhole(tree, at, other, true), other, WIDE)).toBe(same)
      }
    }), { numRuns: 200 })
    const months = { june: { p1: 5, p2: 7 }, july: { p3: 1 } }
    const tree = treeOf(months)
    const proof = prove(tree, ['june'])
    expect(checkWhole(tree.digest, ['june'], proof, { p2: 7, p1: 5 }, WIDE)).toBe(true)
    for (const wrong of [{ p1: 5 }, { p1: 5, p2: 7, p3: 1 }, { p1: 5, p2: 8 }, [5, 7], {}]) expect(checkWhole(tree.digest, ['june'], proof, wrong, WIDE)).toBe(false)
  })

  it('needs no key in a private state, but all of the place open', () => {
    const value = { june: { p1: true }, july: { p1: true } }
    const tree = treeOf(value, rootKeys)
    // The same content under two keys looks different, so a guess at a neighbour cannot be tried out
    expect(nodeAt(tree, ['june'])!.digest).not.toEqual(nodeAt(tree, ['july'])!.digest)
    expect(checkWhole(tree.digest, ['june'], proveWhole(tree, ['june'], value.june), value.june, WIDE)).toBe(true)
    expect(() => checkWhole(tree.digest, ['june'], prove(tree, ['june']), value.june, WIDE)).toThrow('does not show all of this place')
    expect(() => checkWhole(tree.digest, ['july'], proveWhole(tree, ['june'], value.june), value.july, WIDE)).toThrow('does not show all of this place')
    // That it is not so may show other entries
    expect(() => proveWhole(tree, ['june'], { p2: 1 })).toThrow('STATE_TREE_NEIGHBOUR')
  })
})
