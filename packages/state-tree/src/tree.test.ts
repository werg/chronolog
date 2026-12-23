import { readFileSync } from 'node:fs'
import { DEFAULT_DECODE_LIMITS, decodeCanonicalCbor } from '@chronolog/canonical'
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { changes, check, checkWhole, type Edit, type EditKeys, editKeysHash, keyOf, type StateKeys, Tree, TreeKeyError, treeNodes } from './index.js'
import { check as checkAlone } from './check.js'
import * as oracle from './oracle/index.js'
import { anyValue } from './oracle/model.test-support.js'
import { decodePlain, encodeValue, type Path, type Step } from './value.js'

const stateKey = Uint8Array.from({ length: 32 }, (_, i) => 3 * i)
const other = Uint8Array.from({ length: 32 }, (_, i) => 200 - i)
/** A state's first key, and that with a second one. */
const first: StateKeys = [keyOf(stateKey)]
const both: StateKeys = [...first, keyOf(other)]
const [theirFirst, theirBoth] = [oracle.stateKeys(stateKey), oracle.stateKeys(stateKey, other)]
/** What a witness shows of neighbours is asked on its own. */
const ANY = { neighbours: true }
const LIMITS = { maxBytes: 1 << 22, maxNodes: 1 << 16 }
const hex = (d: Uint8Array | oracle.Digest): string => Buffer.from(d instanceof Int32Array ? oracle.digestBytes(d) : d).toString('hex')

/** What came of `run`: the value, or the start of the error's text. */
const outcome = (run: () => unknown): unknown => {
  try { return run() } catch (error) { return `threw ${/^STATE_TREE/u.exec((error as Error).message)?.[0] ?? String(error)}` }
}
/** The state an edit made. With two things wrong, one place hidden and another not there, either may be named: both refuse. */
const made = <T extends object>(state: T | oracle.NotShown | ReturnType<Tree['get']>): T => {
  if ('found' in state) throw new Error('STATE_TREE_MISSING')
  return state as T
}
const plainAnswer = (a: oracle.Answer | oracle.NotShown | ReturnType<Tree['get']>): object =>
  ('digest' in a ? { ...a, digest: hex(a.digest) } : a)

const step = fc.constantFrom<Step>('a', 'b', 'c', 'a/b', '1', '', 'é', 0, 1, 2, 5, -1, 1n, Uint8Array.of(1))
const path = fc.array(step, { maxLength: 4 })
const edit: fc.Arbitrary<oracle.Edit> = fc.oneof(
  fc.record({ path, value: anyValue }), fc.record({ path, gone: fc.constant(true as const) }), fc.record({ path, record: fc.constant(new Uint8Array(64).fill(7)) }),
  fc.record({ path, known: fc.constant(new Uint8Array(32).fill(9)), private: fc.boolean() }),
)

describe('the module and the oracle', () => {
  it('build one tree, prove with the same bytes and read the same answers', async () => {
    await fc.assert(fc.asyncProperty(anyValue, fc.array(path, { maxLength: 4 }), fc.boolean(), async (value, paths, isPrivate) => {
      const mine = Tree.of(value, isPrivate ? first : undefined)
      const theirs = oracle.treeOf(value, isPrivate ? theirFirst[0] : undefined)
      expect(hex(mine.root)).toBe(hex(theirs.digest))
      for (const p of paths) {
        const proof = mine.prove(p, ANY)
        expect(hex(proof)).toBe(hex(oracle.prove(theirs, p, true)))
        expect(outcome(() => hex(mine.prove(p)))).toBe(outcome(() => hex(oracle.prove(theirs, p))))
        const answer = oracle.check(theirs.digest, p, proof)
        expect(plainAnswer(check(mine.root, p, proof))).toEqual(plainAnswer(answer))
        expect(plainAnswer(checkAlone(mine.root, p, proof))).toEqual(plainAnswer(answer))
        expect(plainAnswer(mine.get(p))).toEqual(plainAnswer(answer))
      }
      mine.release()
    }), { numRuns: 400 })
    expect(treeNodes()).toBe(0)
  })

  it('change the same way, refuse the same edits, and leave the same witness', async () => {
    let changed = 0
    await fc.assert(fc.asyncProperty(anyValue, fc.array(edit, { maxLength: 5 }), fc.boolean(), fc.option(fc.array(edit, { maxLength: 2 }), { nil: undefined }), async (value, edits, isPrivate, before) => {
      let mine = Tree.of(value, isPrivate ? first : undefined)
      let theirs = oracle.treeOf(value, isPrivate ? theirFirst[0] : undefined)
      // Often some of it was written with a second key before
      if (isPrivate) {
        const more = mine.withKeys(both)
        mine.release()
        mine = more
        const earlier = before && outcome(() => mine.with(before))
        if (earlier instanceof Tree) {
          mine.release()
          mine = earlier
          theirs = (new oracle.StateView(theirs, { state: theirBoth }).with(before!) as oracle.StateView).tree
        }
        expect(hex(mine.root)).toBe(hex(theirs.digest))
      }
      let root: unknown, expected: unknown, after: Tree | undefined
      const witness = outcome(() => mine.record(t => { after = made<Tree>(t.with(edits)); root = hex(after.root) }, ANY))
      const theirWitness = outcome(() => oracle.recordWitness(theirs, t => { expected = hex(made<oracle.StateView>(t.with(edits)).root) }, isPrivate ? { state: theirBoth } : undefined, true))
      expect(root).toBe(expected)
      expect(witness instanceof Uint8Array ? hex(witness) : witness).toBe(theirWitness instanceof Uint8Array ? hex(theirWitness) : theirWitness)
      if (after !== undefined) {
        changed += 1
        // From the witness alone, and in a private state with the keys of this one edit
        const keys = isPrivate ? mine.keysFor(edits) : undefined
        if (keys) expect(hex(keys)).toBe(hex(oracle.editKeysHash(oracle.keysOfEdit(theirs, edits, theirBoth)).bytes))
        const part = Tree.open(mine.root, witness as Uint8Array, LIMITS, keys)
        expect(part.covered(edits)).toBe(true)
        const again = part.with(edits) as Tree
        expect(hex(again.root)).toBe(root)
        for (const t of [again, part, after]) t.release()
      }
      mine.release()
    }), { numRuns: 1500 })
    expect(changed).toBeGreaterThan(200)
    expect(treeNodes()).toBe(0)
  })

  it('agree on a tree that went through many states', async () => {
    await fc.assert(fc.asyncProperty(fc.array(anyValue, { minLength: 2, maxLength: 6 }), fc.boolean(), async (values, isPrivate) => {
      let tree = Tree.of(values[0], isPrivate ? first : undefined)
      for (let i = 1; i < values.length; i++) {
        const next = tree.next(values[i - 1], values[i])
        tree.release()
        tree = next
        expect(hex(tree.root)).toBe(hex(oracle.treeOf(values[i], isPrivate ? theirFirst[0] : undefined).digest))
      }
      tree.release()
    }), { numRuns: 400 })
    expect(treeNodes()).toBe(0)
  })

  it('refuse the same damaged witnesses', async () => {
    const value = { a: { b: [1, 2, 3], c: 'x' }, d: null, long: 'x'.repeat(5000) }
    const mine = Tree.of(value)
    const root = oracle.digestOf(mine.root)
    const proof = mine.prove(['a', 'b', 1])
    await fc.assert(fc.asyncProperty(fc.nat(proof.length - 1), fc.nat(255), fc.constantFrom('change', 'cut', 'add', 'drop'), async (at, byte, how) => {
      const bad = how === 'change' ? proof.with(at, byte) : how === 'cut' ? proof.slice(0, at)
        : Uint8Array.from([...proof.slice(0, at), ...(how === 'add' ? [byte] : []), ...proof.slice(how === 'add' ? at : at + 1)])
      const run = (f: () => object): unknown => outcome(() => plainAnswer(f() as oracle.Answer))
      const theirs = run(() => oracle.check(root, ['a', 'b', 1], bad))
      expect(run(() => check(mine.root, ['a', 'b', 1], bad))).toEqual(theirs)
      expect(run(() => checkAlone(mine.root, ['a', 'b', 1], bad))).toEqual(theirs)
    }), { numRuns: 1500 })
    mine.release()
  })
})

describe('the wrapper', () => {
  it('reads back every plain value it writes', () => {
    const numbers = [0, 23, 24, 255, 256, 65535, 65536, 2 ** 32 - 1, 2 ** 32, Number.MAX_SAFE_INTEGER, 1.5, 5e-324, 2 ** 53, 1e300]
    const big = [2n ** 53n, 2n ** 64n - 1n, 2n ** 64n, 2n ** 200n, 2n ** 2400n]
    for (const v of [null, true, false, '', 'é', 'x'.repeat(300), new Uint8Array(3), ...numbers.flatMap(n => [n, -n || 0]), ...big.flatMap(n => [n, -n])]) {
      expect(decodePlain(encodeValue(v))).toEqual(v)
      const tree = Tree.of([v])
      expect(tree.get([0])).toMatchObject({ found: 'value', value: v })
      tree.release()
    }
    expect(() => encodeValue(Number.NaN)).toThrow('STATE_TREE_VALUE')
    expect(() => encodeValue('\ud800')).toThrow('STATE_TREE_KEY')
    expect(() => encodeValue({ '\ud800': 1 })).toThrow('STATE_TREE_KEY')
    expect(() => encodeValue(() => 1)).toThrow('STATE_TREE_VALUE')
  })

  it('finds what changed, and looks at nothing that is the same object', () => {
    const same = { get x(): never { throw new Error('looked') } }
    const edits = changes({ same, list: [1, 2, 3], a: 1, b: undefined }, { same, list: [1, 5], c: 2 })
    expect(edits).toEqual([{ path: ['list', 1], value: 5 }, { path: ['list', 2], gone: true }, { path: ['c'], value: 2 }, { path: ['a'], gone: true }])
    expect(changes({}, { constructor: 1, toString: undefined })).toEqual([{ path: ['constructor'], value: 1 }])
    expect(changes({ constructor: 1 }, {})).toEqual([{ path: ['constructor'], gone: true }])
    const key = (v: unknown): Map<Step, unknown> => new Map<Step, unknown>([[Uint8Array.of(1), v], [1, v], ['1', 0]])
    expect(changes(key(1), key(2)).map(e => e.path[0])).toEqual([Uint8Array.of(1), 1])
  })

  it('says without a key whether a whole value stands there, if all of it is shown', () => {
    const value = { a: { b: [1, 'two'], long: 'x'.repeat(5000) }, c: 'secret' }
    for (const keys of [first, undefined]) {
      const tree = Tree.of(value, keys)
      expect(checkWhole(tree.root, ['a'], tree.proveWhole(['a'], value.a), value.a)).toBe(true)
      expect(checkWhole(tree.root, [], tree.proveWhole([], value), value)).toBe(true)
      const wrong = { ...value.a, b: [1, 'three'] }
      expect(checkWhole(tree.root, ['a'], tree.proveWhole(['a'], wrong, ANY), wrong)).toBe(false)
      const asked = (): boolean => checkWhole(tree.root, ['a'], tree.prove(['a']), value.a)
      if (keys) expect(asked).toThrow('does not show all of this place')
      else expect(asked()).toBe(true)
      tree.release()
      expect(() => tree.root).toThrow('STATE_TREE_RELEASED')
    }
    expect(treeNodes()).toBe(0)
  })

  it('writes with the newest key, and knows under which each place stands', () => {
    const old = Tree.of({ money: { a: 5, b: 6 }, n: 1 }, first)
    const tree = old.withKeys(both)
    expect(tree.root).toEqual(old.root)
    const edits: Edit[] = [{ path: ['money', 'a'], value: 7 }]
    const after = tree.with(edits) as Tree
    expect([[], ['money'], ['money', 'a'], ['money', 'b'], ['n']].map(p => after.writtenWith(p))).toEqual([1, 1, 1, 0, 0])
    // Whoever left has the first key alone. It makes no edit any more, and that is no verdict
    const left = after.withKeys(first)
    expect(() => left.with(edits)).toThrow(TreeKeyError)
    expect(() => left.writtenWith([])).toThrow(TreeKeyError)
    expect(left.covered(edits)).toBe(false)
    // A part with its keys is a state of its own
    const inside = after.keysAt(['money'])
    expect(inside).toHaveLength(2)
    expect(inside).toEqual(tree.keysAt(['money']))
    expect(() => tree.with([{ path: [], gone: true }])).toThrow('STATE_TREE_EDIT')
    expect(() => Tree.of({}, [])).toThrow('STATE_TREE_SECRET')
    for (const t of [old, tree, after, left]) t.release()
    expect(treeNodes()).toBe(0)
  })

  it('lets a judge make one private step again, with keys for this step alone', () => {
    const tree = Tree.of({ a: { x: 1 }, b: { y: 2 } }, first)
    const edits: Edit[] = [{ path: ['a', 'x'], value: 3 }]
    const keys = tree.keysFor(edits)
    const signed = editKeysHash(keys)
    let after: Tree | undefined
    const witness = tree.record(t => { after = t.with(edits) as Tree })
    const judge = Tree.open(tree.root, witness, LIMITS, keys)
    expect(hex(editKeysHash(keys))).toBe(hex(signed))
    expect(judge.covered(edits)).toBe(true)
    const made = judge.with(edits) as Tree
    expect(made.root).toEqual(after!.root)
    // A step that is refused, with keys that cover it: its witness is enough to tell
    const bad: Edit[] = [{ path: ['a', 'x', 'z'], value: 3 }]
    const refused = tree.record(t => { expect(() => t.with(bad)).toThrow('STATE_TREE_EDIT') })
    const other = Tree.open(tree.root, refused, LIMITS, tree.keysFor(bad))
    expect(other.covered(bad)).toBe(true)
    expect(() => other.with(bad)).toThrow('STATE_TREE_EDIT')
    // Not for any other step, and not to hand on
    expect(tree.covered([{ path: ['b', 'y'], value: 3 }])).toBe(true)
    expect(judge.covered([{ path: ['b', 'y'], value: 3 }])).toMatchObject({ found: 'missing' })
    const whole = Tree.open(tree.root, tree.record(t => { t.get(['a', 'x']); t.get(['b', 'y']) }), LIMITS, keys)
    expect(whole.covered([{ path: ['b', 'y'], value: 3 }])).toBe(false)
    expect(() => whole.with([{ path: ['b', 'y'], value: 3 }])).toThrow('STATE_TREE_EDIT')
    expect(() => judge.keysAt(['a'])).toThrow('STATE_TREE_SECRET')
    // Without keys, or with some for a public state
    const [bare, open] = [Tree.open(tree.root, witness, LIMITS), Tree.of({ a: { x: 1 } })]
    expect([bare.covered(edits), open.covered(edits)]).toEqual([false, true])
    expect(() => bare.with(edits)).toThrow('STATE_TREE_EDIT')
    for (const t of [tree, judge, made, other, whole, bare, open, after!]) t.release()
  })

  it('takes a state of its own by its root, and gives the root it has with the whole content', () => {
    const made: Tree[] = [], mine = (tree: unknown): Tree => { made.push(tree as Tree); return tree as Tree }
    for (const keys of [undefined, both]) {
      const topics = { 'account/1': { a: 5, b: [6] } }, at = ['topics', 'account/1']
      const tree = mine(Tree.of({ topics: {}, x: 1 }, keys))
      const put = mine(tree.with([{ path: at, value: topics['account/1'] }]))
      // The keys of its place are those of the state on its own
      const alone = mine(Tree.of(topics['account/1'], keys && tree.keysAt(at)))
      const known: Edit[] = [{ path: at, known: alone.root, private: keys !== undefined }]
      const byRoot = mine(tree.with(known))
      expect(hex(byRoot.root)).toBe(hex(put.root))
      // What is in it is missing, and never nothing
      expect(byRoot.get([...at, 'a'])).toMatchObject({ found: 'missing', digest: alone.root })
      expect(byRoot.with([{ path: [...at, 'a'], value: 6 }])).toMatchObject({ found: 'missing', digest: alone.root })
      expect(check(byRoot.root, [...at, 'a'], put.prove([...at, 'a'], ANY))).toMatchObject({ value: 5 })
      // It goes on as a state of its own, and the state around it follows by the new root alone
      const next = mine(alone.with([{ path: ['a'], value: 6 }]))
      const followed = mine(byRoot.with([{ path: at, known: next.root, private: keys !== undefined }]))
      expect(hex(followed.root)).toBe(hex(mine(put.with([{ path: [...at, 'a'], value: 6 }])).root))
      if (keys) {
        const judge = mine(Tree.open(tree.root, tree.record(t => { mine(t.with(known)) }, ANY), LIMITS, tree.keysFor(known)))
        expect(judge.covered(known)).toBe(true)
        expect(hex(mine(judge.with(known)).root)).toBe(hex(put.root))
      }
      // Not of the other kind, not in place of the whole, not as a list's item, and no other length
      const list = mine(Tree.of([{}], keys))
      expect(() => tree.with([{ path: at, known: alone.root, private: keys === undefined }])).toThrow('STATE_TREE_EDIT')
      expect(() => tree.with([{ path: [], known: alone.root, private: keys !== undefined }])).toThrow('STATE_TREE_EDIT')
      expect(() => list.with([{ path: [0], known: alone.root, private: keys !== undefined }])).toThrow('STATE_TREE_EDIT')
      expect(() => list.with([{ path: [1], known: alone.root, private: keys !== undefined }])).toThrow('STATE_TREE_EDIT')
      expect(() => tree.with([{ path: at, known: alone.root.slice(1), private: keys !== undefined }])).toThrow('STATE_TREE_DIGEST')
    }
    for (const tree of made) tree.release()
    expect(treeNodes()).toBe(0)
  })

  it('tells what is missing instead of guessing, and stays usable', () => {
    const tree = Tree.of({ a: { x: 1 }, b: { y: 2 } })
    const part = Tree.open(tree.root, tree.prove(['a', 'x']), LIMITS)
    expect(part.get(['a', 'x'])).toMatchObject({ value: 1 })
    expect(part.get(['b', 'y'])).toMatchObject({ found: 'missing' })
    expect(part.with([{ path: ['b', 'y'], value: 3 }])).toMatchObject({ found: 'missing' })
    expect(() => part.next({ b: { y: 2 } }, { b: { y: 3 } })).toThrow('STATE_TREE_MISSING')
    expect(() => Tree.open(tree.root, tree.prove(['a', 'x']), { maxBytes: 10, maxNodes: 99 })).toThrow('too many bytes')
    expect(() => Tree.open(tree.root, tree.prove(['a', 'x']), { maxBytes: 999, maxNodes: 3 })).toThrow('too many nodes')
    part.release()
    tree.release()
    expect(treeNodes()).toBe(0)
  })

  it('gives the answers of the shared vectors', () => {
    interface Written { path: object[]; gone?: true; state?: string; record?: string }
    const v = JSON.parse(readFileSync(new URL('../vectors/tree-v1.json', import.meta.url), 'utf8')) as {
      proofs: { root: string; path: object[]; proof: string; answer: false | { found: string; digest: string } }[]
      refused: { why: string; root: string; path: object[]; proof: string }[]
      missing: { why: string; root: string; path: object[]; proof: string }[]
      shown: { why: string; root: string; path: object[]; proof: string; value: string }[]
      refusedEdits: { why: string; state: string; edits: Written[] }[]
      stateKey: string
      covered: { state: string; root: string; cases: { why: string; edits: Written[]; witness: string; by: { why: string; keys?: string; stateKeys?: string[]; covered: boolean }[] }[] }
      randomEdits: { cases: { edits: Written[]; keys: string; keysHash: string }[] }
    }
    const bytes = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, 'hex'))
    const pathOf = (steps: object[]): Path => steps.map(s => ('text' in s ? s.text as string : 'number' in s ? BigInt(s.number as string) : bytes((s as { bytes: string }).bytes)))
    for (const p of v.proofs) {
      const answer = checkAlone(bytes(p.root), pathOf(p.path), bytes(p.proof))
      expect(answer.found === false ? false : { found: answer.found, digest: hex(answer.digest) }).toEqual(p.answer && { found: p.answer.found, digest: p.answer.digest })
    }
    for (const r of [...v.refused, ...v.missing]) expect(() => checkAlone(bytes(r.root), pathOf(r.path), bytes(r.proof)), r.why).toThrow('STATE_TREE_WITNESS')
    for (const s of v.shown) for (const read of [check, checkAlone]) expect(read(bytes(s.root), pathOf(s.path), bytes(s.proof)), s.why).toMatchObject({ found: 'value', value: decodePlain(bytes(s.value)) })
    const editsOf = (all: Written[]): Edit[] => all.map(e => ({ path: pathOf(e.path), ...(e.gone ? { gone: true } : e.record ? { record: bytes(e.record) } : { value: decodeCanonicalCbor(bytes(e.state!), DEFAULT_DECODE_LIMITS) }) }))
    for (const r of v.refusedEdits) {
      const tree = Tree.of(decodeCanonicalCbor(bytes(r.state), DEFAULT_DECODE_LIMITS))
      const edits = editsOf(r.edits)
      expect(() => tree.with(edits), r.why).toThrow('STATE_TREE_EDIT')
      tree.release()
    }
    const whole = Tree.of(decodeCanonicalCbor(bytes(v.covered.state), DEFAULT_DECODE_LIMITS), [keyOf(bytes(v.stateKey))])
    for (const c of v.covered.cases) {
      const edits = editsOf(c.edits)
      expect(hex(whole.keysFor(edits)), c.why).toBe(c.by[0]!.keys)
      expect(hex(whole.record(t => { t.covered(edits) }, ANY)), c.why).toBe(c.witness)
      for (const b of c.by) {
        const judge = Tree.open(bytes(v.covered.root), bytes(c.witness), LIMITS, b.keys === undefined ? b.stateKeys?.map(k => keyOf(bytes(k))) : bytes(b.keys) as EditKeys)
        expect(judge.covered(edits), `${c.why}: ${b.why}`).toBe(b.covered)
        judge.release()
      }
    }
    for (const c of v.randomEdits.cases) {
      const keys = whole.keysFor(editsOf(c.edits))
      expect([hex(keys), hex(editKeysHash(keys))]).toEqual([c.keys, c.keysHash])
    }
    whole.release()
    expect(() => editKeysHash(Uint8Array.of(1) as EditKeys)).toThrow('STATE_TREE_EDIT')
  })
})
