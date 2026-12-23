import { expect, it } from 'vitest'
import { type Digest, digestBytes, digestOf } from './blake3.js'
import { EMPTY, emptyList, keyBytes, KIND, type Path, placeOf, rootSalted, type Step, topDigest, TREE_FORMAT, USES, valueDigest } from './layout.js'
import { EMPTY_LIST, type List, listRoot, listWith } from './list.js'
import { type Hashed, mapInnerDigest, mapLeafDigest, mapRoot, mapWith } from './map.js'
import { modelDigest, modelList, modelMap, modelSalts } from './model.test-support.js'
import { check, prove, recordWitness, StateView } from './witness.js'
import { type Edit, plainBytes, plainOf, recordNode, treeOf } from './tree.js'
import { DEFAULT_DECODE_LIMITS, decodeCanonicalCbor } from '@chronolog/canonical'
import { encodeValue } from '../value.js'

const hex = (d: Digest | Uint8Array): string => Buffer.from(d instanceof Int32Array ? digestBytes(d) : d).toString('hex')
const stateKey = Uint8Array.from({ length: 32 }, (_, i) => i)
const salts = rootSalted(stateKey)

const stepOf = (s: Step): object => (typeof s === 'string' ? { text: s } : s instanceof Uint8Array ? { bytes: hex(s) } : { number: String(s) })
const editOf = (e: { readonly path: Path } & ({ readonly value: unknown } | { readonly gone: true })): object =>
  ({ path: e.path.map(stepOf), ...('gone' in e ? { gone: true } : { state: hex(encodeValue(e.value)) }) })
/** Two places with `bits` in common, the way someone would look for them. */
const pair = (bits: number): [Digest, Digest] => {
  const a = digestBytes(placeOf('pair'))
  const b = a.slice()
  b[bits >> 3]! ^= 128 >> (bits & 7)
  return [digestOf(a), digestOf(b)]
}
const u64 = (n: number): number[] => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return [...b] }

/** A text that begins with U+FEFF. Many decoders drop it. */
const MARKED = '\ufeffa'

/** What every implementation of the tree must build and refuse. `vitest run -u` writes the file after a change of the format. */
function vectors(): object {
  const digest = (n: number): Digest => valueDigest(plainBytes(n))
  const map = (entries: readonly (readonly [Digest, Digest])[]): object =>
    ({ entries: entries.map(e => e.map(hex)), root: hex(mapRoot(mapWith<Hashed>(null, entries.map(([place, d]) => ({ place, value: { digest: d } }))).root)) })
  const items = (count: number): object => {
    const list = Array.from({ length: count }, (_, index) => ({ index, value: { digest: digest(index) } }))
    return { items: list.map(i => hex(i.value.digest)), root: hex(listRoot(listWith(EMPTY_LIST as List<Hashed>, count, list))) }
  }
  const numbered = (n: number): [Digest, Digest][] => Array.from({ length: n }, (_, i) => [placeOf(i), digest(i)])
  const state = {
    title: 'Räder', paid: { p1: { to: 'shop', amount: 5 }, 'p1/note': { to: 'me', amount: 0.5 } }, list: ['a', 'b', 'c', 'd', 'e'], none: null, empty: {}, no: [],
    big: 12345678901234567890n, minus: -7, raw: Uint8Array.of(1, 2, 3), long: 'é'.repeat(5000), blob: new Uint8Array(4097).fill(9), many: Object.fromEntries(numbered(30).map((_, i) => [`k${i}`, i])),
  }
  const states = [null, true, 0, -1, 1.5, MARKED, 'x'.repeat(4096), 'x'.repeat(4097), {}, [], [[]], { a: undefined, b: 1 }, new Map<Step, unknown>([[1, 'one'], ['1', 'text'], [Uint8Array.of(1), 'bytes']]), state]
  const proofs: object[] = []
  const paths: Path[] = [
    [], ['title'], ['title', 'x'], ['paid', 'p1', 'amount'], ['paid', 'p1/note'], ['paid', 'p1', 'note'], ['list', 0], ['list', 4], ['list', 5], ['list', -1], ['list', '0'],
    ['empty', 'x'], ['no', 0], ['long'], ['blob', 0], ['many', 'k17'], ['many', 'k30'], ['many', 'k31'], ['many', 17], ['big'], ['raw'], ['none'],
  ]
  for (const s of [undefined, salts]) {
    const tree = treeOf(state, s)
    for (const path of paths) {
      const proof = prove(tree, path, s)
      const answer = check(tree.digest, path, proof)
      proofs.push({
        root: hex(tree.digest), path: path.map(stepOf), proof: hex(proof),
        answer: answer.found === false ? false
          : { found: answer.found, digest: hex(answer.digest), ...(answer.found === 'value' ? { value: hex(plainBytes(answer.value)) } : 'count' in answer ? { count: answer.count } : {}) },
      })
    }
  }
  const one = treeOf({ a: 1 })
  const a = placeOf('a')
  const leaf = mapLeafDigest(a, digest(1))
  const under = hexBit(a) === 0 ? mapInnerDigest(leaf, EMPTY) : mapInnerDigest(EMPTY, leaf)
  const entry = [8, ...digestBytes(a), 1, 1, 0, 0, 0, 1]
  const refuse = (why: string, root: Digest, path: Path, proof: readonly number[] | Uint8Array): object => ({ why, root: hex(root), path: path.map(stepOf), proof: hex(Uint8Array.from(proof)) })
  const record = Uint8Array.from({ length: 64 }, (_, i) => i)
  const list = treeOf([1, 2, 3])
  return {
    format: TREE_FORMAT,
    note: 'Digests, keys and proofs are in hex. A state is in canonical CBOR, with doubles. Written by packages/state-tree/src/oracle/vectors.test.ts',
    uses: Object.fromEntries(Object.entries(USES).map(([name, key]) => [name, hex(key)])),
    empty: { map: hex(EMPTY), list: [0, 1, 2, 3, 20].map(level => ({ level, root: hex(emptyList(level)) })) },
    keys: ['', 'a', '1', 'é', 1, 0, -1, Number.MAX_SAFE_INTEGER, -(2n ** 63n), Uint8Array.of(0x31), new Uint8Array(0), MARKED].map(k => ({ key: stepOf(k), bytes: hex(keyBytes(k)), place: hex(placeOf(k)) })),
    maps: [[], numbered(1), numbered(2), numbered(3), numbered(100), pair(1).map((p, i) => [p, digest(i)] as const), pair(64).map((p, i) => [p, digest(i)] as const), pair(255).map((p, i) => [p, digest(i)] as const)].map(map),
    lists: [0, 1, 2, 3, 4, 5, 8, 9, 33].map(items),
    tops: ([[EMPTY, KIND.map, 0], [EMPTY, KIND.list, 0], [leaf, KIND.map, 1], [leaf, KIND.list, 2 ** 40 + 1], [leaf, KIND.text, 5000], [leaf, KIND.bytes, 5000]] as const)
      .map(([root, kind, count]) => ({ root: hex(root), kind, count, digest: hex(topDigest(root, kind, count)), salt: hex(salts.salt), salted: hex(topDigest(root, kind, count, salts.salt)) })),
    records: [{ bytes: hex(record), digest: hex(recordNode(record).digest) }],
    stateKey: hex(stateKey),
    states: states.map(v => ({ state: hex(encodeValue(v)), digest: hex(treeOf(v).digest), salted: hex(treeOf(v, salts).digest) })),
    proofs,
    changes: [undefined, salts].map(s => {
      const tree = treeOf(state, s)
      const edits = [
        { path: ['paid', 'p1', 'amount'], value: 4 }, { path: ['paid', 'p2'], value: { to: 'me', amount: 1 } }, { path: ['paid', 'p1/note'], gone: true as const },
        { path: ['list', 5], value: 'f' }, { path: ['list', 0], value: null }, { path: ['many', 'k3'], gone: true as const },
      ]
      let after = EMPTY
      const witness = recordWitness(tree, w => { after = (w.with(edits) as StateView).root }, s)
      return {
        salted: s !== undefined, root: hex(tree.digest), witness: hex(witness), after: hex(after),
        edits: edits.map(editOf),
      }
    }),
    /** Witnesses that are taken, and the plain value they show. */
    shown: [undefined, salts].map(s => {
      const tree = treeOf(MARKED, s)
      return { why: 'a text that begins with U+FEFF', root: hex(tree.digest), path: [], proof: hex(prove(tree, [], s)), value: hex(plainBytes(MARKED)) }
    }),
    /** Edits that every implementation refuses, on the whole state. */
    refusedEdits: ([
      ['item -1 goes from an empty list', [], [{ path: [-1], gone: true }]],
      ['the same inside a state', { l: [] }, [{ path: ['l', -1], gone: true }]],
      ['items -1 and -2 go', [], [{ path: [-2], gone: true }, { path: [-1], gone: true }]],
      ['the last item goes with item -1', [1], [{ path: [0], gone: true }, { path: [-1], gone: true }]],
      ['item -1 is set', [1], [{ path: [-1], value: 2 }]],
      ['an edit inside item -1', [[1]], [{ path: [-1, 0], value: 2 }]],
      ['the item past the end goes', [1], [{ path: [1], gone: true }]],
      ['the last item goes with the one past the end', [1], [{ path: [0], gone: true }, { path: [1], gone: true }]],
      ['an item 2^32 past another goes', [1], [{ path: [2 ** 32], gone: true }]],
      ['an item is put past a gap', [1], [{ path: [2], value: 2 }]],
      ['an item is put 2^32 past the end', [1], [{ path: [2 ** 32 + 1], value: 2 }]],
      ['the greatest number there is', [1], [{ path: [2n ** 63n - 1n], value: 2 }]],
      ['the least', [1], [{ path: [-(2n ** 63n)], gone: true }]],
    ] as const satisfies readonly (readonly [string, unknown, readonly Edit[]])[]).map(([why, from, edits]) => ({ why, state: hex(encodeValue(from)), edits: edits.map(editOf) })),
    /** They lead to their root, and do not show what is asked for. */
    missing: [
      refuse('a map not opened on the way', one.digest, ['a'], [0, 3, ...u64(1), 0, ...digestBytes(leaf)]),
      refuse('a list not opened although it has the item', list.digest, [2], prove(list, [])),
    ],
    refused: [
      refuse('an entry alone in its part, not written as one', topDigest(under, KIND.map, 2), ['a'], [0, 3, ...u64(2), 9, ...(hexBit(a) === 0 ? [...entry, 7] : [7, ...entry])]),
      refuse('the same, with the entry not opened', topDigest(under, KIND.map, 2), ['none'], [0, 3, ...u64(2), 9, ...(hexBit(a) === 0 ? [0, ...digestBytes(leaf), 7] : [7, 0, ...digestBytes(leaf)])]),
      refuse('the same, with the count that fits', topDigest(under, KIND.map, 1), ['a'], [0, 3, ...u64(1), 9, ...(hexBit(a) === 0 ? [...entry, 7] : [7, ...entry])]),
      refuse('two parts and a count of one', topDigest(mapInnerDigest(leaf, leaf), KIND.map, 1), [], [0, 3, ...u64(1), 9, 0, ...digestBytes(leaf), 0, ...digestBytes(leaf)]),
      refuse('a long text written whole', valueDigest(encodeValue('x'.repeat(4097))), [], [0, 1, 4, 16, 0, 0, ...encodeValue('x'.repeat(4097))]),
      refuse('a short text cut in pieces', topDigest(leaf, KIND.text, 4096), [], [0, 5, ...u64(4096), ...digestBytes(leaf)]),
      refuse('a count that JavaScript cannot hold', topDigest(leaf, KIND.text, 2 ** 53), [], [0, 5, ...u64(2 ** 53), ...digestBytes(leaf)]),
      refuse('a map deeper than a place has bits', EMPTY, [], [0, 3, ...u64(2), ...Array.from({ length: 257 }, () => 9)]),
      refuse('an entry on the wrong side', topDigest(mapInnerDigest(leaf, leaf), KIND.map, 2), ['a'], [0, 3, ...u64(2), 9, ...entry, ...entry]),
      refuse('a count of two for one entry', topDigest(leaf, KIND.map, 2), ['a'], [0, 3, ...u64(2), ...entry]),
      refuse('a map that has entries, said to be empty', one.digest, ['a'], [0, 3, ...u64(0), 7]),
      refuse('an empty part written out', topDigest(EMPTY, KIND.map, 1), ['a'], [0, 3, ...u64(1), 0, ...digestBytes(EMPTY)]),
      refuse('containers nested deeper than any value', EMPTY, [], [0, ...Array.from({ length: 65 }, () => [4, ...u64(1)]).flat(), 1, 1, 0, 0, 0, 1]),
      refuse('an object written as a plain value', valueDigest(encodeValue({})), [], [0, 1, 1, 0, 0, 0, 0xa0]),
      refuse('a whole number written as a double', valueDigest(Uint8Array.of(0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0)), [], [0, 1, 9, 0, 0, 0, 0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0]),
      refuse('a number written the long way', valueDigest(Uint8Array.of(0x18, 1)), [], [0, 1, 2, 0, 0, 0, 0x18, 1]),
      refuse('a byte after the end', one.digest, ['a'], [...prove(one, ['a']), 0]),
      refuse('the proof under another root', list.digest, ['a'], prove(one, ['a'])),
    ],
  }
}

const hexBit = (place: Digest): number => digestBytes(place)[0]! >> 7

it('keeps the format: the vectors other implementations read are the ones this one makes', async () => {
  const v = vectors() as {
    maps: { entries: [string, string][]; root: string }[]; lists: { items: string[]; root: string }[]
    refused: { why: string; root: string; path: object[]; proof: string }[]
    missing: { why: string; root: string; path: object[]; proof: string }[]
    shown: { why: string; root: string; proof: string; value: string }[]
    refusedEdits: { why: string; state: string; edits: { path: { text?: string; number?: string }[]; gone?: true; state?: string }[] }[]
  }
  await expect(`${JSON.stringify(v, null, 1)}\n`).toMatchFileSnapshot('../../vectors/tree-v1.json')
  const bytes = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, 'hex'))
  // The plain model, which shares no code with the library, gives the same roots
  for (const m of v.maps) expect(hex(modelMap(m.entries.map(([p, d]) => [bytes(p), bytes(d)])))).toBe(m.root)
  for (const l of v.lists) expect(hex(modelList(l.items.map(bytes)))).toBe(l.root)
  for (const r of [...v.refused, ...v.missing]) {
    const path = r.path.map(s => ('text' in s ? s.text as string : Number((s as { number: string }).number)))
    expect(() => check(digestOf(bytes(r.root)), path, bytes(r.proof)), r.why).toThrow('STATE_TREE_WITNESS')
  }
  for (const s of v.shown) expect(check(digestOf(bytes(s.root)), [], bytes(s.proof)), s.why).toMatchObject({ found: 'value', value: plainOf(bytes(s.value)) })
  for (const r of v.refusedEdits) {
    const edits = r.edits.map((e): Edit => ({ path: e.path.map(s => s.text ?? BigInt(s.number!)), ...(e.gone ? { gone: true } : { value: decodeCanonicalCbor(bytes(e.state!), DEFAULT_DECODE_LIMITS) }) }))
    expect(() => new StateView(treeOf(decodeCanonicalCbor(bytes(r.state), DEFAULT_DECODE_LIMITS))).with(edits), r.why).toThrow(/STATE_TREE_(EDIT|GAP|INDEX)/u)
  }
  const sample = { a: [1, { b: 'x'.repeat(5000) }] }
  expect(hex(treeOf(sample, salts).digest)).toBe(hex(modelDigest(sample, modelSalts(stateKey))))
})
