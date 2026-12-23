import { expect, it } from 'vitest'
import { type Digest, digestBytes, digestOf, sameDigest } from './blake3.js'
import { blindDigest, EMPTY, emptyList, keyBytes, keyWithin, KIND, type Path, type PlaceKey, placeOf, rootKey, saltOf, type Step, topDigest, TREE_FORMAT, USES, valueDigest } from './layout.js'
import { EMPTY_LIST, type List, listRoot, listWith } from './list.js'
import { type Hashed, mapInnerDigest, mapLeafDigest, mapRoot, mapWith } from './map.js'
import { modelDigest, modelKey, modelList, modelMap } from './model.test-support.js'
import { check, openWitness, prove, recordWitness, StateView } from './witness.js'
import { comparePaths, type Edit, type EditKey, type EditKeys, editKeysHash, KeyError, type Keys, keysAt, keysOfEdit, plainBytes, plainOf, recordNode, stateKeys, type StateKeys, type TreeNode, treeOf, writtenWith } from './tree.js'
import { DEFAULT_DECODE_LIMITS, decodeCanonicalCbor } from '@chronolog/canonical'
import { encodeValue } from '../value.js'

const hex = (d: Digest | Uint8Array): string => Buffer.from(d instanceof Int32Array ? digestBytes(d) : d).toString('hex')
const stateKey = Uint8Array.from({ length: 32 }, (_, i) => i)
const root = rootKey(stateKey)
const mine: StateKeys = [root]
const ofState: Keys = { state: mine }
const keyHex = (k: PlaceKey): object => ({ secret: hex(k.secret), inside: hex(k.inside) })

const stepOf = (s: Step): object => (typeof s === 'string' ? { text: s } : s instanceof Uint8Array ? { bytes: hex(s) } : { number: String(s) })
const editOf = (e: Edit): object =>
  ({ path: e.path.map(stepOf), ...('gone' in e ? { gone: true } : 'record' in e ? { record: hex(e.record) } : 'known' in e ? { known: hex(e.known), private: e.private } : { state: hex(encodeValue(e.value)) }) })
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

const refuses = (run: () => unknown): boolean => { try { run(); return false } catch { return true } }
const keysHex = (keys: EditKeys): object => { const { bytes, hash } = editKeysHash(keys); return { keys: hex(bytes), keysHash: hex(hash) } }
/** Lists of one item, as deep as the kernel's decoder does not go by itself. */
const decodeDeep = (cbor: string): unknown => {
  let depth = 0
  while (cbor.startsWith('81', 2 * depth)) depth += 1
  let value: unknown = decodeCanonicalCbor(new Uint8Array(Buffer.from(cbor.slice(2 * depth), 'hex')), DEFAULT_DECODE_LIMITS)
  for (; depth > 0; depth--) value = [value]
  return value
}
/** One edit with all that a judge gets: the witness and, for a private state, the keys of this edit. */
const changeOf = (tree: TreeNode, edits: readonly Edit[], s: PlaceKey | undefined): object => {
  const keys = s && keysOfEdit(tree, edits, [s])
  const has = keys && { edit: keys }
  const run = (state: StateView): StateView => state.with(edits) as StateView
  const witness = recordWitness(tree, run, has, true)
  const judge = openWitness(tree.digest, witness, { maxBytes: witness.length, maxNodes: witness.length }, has)
  return {
    private: s !== undefined, root: hex(tree.digest), witness: hex(witness), neighbours: refuses(() => recordWitness(tree, run, has)), ...(keys && keysHex(keys)),
    after: hex(run(judge).root), edits: edits.map(editOf),
  }
}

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
  for (const s of [undefined, root]) {
    const tree = treeOf(state, s)
    for (const path of paths) {
      const proof = prove(tree, path, true)
      const answer = check(tree.digest, path, proof)
      proofs.push({
        root: hex(tree.digest), private: s !== undefined, path: path.map(stepOf), proof: hex(proof), neighbours: refuses(() => prove(tree, path)),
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
  // A list in a list, a map in it, and a member and an item of that
  const places = [{ path: [] as Path, key: root }]
  for (const [step, member] of [[2, 2], [2 ** 40, 2 ** 40], ['a', a], [Uint8Array.of(1), placeOf(Uint8Array.of(1))]] as const) {
    const last = places.at(-1)!
    places.push({ path: [...last.path, step], key: keyWithin(last.key.inside, member) })
  }
  const nested = (depth: number, inner: readonly number[]): string => hex(Uint8Array.from([...Array.from({ length: depth }, () => 0x81), ...inner]))
  /** A witness of lists with one item each inside each other. */
  const nestedWitness = (depth: number, inner: readonly number[]): number[] => [0, ...Array.from({ length: depth }, () => [4, ...u64(1)]).flat(), ...inner]
  const above = (depth: number, inner: Digest): Digest => Array.from({ length: depth }).reduce<Digest>(d => topDigest(d, KIND.list, 1), inner)
  const pairOf = treeOf([1, 2], root)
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
      .map(([root, kind, count]) => ({ root: hex(root), kind, count, digest: hex(topDigest(root, kind, count)) })),
    records: [{ bytes: hex(record), digest: hex(recordNode(record).digest) }],
    stateKey: hex(stateKey),
    /** The keys of places in a private state, and what a place with the value 1 is. */
    places: places.map(({ path, key }) => ({ path: path.map(stepOf), ...keyHex(key), state: '01', salt: hex(saltOf(key.secret, digest(1))), blind: hex(blindDigest(saltOf(key.secret, digest(1)), digest(1))) })),
    states: states.map(v => ({ state: hex(encodeValue(v)), digest: hex(treeOf(v).digest), private: hex(treeOf(v, root).digest) })),
    proofs,
    changes: [undefined, root].map(s => {
      const tree = treeOf(state, s)
      const edits = [
        { path: ['paid', 'p1', 'amount'], value: 4 }, { path: ['paid', 'p2'], value: { to: 'me', amount: 1 } }, { path: ['paid', 'p1/note'], gone: true as const },
        { path: ['list', 5], value: 'f' }, { path: ['list', 0], value: null }, { path: ['many', 'k3'], gone: true as const }, { path: ['empty'], value: [] },
      ]
      return changeOf(tree, edits, s)
    }),
    /** An edit at the empty path, one that takes away the last entries of a list, and none at all. */
    smallChanges: [undefined, root].flatMap(s => [
      changeOf(treeOf([1, 2], s), [{ path: [], value: { a: 1 } }], s), changeOf(treeOf([1, 2, 3, 4, 5], s), [{ path: [4], gone: true }, { path: [3], gone: true }], s),
      changeOf(treeOf([1, 2], s), [], s),
    ]),
    /**
     * The same, with a wrong key for a place that is new: another root, and no error. Nothing can tell, so whoever takes keys from somebody else compares their
     * hash with the one the signer committed to.
     */
    wrongKey: (() => {
      const edits: Edit[] = [{ path: [2], value: 3 }]
      const keys = keysOfEdit(pairOf, edits, mine)
      const wrong = keys.map(k => (k.path.length === 0 ? k : { ...k, key: { secret: placeOf('wrong') } }))
      const after = (k: EditKeys): string => hex((new StateView(pairOf, { edit: k }).with(edits) as StateView).root)
      return { state: hex(encodeValue([1, 2])), edits: edits.map(editOf), right: { ...keysHex(keys), after: after(keys) }, wrong: { ...keysHex(wrong), after: after(wrong) } }
    })(),
    /** Edits of a list with two items, by who has no key, the wrong one, or one too many. `lacks` is no verdict: the device lacks the key. */
    refusedKeys: ([
      ['a private state without a key', root, {}], ['a private state with the key of another', root, { stateKeys: [hex(new Uint8Array(32))], lacks: true }], ['a public state with a key', undefined, { stateKeys: [hex(stateKey)] }],
      ['the new secret of the list alone, where an entry is put in', root, keysHex([{ path: [], key: { secret: root.secret } }])],
      ['a wrong old secret beside the right new one', root, keysHex(keysOfEdit(pairOf, [{ path: [2], value: 3 }], mine).map(k => (k.path.length === 0 ? { ...k, key: { ...k.key, old: placeOf('wrong') } } : k)))],
    ] as const).map(([why, s, has]) => ({ why, private: s !== undefined, state: hex(encodeValue([1, 2])), edits: [editOf({ path: [2], value: 3 })], ...has })),
    /** Whether a read or an edit of a private state needs leave to show neighbours. */
    neighbours: neighbourCases(),
    covered: coveredCases(),
    contradictions: contradictions(),
    otherKeys: otherKeys(),
    /** States that several keys wrote. */
    written: writtenCases(),
    /** Keys that `keysOfEdit` makes always cover the edit, whether it is refused (no `after`) or not. */
    randomEdits: randomEdits(),
    /** Witnesses that are taken, and the plain value they show. */
    shown: [undefined, root].map(s => {
      const tree = treeOf(MARKED, s)
      return { why: 'a text that begins with U+FEFF', root: hex(tree.digest), path: [], proof: hex(prove(tree, [])), value: hex(plainBytes(MARKED)) }
    }).concat([{ why: 'a value 256 steps deep', root: hex(above(256, digest(1))), path: Array.from({ length: 256 }, () => stepOf(0)) as never[], proof: hex(Uint8Array.from(nestedWitness(256, [1, 1, 0, 0, 0, 1]))), value: '01' }]),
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
    /** CBOR of states as deep as they may be, and what is refused as a state. */
    deepStates: [nested(256, [1]), nested(256, [0x80]), nested(256, [0xa0]), nested(256, [0x59, 0x10, 0x01, ...new Array<number>(4097).fill(7)])]
      .map(cbor => ({ state: cbor, digest: hex(treeOf(decodeDeep(cbor)).digest), private: hex(treeOf(decodeDeep(cbor), root).digest) })),
    refusedStates: [
      ['257 steps deep', nested(257, [1])], ['a list 256 steps deep with an item', nested(256, [0x81, 1])], ['a map 256 steps deep with an entry', nested(256, [0xa1, 0x61, 0x61, 1])],
      ['something after its end', '0101'], ['a long head', '1801'], ['a list without a length', '9f01ff'], ['a whole number as a double', 'fb3ff0000000000000'], ['no number', 'fb7ff8000000000000'],
      ['a large number that starts with 0', 'c24a00070707070707070707'], ['a large number that is none', 'c24107'], ['a number of 1,025 bytes', `c2590401${'07'.repeat(1025)}`], ['no UTF-8', '61ff'],
      ['a surrogate', '63eda080'], ['keys in the wrong order', 'a2616201616101'], ['one key twice', 'a2616101616101'], ['a key that is a double', 'a1fb3ff800000000000001'], ['a key of 2^63', 'a11b800000000000000001'],
      ['undefined', 'f7'], ['half a value', '8201'], ['nothing', ''],
    ].map(([why, cbor]) => ({ why, state: cbor })),
    /** They lead to their root, and do not show what is asked for. */
    missing: [
      refuse('a map not opened on the way', one.digest, ['a'], [0, 3, ...u64(1), 0, ...digestBytes(leaf)]),
      refuse('a list not opened although it has the item', list.digest, [2], prove(list, [])),
      refuse('a root not opened, in the public form', pairOf.digest, [], [0, 0, ...digestBytes(pairOf.digest)]),
      refuse('the same in the private one', list.digest, [], [1, 0, ...digestBytes(list.digest)]),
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
      refuse('a value 257 steps deep', above(257, digest(1)), [], nestedWitness(257, [1, 1, 0, 0, 0, 1])),
      refuse('a list 256 steps deep with something in it, not opened', above(256, topDigest(leaf, KIND.list, 2)), [], nestedWitness(256, [4, ...u64(2), 0, ...digestBytes(leaf)])),
      refuse('a map 256 steps deep with something in it, not opened', above(256, topDigest(leaf, KIND.map, 1)), [], nestedWitness(256, [3, ...u64(1), 0, ...digestBytes(leaf)])),
      refuse('a public state in the private form', treeOf([]).digest, [], [1, 4, ...digestBytes(EMPTY), ...u64(0)]),
      refuse('a private state in the public form', treeOf([], root).digest, [], [0, 4, ...u64(0)]),
      refuse('a private state in the form of a public one, its blind as a record', treeOf([], root).digest, [], [0, 2, ...digestBytes(saltOf(root.secret, treeOf([]).digest)), ...digestBytes(treeOf([]).digest)]),
      refuse('another salt', pairOf.digest, [], prove(pairOf, []).map((b, i) => (i === 2 ? b ^ 1 : b))),
      refuse('an object written as a plain value', valueDigest(encodeValue({})), [], [0, 1, 1, 0, 0, 0, 0xa0]),
      refuse('a whole number written as a double', valueDigest(Uint8Array.of(0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0)), [], [0, 1, 9, 0, 0, 0, 0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0]),
      refuse('a number written the long way', valueDigest(Uint8Array.of(0x18, 1)), [], [0, 1, 2, 0, 0, 0, 0x18, 1]),
      refuse('a byte after the end', one.digest, ['a'], [...prove(one, ['a']), 0]),
      refuse('the proof under another root', list.digest, ['a'], prove(one, ['a'])),
    ],
  }
}

/** Item 5 of a list and the member named 5 of a map have one step and two different keys. */
const NUMBERED = { list: [0, 1, 2, 3, 4, { x: 1 }], map: new Map<Step, unknown>([[5, { x: 1 }], ['a', 1]]), n: 7 }
const TWINS = { list: new Map<Step, unknown>([[5, { x: 1 }], [6, 0]]), map: [0, 1, 2, 3, 4, { x: 1 }], n: 7 }

/** Somebody's keys: of one edit, one state key, or none; and how the file has them. */
const has = (k: EditKeys | Uint8Array | undefined): Keys | undefined => k && (k instanceof Uint8Array ? { state: stateKeys(k) } : { edit: k })
const written = (k: EditKeys | Uint8Array | undefined): object => (k === undefined ? {} : k instanceof Uint8Array ? { stateKeys: [hex(k)] } : { keys: hex(editKeysHash(k).bytes) })

/** Whether keys cover an edit: with all it needs, each left out, wrong or without its inside, and made for the other kind of container. */
function coveredCases(): object {
  const tree = treeOf(NUMBERED, root)
  const twins = treeOf(TWINS, root)
  const open = treeOf(NUMBERED)
  const wrongKey = new Uint8Array(32)
  const by = (t: TreeNode, witness: Uint8Array, edits: readonly Edit[], keys: Keys | undefined): boolean | 'missing' => {
    const judged = openWitness(t.digest, witness, { maxBytes: witness.length, maxNodes: witness.length }, keys).covered(edits)
    return typeof judged === 'object' ? 'missing' : judged
  }
  const cases = ([
    ['through a list', [{ path: ['list', 5, 'x'], value: 2 }]], ['through a map', [{ path: ['map', 5, 'x'], value: 2 }]], ['through both', [{ path: ['list', 5, 'x'], value: 2 }, { path: ['map', 5, 'x'], value: 2 }]],
    ['an item is put in', [{ path: ['list', 6], value: 2 }]], ['an entry is replaced', [{ path: ['map', 5], value: 2 }]], ['a map with a list in it', [{ path: ['map', 'b'], value: { y: [1] } }]],
    ['an empty list', [{ path: ['map', 'b'], value: [] }]], ['a record', [{ path: ['n'], record: new Uint8Array(64) }]], ['entries go', [{ path: ['map', 'a'], gone: true }, { path: ['list', 5], gone: true }]],
    ['the whole state', [{ path: [], value: { a: 1 } }]], ['none', []],
    ['refused: through an entry that is not there', [{ path: ['map', 'q', 'x'], value: 2 }]], ['refused: through a plain value', [{ path: ['n', 'x', 'y'], value: 2 }]],
    ['refused: a text in a list', [{ path: ['list', 'x'], value: 2 }]], ['refused: item -1', [{ path: ['list', -1, 'x'], value: 2 }]], ['refused: past a gap', [{ path: ['list', 9], value: 2 }]],
    ['refused: through an item past the end', [{ path: ['list', 2n ** 63n - 1n, 'x'], value: 2 }]], ['refused: from the middle', [{ path: ['list', 1], gone: true }]],
    ['refused: the state goes', [{ path: [], gone: true }]],
  ] as const satisfies readonly (readonly [string, readonly Edit[]])[]).map(([why, edits]) => {
    const keys = keysOfEdit(tree, edits, mine)
    const other = keysOfEdit(twins, edits, mine)
    const witness = recordWitness(tree, state => state.covered(edits), ofState, true)
    // The witness of the edit itself is enough for the question, also when it is refused
    const own = recordWitness(tree, state => { try { state.with(edits) } catch { /* so it is */ } }, ofState, true)
    const asked: [string, EditKeys | Uint8Array | undefined][] = [
      ['all', keys], ['the state key', stateKey], ['another state key', wrongKey], ['no key', undefined],
      ...keys.flatMap((k, i): [string, EditKeys][] => [
        [`without key ${i}`, keys.toSpliced(i, 1)], [`key ${i} wrong`, keys.with(i, { ...k, key: { ...k.key, secret: placeOf('wrong') } })],
        // Then what stands there has to be under this one
        [`key ${i} with an old secret`, keys.with(i, { ...k, key: { ...k.key, old: placeOf('wrong') } })],
        ...(k.key.inside ? [[`key ${i} without its inside`, keys.with(i, { ...k, key: { secret: k.key.secret } })] as [string, EditKeys]] : []),
      ]),
      ...keys.flatMap((k, i): [string, EditKeys][] => (other[i] === undefined || sameDigest(k.key.secret, other[i].key.secret) ? [] : [[`key ${i} as in the other kind of container`, keys.with(i, other[i])]])),
    ]
    return {
      why, edits: edits.map(editOf), refused: refuses(() => new StateView(tree, ofState).with(edits)), witness: hex(witness),
      by: asked.map(([name, k]) => {
        const covered = by(tree, witness, edits, has(k))
        expect(by(tree, own, edits, has(k)), `${why}: ${name}`).toBe(covered)
        return { why: name, ...written(k), covered }
      }),
      public: { witness: hex(recordWitness(open, state => state.covered(edits))), without: by(open, recordWitness(open, state => state.covered(edits)), edits, undefined), with: by(open, recordWitness(open, state => state.covered(edits)), edits, has(keys)) },
    }
  })
  // One way is closed, so the answer is missing, whatever else is wrong
  const edits: Edit[] = [{ path: ['map', 5, 'x'], value: 2 }, { path: ['list', 5, 'x'], value: 2 }]
  const keys = keysOfEdit(tree, edits, mine)
  const part = recordWitness(tree, state => state.get(['list', 5, 'x']))
  return {
    state: hex(encodeValue(NUMBERED)), root: hex(tree.digest), publicRoot: hex(open.digest), cases,
    closed: { edits: edits.map(editOf), witness: hex(part), by: [undefined, keys, keys.slice(1), keys.slice(0, 1), wrongKey].map(k => ({ ...written(k), covered: by(tree, part, edits, has(k)) })) },
  }
}

/** Edits that make no sense in any state: refused also by `covered` and by what makes keys, and where all is closed. */
function contradictions(): object {
  return ([
    ['one place twice', [{ path: ['n'], value: 2 }, { path: ['n'], value: [1] }]], ['set and taken away', [{ path: ['n'], value: 2 }, { path: ['n'], gone: true }]],
    ['one inside the other', [{ path: ['map', 5], value: 2 }, { path: ['a'], value: 1 }, { path: ['map', 5, 'x'], value: 2 }]],
    ['far inside one that goes', [{ path: ['list', 5, 'x', 1, 2], value: 1 }, { path: ['list'], gone: true }]], ['the whole state and a part', [{ path: [], value: 1 }, { path: ['n'], value: 2 }]],
    ['257 steps', [{ path: Array.from({ length: 257 }, () => 0), value: 1 }]],
  ] as const satisfies readonly (readonly [string, readonly Edit[]])[]).map(([why, edits]) => {
    const tree = treeOf(NUMBERED, root)
    const closed = openWitness(tree.digest, recordWitness(tree, () => undefined), { maxBytes: 99, maxNodes: 9 }, ofState)
    for (const run of [() => closed.with(edits), () => closed.covered(edits), () => keysOfEdit(tree, edits, mine)]) expect(run, why).toThrow('STATE_TREE_EDIT')
    return { why, edits: edits.map(editOf) }
  })
}

/** Keys that are not those that `keysOfEdit` makes. What is there too much does no harm, and nothing that is missing is made from what is given. */
function otherKeys(): object {
  const tree = treeOf(NUMBERED, root)
  const at = (path: Path, ...parts: (keyof PlaceKey)[]): EditKeys[number] => {
    const [key] = keysAt(tree, path, mine)
    return { path, key: { secret: key!.secret, ...(parts.includes('inside') && { inside: key!.inside }) } }
  }
  const wrong: EditKey = { secret: placeOf('wrong'), inside: placeOf('wrong too'), old: placeOf('and this') }
  const deep: Edit[] = [{ path: ['map', 5, 'x'], value: [1] }]
  const enough = [at([]), at(['map']), at(['map', 5]), at(['map', 5, 'x'], 'inside')]
  const whole: Edit[] = [{ path: [], value: { a: 1 } }]
  return ([
    ['exactly enough', true, deep, enough], ['an inside that nobody asks for', true, deep, [at([], 'inside'), ...enough.slice(1)]],
    ['both keys of the root, from which the others could be made', false, deep, [at([], 'inside')]], ['the same for the last step only', false, deep, [at([]), at(['map']), at(['map', 5], 'inside')]],
    ['a wrong key inside a value that is set', true, whole, [at([], 'inside'), { path: ['a'], key: wrong }]], ['a wrong key beside the way', true, deep, [...enough, { path: ['list'], key: wrong }]],
    ['a wrong key for a place that goes', true, [{ path: ['map', 5], gone: true }], [at([]), at(['map']), { path: ['map', 5], key: wrong }]],
  ] as const satisfies readonly (readonly [string, boolean, readonly Edit[], EditKeys])[]).map(([why, covers, edits, keys]) => {
    const view = new StateView(tree, { edit: keys })
    const after = (v: StateView): string => hex((v.with(edits) as StateView).root)
    expect(view.covered(edits), why).toBe(covers)
    if (covers) expect(after(view), why).toBe(after(new StateView(tree, ofState)))
    else expect(() => after(view), why).toThrow('STATE_TREE_EDIT')
    const sorted = [...keys].sort((a, b) => comparePaths(a.path, b.path))
    return { why, edits: edits.map(editOf), keys: hex(editKeysHash(sorted).bytes), covered: covers, ...(covers && { after: after(view) }) }
  })
}

/** A state under a first key, changed under more: what stands under which key, the keys of its places, and edits by a judge and by devices that lack a key. */
function writtenCases(): object {
  const keys = [1, 2, 3].map(n => new Uint8Array(32).fill(n))
  const all = stateKeys(...keys)
  const from = { money: { a: 5, b: { c: 6 } }, list: [1, [2], 3, 4], n: 1, same: 'x' }
  const steps: { why: string; with: number; edits: Edit[] }[] = [
    { why: 'under the first key', with: 0, edits: [{ path: ['money', 'a'], value: 6 }] },
    { why: 'a second key: one value in a map, and one is set to what it is', with: 1, edits: [{ path: ['money', 'a'], value: 7 }, { path: ['same'], value: 'x' }] },
    { why: 'a key that is not there is taken away: the map around it is written', with: 1, edits: [{ path: ['money', 'b', 'x'], gone: true }] },
    { why: 'a third key: a list gets shorter, and another map with something in it', with: 2, edits: [{ path: ['list', 3], gone: true }, { path: ['m'], value: { x: [1], y: {} } }] },
    { why: 'one more item, and an entry goes whose neighbour moves up', with: 2, edits: [{ path: ['list', 3], value: { y: 1 } }, { path: ['n'], gone: true }] },
    { why: 'no edits at all', with: 2, edits: [] },
  ]
  let tree = treeOf(from, all[0])
  const made = steps.map(s => {
    tree = (new StateView(tree, { state: all.slice(0, s.with + 1) }).with(s.edits) as StateView).tree
    return { why: s.why, with: s.with, edits: s.edits.map(editOf), root: hex(tree.digest) }
  })
  const places: Path[] = [[], ['money'], ['money', 'a'], ['money', 'b'], ['money', 'b', 'c'], ['same'], ['list'], ['list', 0], ['list', 1], ['list', 1, 0], ['list', 3], ['list', 3, 'y'], ['m'], ['m', 'x', 0], ['m', 'y']]
  const now = { money: { a: 7, b: { c: 6 } }, list: [1, [2], 3, { y: 1 }], same: 'x', m: { x: [1], y: {} } }
  const edits = ([
    ['through places of all three keys', [{ path: ['money', 'b', 'c'], value: [1] }, { path: ['list', 1, 0], value: 3 }, { path: ['m', 'x', 0], value: 2 }]],
    ['the whole state', [{ path: [], value: { a: 1 } }]], ['one goes', [{ path: ['money', 'a'], gone: true }]],
  ] as const satisfies readonly (readonly [string, readonly Edit[]])[]).map(([why, edits]) => {
    const handed = keysOfEdit(tree, edits, all)
    const witness = recordWitness(tree, s => s.with(edits), { state: all }, true)
    const part = (has: Keys): StateView => openWitness(tree.digest, witness, { maxBytes: witness.length, maxNodes: witness.length }, has)
    const has: [string, EditKeys | Uint8Array[]][] = [
      ['a judge', handed], ['all state keys', keys], ['the first one missing', keys.slice(1)], ['the second one missing', [keys[0]!, keys[2]!]], ['the last one missing', keys.slice(0, 2)],
      ['new secrets alone', handed.map(({ path, key: { secret, inside } }) => ({ path, key: { secret, ...(inside && { inside }) } }))],
      ['a wrong new secret under a right old one', handed.map((k, i) => (i === 0 ? { ...k, key: { ...k.key, old: k.key.old ?? k.key.secret, secret: placeOf('wrong') } } : k))],
    ]
    return {
      why, edits: edits.map(editOf), ...keysHex(handed), witness: hex(witness), after: hex((new StateView(tree, { state: all }).with(edits) as StateView).root),
      by: has.map(([name, k]) => {
        const isState = (x: EditKeys | Uint8Array[]): x is Uint8Array[] => x[0] instanceof Uint8Array
        const view = part(isState(k) ? { state: stateKeys(...k) } : { edit: k })
        const result = (() => { try { return { after: hex((view.with(edits) as StateView).root) } } catch (error) { return error instanceof KeyError ? { lacks: hex(error.digest) } : {} } })()
        return { why: name, ...(isState(k) ? { stateKeys: k.map(hex) } : { keys: hex(editKeysHash(k).bytes) }), covered: view.covered(edits), ...result }
      }),
    }
  })
  return [{
    stateKeys: keys.map(hex), state: hex(encodeValue(from)), steps: made,
    places: places.map(path => ({ path: path.map(stepOf), with: writtenWith(tree, path, all), keys: keysAt(tree, path, all).map(keyHex) })),
    holds: ([[[], now], [['money'], now.money], [['money'], { ...now.money, a: 6 }], [['list'], now.list], [['list'], [1, [2], 3]], [['m', 'y'], {}], [['m', 'y'], []], [['gone'], 1]] as const satisfies readonly (readonly [Path, unknown])[]).map(([path, value]) => {
      const witness = recordWitness(tree, s => s.holds(path, value), undefined, true)
      return { path: path.map(stepOf), value: hex(encodeValue(value)), witness: hex(witness), holds: new StateView(tree).holds(path, value) }
    }),
    edits,
  }]
}

function neighbourCases(): object {
  const put = (key: string): Edit => ({ path: [key], value: 2 })
  const take = (key: string): Edit => ({ path: [key], gone: true })
  return ([
    ['a key that is there', { a: 1, b: 1 }, ['a']], ['a missing one in an empty map', {}, ['a']], ['a missing one beside a single entry', { a: 1 }, ['b']], ['past the end of a list', [1], [1]],
    ['the one entry is set', { a: 1 }, [put('a')]], ['one of two is set', { a: 1, b: 1 }, [put('a')]], ['the first is put in', {}, [put('a')]], ['a second is put in', { a: 1 }, [put('b')]],
    ['a second is put in, and the first is set', { a: 1 }, [put('a'), put('b')]], ['the one entry goes', { a: 1 }, [take('a')]], ['one of two goes', { a: 1, b: 1 }, [take('a')]],
    ['one of two goes, and the other is set', { a: 1, b: 1 }, [take('a'), put('b')]], ['a missing one goes', { a: 1 }, [take('b')]], ['the last item goes', [1, 2], [{ path: [1], gone: true }]],
  ] as const satisfies readonly (readonly [string, unknown, Path | readonly Edit[]])[]).map(([why, state, asked]) => {
    const tree = treeOf(state, root)
    const isEdit = (all: Path | readonly Edit[]): all is readonly Edit[] => typeof all[0] === 'object' && 'path' in all[0]
    return {
      why, state: hex(encodeValue(state)), ...(isEdit(asked) ? { edits: asked.map(editOf) } : { path: (asked as Path).map(stepOf) }),
      neighbours: refuses(() => (isEdit(asked) ? recordWitness(tree, t => t.with(asked), ofState) : prove(tree, asked))),
    }
  })
}

function randomEdits(): object {
  let seed = 7
  const roll = (n: number): number => { seed = Number((BigInt(seed) * 48271n) % 2147483647n); return seed % n }
  const one = <T>(all: readonly T[]): T => all[roll(all.length)]!
  const value = (depth: number): unknown => one([() => roll(9), () => 't', () => [], () => ({}), () => (depth > 2 ? 0 : [value(depth + 1), value(depth + 1)]), () => (depth > 2 ? 0 : new Map<Step, unknown>([[5, value(depth + 1)], ['x', value(depth + 1)]]))])()
  const step = (): Step => one<Step>(['list', 'map', 'list', 'map', 5, 5, 5, 6, 0, 'a', 'x', 'n', -1, 'b'])
  const tree = treeOf(NUMBERED, root)
  const some = (): readonly Edit[] => Array.from({ length: 1 + roll(3) }, (): Edit => {
    const path = [one(['list', 'map', 'map', 'n', 'new']), ...Array.from({ length: roll(3) }, step)]
    return roll(4) === 0 ? { path, gone: true } : { path, value: value(0) }
  })
  const cases = Array.from({ length: 60 }, () => {
    let edits = some()
    const starts = (a: Path, b: Path): boolean => a.every((s, i) => i < b.length && hex(keyBytes(s)) === hex(keyBytes(b[i]!)))
    while (edits.some((a, i) => edits.some((b, j) => i !== j && starts(a.path, b.path)))) edits = some()
    const keys = keysOfEdit(tree, edits, mine)
    expect(new StateView(tree, { edit: keys }).covered(edits)).toBe(true)
    const after = (() => { try { return hex((new StateView(tree, { edit: keys }).with(edits) as StateView).root) } catch { return undefined } })()
    return { edits: edits.map(editOf), ...keysHex(keys), ...(after && { after }) }
  })
  // Both kinds have to come up
  expect(cases.filter(c => 'after' in c).length).toBeGreaterThan(10)
  expect(cases.filter(c => !('after' in c)).length).toBeGreaterThan(10)
  return { state: hex(encodeValue(NUMBERED)), cases }
}

const hexBit = (place: Digest): number => digestBytes(place)[0]! >> 7

it('keeps the format: the vectors other implementations read are the ones this one makes', async () => {
  const v = vectors() as {
    maps: { entries: [string, string][]; root: string }[]; lists: { items: string[]; root: string }[]
    refused: { why: string; root: string; path: object[]; proof: string }[]
    missing: { why: string; root: string; path: object[]; proof: string }[]
    shown: { why: string; root: string; path: object[]; proof: string; value: string }[]
    deepStates: { state: string; digest: string }[]; wrongKey: { right: { after: string }; wrong: { after: string } }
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
  for (const s of v.shown) expect(check(digestOf(bytes(s.root)), s.path.map(() => 0), bytes(s.proof)), s.why).toMatchObject({ found: 'value', value: plainOf(bytes(s.value)) })
  for (const r of v.refusedEdits) {
    const edits = r.edits.map((e): Edit => ({ path: e.path.map(s => s.text ?? BigInt(s.number!)), ...(e.gone ? { gone: true } : { value: decodeCanonicalCbor(bytes(e.state!), DEFAULT_DECODE_LIMITS) }) }))
    expect(() => new StateView(treeOf(decodeCanonicalCbor(bytes(r.state), DEFAULT_DECODE_LIMITS))).with(edits), r.why).toThrow(/STATE_TREE_(EDIT|GAP|INDEX)/u)
  }
  for (const d of v.deepStates) expect(d.digest).toBe(hex(modelDigest(decodeDeep(d.state))))
  const sample = { a: [1, { b: 'x'.repeat(5000) }] }
  expect(hex(treeOf(sample, root).digest)).toBe(hex(modelDigest(sample, modelKey(stateKey))))
  expect(v.wrongKey.wrong.after).not.toBe(v.wrongKey.right.after)
})
