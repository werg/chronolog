/** What the host takes from a module: only what the page on batch programs names, written in the one way it can be written. */
import { decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, type CborValue } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import {
  BatchMessageError, judgeMessage, MAX_BATCH_ANSWER_BYTES, MAX_BATCH_NEEDS, readAnswer, readJudge, runMessage, verdictMessage,
} from './batch-messages.js'
import { fact, PUBLIC } from './batch-program.test-support.js'
import { MAX_ADOPT_STEPS, MAX_BATCH_NAME_BYTES, MAX_BATCH_SIGNERS, MAX_BATCH_USES } from './batch-types.js'
import { MAX_STATE_NODE_BYTES, MAX_STATE_NODE_CONTENT, MAX_STATE_NODE_LINKS } from './state-node.js'

type Tree = Uint8Array | string | bigint | boolean | null | readonly Tree[] | { readonly [name: string]: Tree }
const cbor = (v: Tree): CborValue => v === null || typeof v !== 'object' || v instanceof Uint8Array ? v
  : Array.isArray(v) ? (v as readonly Tree[]).map(cbor) : new Map(Object.entries(v).map(([k, x]) => [k, cbor(x)]))
const say = (v: Tree): Uint8Array => encodeCanonicalCbor(cbor(v))
const read = (v: Tree) => readAnswer(say(v))

const H = new Uint8Array(32).fill(0xab), HEX = 'ab'.repeat(32), B = Uint8Array.of(1, 2)
const about = { kind: 'about', interfaces: ['ledger'], adopts: [{ module: H, how: 'same' }], guard: 2_000n }
const needs = {
  kind: 'needs', nodes: [{ topic: 0n, digest: H }, { topic: 1n, digest: H, from: H, at: 3n, wrong: true }],
  signatures: [{ by: H, message: B, signature: B }], asks: [{ fact: 1n, module: H, message: B }, { fact: 0n, module: H, message: B, instructions: 5n }], modules: [B],
}
const judged = { kind: 'judged', code: 'ok', stage: 'program', fuel: 7n, answer: B }
const node = { topic: 1n, digest: H, bytes: B, level: 2n, near: 0xffffn, links: [{ new: 0n }, { from: H, at: 1n }, { from: H, at: 2n, count: 3n }], content: [H] }
const done = {
  kind: 'done', topics: [{ at: 0n, root: H }, { at: 2n }], nodes: [node], adds: [[], [{ at: 1n, add: B }]], each: [[{ at: 0n, root: H }], []], trace: [{ editKeys: H, witness: B, keys: B }],
  next: { at: B, left: 5n },
}
const verdict = { kind: 'verdict', says: 'outcome', code: 'ok', stage: 'program', fuel: 7n, answer: H, topics: [{ root: H }, {}] }
const entry = {
  id: H, request: H, by: H, datedMs: 5n, fromMs: 1n, untilMs: 9n, seen: { recovery: 0n, height: 3n, digest: H }, chain: { card: H, after: H },
  signatures: [{ by: H, message: B, signature: B }],
}
const row = { table: 'accounts', key: B, value: B, labels: { all: [B] } }
const rows = { kind: 'rows', emptied: ['notes'], rows: [row], last: true }
const whole = {
  about, needs, judged, done, verdict, rows,
  bounds: { kind: 'bounds', facts: [{ fuel: 0n, room: 0n, uses: [], signers: [] }, { fuel: 5n, room: 7n, uses: [['a', 'read'], ['b', 'add', 2n], ['c', 'fixed'], ['d', 'spend', 1n]], signers: [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)], entry }] }, topics: { kind: 'topics', names: ['a'] }, ready: { kind: 'ready' }, answer: { kind: 'answer', bytes: B },
  refused: { kind: 'refused', code: 'x' }, fault: { kind: 'fault', code: 'state' }, faultOfKey: { kind: 'fault', code: 'key', digest: H }, faultOfTopic: { kind: 'fault', code: 'topics', name: 'a' },
} satisfies Record<string, Record<string, Tree>>

/** Every map in a message, with the way to put another in its place. */
function* maps(tree: Tree, put: (t: Tree) => Tree = t => t): Generator<[{ readonly [name: string]: Tree }, (t: Tree) => Tree]> {
  if (tree === null || typeof tree !== 'object' || tree instanceof Uint8Array) return
  if (Array.isArray(tree)) {
    const list = tree as readonly Tree[]
    for (const [i, t] of list.entries()) yield* maps(t, x => put(list.map((y, j) => j === i ? x : y)))
    return
  }
  const map = tree as { readonly [name: string]: Tree }
  yield [map, put]
  for (const [name, t] of Object.entries(map)) yield* maps(t, x => put({ ...map, [name]: x }))
}

describe('an answer of a module', () => {
  it('is read as it is written', () => {
    expect(read(about)).toEqual({ kind: 'about', about: { interfaces: ['ledger'], adopts: [{ module: HEX, how: 'same' }], guard: 2_000, approves: false } })
    expect(read({ ...about, approves: true })).toMatchObject({ about: { approves: true } })
    expect(() => read({ ...about, approves: false })).toThrow()
    expect(read(needs)).toEqual({
      kind: 'needs', nodes: [{ topic: 0, digest: HEX, link: null, wrong: false }, { topic: 1, digest: HEX, link: { from: HEX, at: 3 }, wrong: true }],
      signatures: [{ by: H, message: B, signature: B }], asks: [{ fact: 1, module: HEX, message: B }, { fact: 0, module: HEX, message: B, instructions: 5 }], modules: [B],
    })
    expect(read(judged)).toEqual({ kind: 'judged', outcome: { code: 'ok', stage: 'program', fuel: 7, answer: B } })
    expect(read({ ...judged, lasts: true })).toEqual({ kind: 'judged', outcome: { code: 'ok', stage: 'program', fuel: 7, answer: B, lasts: true } })
    expect(() => read({ ...judged, lasts: false })).toThrow()
    expect(read(done)).toEqual({
      kind: 'done', topics: [{ topic: 0, root: H }, { topic: 2, root: null }],
      nodes: [{ topic: 1, digest: HEX, bytes: B, level: 2, near: 0xffff, links: [0, { from: HEX, at: 1, count: 1 }, { from: HEX, at: 2, count: 3 }], content: [HEX] }],
      adds: [[], [{ topic: 1, add: B }]], each: [[{ topic: 0, root: H }], []], trace: [{ editKeys: H, witness: B, keys: B }], next: { at: B, left: 5 },
    })
    expect(read({ kind: 'done', topics: [], nodes: [] })).toEqual({ kind: 'done', topics: [], nodes: [], adds: null, each: null, trace: null, next: null })
    expect(read(whole.bounds)).toEqual({ kind: 'bounds', facts: [{ fuel: 0, room: 0, uses: [], signers: [] }, {
      fuel: 5, room: 7, uses: [{ name: 'a', how: 'read' }, { name: 'b', how: 'add', turn: 2 }, { name: 'c', how: 'read', fixed: true }, { name: 'd', how: 'write', spends: true, turn: 1 }], signers: [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)],
      entry: { id: H, request: H, by: H, datedMs: 5, fromMs: 1, untilMs: 9, seen: { recovery: 0, height: 3, digest: H }, chain: { card: H, after: H }, signatures: [{ by: H, message: B, signature: B }] },
    }] })
    expect(readAnswer(verdictMessage({ says: 'outcome', code: 'ok', stage: 'program', fuel: 7, answer: H, roots: [H, null] }))).toEqual(read(verdict))
    expect(readAnswer(verdictMessage({ says: 'short' }))).toEqual({ kind: 'verdict', verdict: { says: 'short' } })
    expect(read(rows)).toEqual({ kind: 'rows', part: { emptied: ['notes'], rows: [{ table: 'accounts', key: B, value: B, labels: new Map([['all', [B]]]) }] }, last: true })
    // More than a limit can ever be is more than any limit
    expect(read({ kind: 'bounds', facts: [{ fuel: 2n ** 63n, room: 2n ** 63n, uses: [], signers: [] }] })).toEqual({ kind: 'bounds', facts: [{ fuel: Number.MAX_SAFE_INTEGER, room: Number.MAX_SAFE_INTEGER, uses: [], signers: [] }] })
    expect(read(whole.faultOfKey)).toEqual({ kind: 'fault', reason: 'key', what: HEX })
    expect(read(whole.faultOfTopic)).toEqual({ kind: 'fault', reason: 'topics', what: 'a' })
  })

  it('has every field it must have, each of its kind, and none that nobody knows', () => {
    // These may be left out, alone
    const optional = new Set(['nodes', 'signatures', 'asks', 'modules', 'instructions', 'wrong', 'trace', 'editKeys', 'witness', 'keys', 'value', 'emptied', 'count', 'entry', 'fromMs', 'untilMs', 'seen', 'after', 'adds', 'each', 'next', 'content'])
    let tried = 0
    for (const [name, message] of Object.entries(whole)) {
      expect(() => read(message), name).not.toThrow()
      for (const [map, put] of maps(message)) {
        // The names in `labels` are free
        if (map === row.labels) continue
        const refused = (m: Tree, what: string): void => { tried++; expect(() => read(put(m)), `${name}: ${what}`).toThrow(BatchMessageError) }
        refused({ ...map, more: 1n }, 'one more')
        for (const field of Object.keys(map)) {
          const { [field]: _, ...rest } = map
          const free = (optional.has(field) && !(name === 'done' && field === 'nodes')) || (field === 'root' && name !== 'about')
          if (!free) refused(rest, `without ${field}`)
          refused({ ...map, [field]: null }, `${field} is null`)
          refused({ ...map, [field]: -1n }, `${field} is below zero`)
        }
      }
    }
    expect(tried).toBeGreaterThan(100)
  })

  it('keeps to the sizes', () => {
    const bad: readonly (readonly [string, Tree])[] = [
      ['needs nothing', { kind: 'needs' }],
      ['an empty list of needs', { ...needs, nodes: [] }],
      ['too many needs', { kind: 'needs', nodes: Array.from({ length: MAX_BATCH_NEEDS + 1 }, () => ({ topic: 0n, digest: H })) }],
      ['a short digest', { kind: 'needs', nodes: [{ topic: 0n, digest: B }] }],
      ['half a link', { kind: 'needs', nodes: [{ topic: 0n, digest: H, at: 0n }] }],
      ['a link past the last', { kind: 'needs', nodes: [{ topic: 0n, digest: H, from: H, at: BigInt(MAX_STATE_NODE_LINKS) }] }],
      ['not wrong', { kind: 'needs', nodes: [{ topic: 0n, digest: H, wrong: false }] }],
      ['a level that is none', { ...done, nodes: [{ ...node, level: 64n }] }],
      ['a place that is none', { ...done, nodes: [{ ...node, near: 0x1_0000n }] }],
      ['a node without its place', { ...done, nodes: [{ topic: 1n, digest: H, bytes: B, level: 2n }] }],
      ['a long node', { ...done, nodes: [{ ...node, bytes: new Uint8Array(MAX_STATE_NODE_BYTES + 1) }] }],
      ['too many links', { ...done, nodes: [{ ...node, links: Array.from({ length: MAX_STATE_NODE_LINKS + 1 }, () => ({ new: 0n })) }] }],
      ['contents out of order', { ...done, nodes: [{ ...node, content: [H, new Uint8Array(32)] }] }],
      ['a content twice', { ...done, nodes: [{ ...node, content: [H, H] }] }],
      ['a short content', { ...done, nodes: [{ ...node, content: [B] }] }],
      ['an empty list of contents', { ...done, nodes: [{ ...node, content: [] }] }],
      ['too many contents', { ...done, nodes: [{ ...node, content: Array.from({ length: MAX_STATE_NODE_CONTENT + 1 }, (_, i) => new Uint8Array(32).fill(i & 255, 1).fill(i >> 8, 0, 1)) }] }],
      ['a run of one, written as a run', { ...done, nodes: [{ ...node, links: [{ from: H, at: 0n, count: 1n }] }] }],
      ['a run past the last link', { ...done, nodes: [{ ...node, links: [{ from: H, at: 1n, count: BigInt(MAX_STATE_NODE_LINKS) }] }] }],
      ['too many links in runs', { ...done, nodes: [{ ...node, links: [{ from: H, at: 0n, count: BigInt(MAX_STATE_NODE_LINKS) }, { new: 0n }] }] }],
      ['a long name', { kind: 'topics', names: ['x'.repeat(MAX_BATCH_NAME_BYTES + 1)] }],
      ['a name that is long in bytes', { kind: 'topics', names: ['é'.repeat(MAX_BATCH_NAME_BYTES / 2 + 1)] }],
      ['too many topics', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: Array.from({ length: MAX_BATCH_USES + 1 }, (_, i) => [String(i).padStart(4, '0'), 'read']), signers: [] }] }],
      ['a topic twice', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [['a', 'read'], ['a', 'write']], signers: [] }] }],
      ['topics out of order', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [['b', 'read'], ['a', 'read']], signers: [] }] }],
      ['a first turn that is said', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [['a', 'write', 0n]], signers: [] }] }],
      ['a use nobody knows', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [['a', 'look']], signers: [] }] }],
      ['a signer twice', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [], signers: [H, H] }] }],
      ['signers out of order', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [], signers: [H, new Uint8Array(32)] }] }],
      ['a key for a signer', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [], signers: [B] }] }],
      ['too many signers', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [], signers: Array.from({ length: MAX_BATCH_SIGNERS + 1 }, (_, i) => new Uint8Array(32).fill(i >> 8, 0, 1).fill(i & 255, 1)) }] }],
      ['two signatures of one entry', { kind: 'bounds', facts: [{ fuel: 1n, room: 1n, uses: [], signers: [], entry: { ...entry, signatures: [entry.signatures[0]!, entry.signatures[0]!] } }] }],
      ['too many steps', { ...done, next: { at: B, left: BigInt(MAX_ADOPT_STEPS) + 1n } }],
      ['a long answer', { ...judged, answer: new Uint8Array(MAX_BATCH_ANSWER_BYTES + 1) }],
      ['a long code', { ...judged, code: 'x'.repeat(257) }],
      ['no code', { ...judged, code: '' }],
      ['more fuel than a number holds', { ...judged, fuel: 2n ** 60n }],
      ['a fault nobody knows', { kind: 'fault', code: 'tired' }],
      ['a fault with a digest', { kind: 'fault', code: 'state', digest: H }],
      ['a verdict nobody knows', { kind: 'verdict', says: 'maybe' }],
      ['a way of following nobody knows', { ...about, adopts: [{ module: H, how: 'nearly' }] }],
      ['an empty list of tables', { ...rows, emptied: [] }],
      ['another kind', { kind: 'hello' }],
      ['a list', [judged]],
    ]
    for (const [what, message] of bad) expect(() => read(message), what).toThrow(BatchMessageError)
    expect(() => read({ ...done, nodes: [{ ...node, bytes: new Uint8Array(MAX_STATE_NODE_BYTES) }] })).not.toThrow()
  })

  it('is written in one way', () => {
    const right = say(whole.ready)
    const bad: readonly (readonly [string, Uint8Array])[] = [
      ['nothing', new Uint8Array()],
      ['something after the end', Uint8Array.of(...right, 0)],
      ['cut off', right.subarray(0, -1)],
      ['a long head', Uint8Array.of(0xb8, 1, ...right.subarray(1))],
      ['a map without an end', Uint8Array.of(0xbf, ...right.subarray(1), 0xff)],
      ['a key twice', Uint8Array.of(0xa2, ...right.subarray(1), ...right.subarray(1))],
      ['very deep', new Uint8Array(100_000).fill(0x81)],
      ['a length nobody has', Uint8Array.of(0x9b, 0x7f, 255, 255, 255, 255, 255, 255, 255)],
    ]
    expect(readAnswer(right)).toEqual({ kind: 'ready' })
    for (const [what, bytes] of bad) expect(() => readAnswer(bytes), what).toThrow(BatchMessageError)
  })
})

describe('a judge that one module asks for', () => {
  it('is read only if it is one, for that module', () => {
    const step = { topics: [{ name: 'a', root: H }, { name: 'b' }], fact: fact(1, B, 5, Uint8Array.of(3)), evidence: B, committed: H }
    const { fact: _, ...rest } = step
    const conversion = judgeMessage(HEX, PUBLIC, { ...rest, before: { module: HEX, config: B }, so: { root: H, at: B, left: 3 } })
    expect(readJudge(HEX, conversion)).toEqual({ config: PUBLIC.config, place: PUBLIC.place, topics: step.topics, fact: null })
    const message = judgeMessage(HEX, PUBLIC, step)
    expect(readJudge(HEX, message)).toEqual({ config: PUBLIC.config, place: PUBLIC.place, topics: step.topics, fact: { payload: B, seal: Uint8Array.of(3) } })
    const shownJudge = judgeMessage(HEX, PUBLIC, { ...step, fact: { ...step.fact, shown: [{ of: 'bank', root: H, by: null, rows: [{ path: ['tree', 't', B], found: 'value', value: B, taken: null }] }] } })
    expect(readJudge(HEX, shownJudge)).toEqual({ config: PUBLIC.config, place: PUBLIC.place, topics: step.topics, fact: { payload: B, seal: Uint8Array.of(3) } })
    expect(readJudge('cd'.repeat(32), message)).toBeNull()
    expect(readJudge(HEX, message.subarray(1))).toBeNull()
    expect(readJudge(HEX, say(whole.ready))).toBeNull()
    expect(hexToBytes(HEX)).toEqual(H)
  })

  it('omits shown on facts when empty and encodes checked shown parts in canonical CBOR when present', () => {
    const limits = { maxBytes: 65_536, maxDepth: 16, maxArrayItems: 1024, maxMapItems: 1024, maxTextBytes: 1024, maxBlobBytes: 65_536 }
    const base = fact(1, B, 5, Uint8Array.of(3))
    const plain = decodeCanonicalCbor(runMessage(HEX, PUBLIC, [{ name: 'a', state: null }], 0, [base], {}), limits) as Map<string, CborValue>
    const plainFact = (plain.get('facts') as Map<string, CborValue>[])[0]!
    expect(plainFact.has('shown')).toBe(false)
    const empty = decodeCanonicalCbor(runMessage(HEX, PUBLIC, [{ name: 'a', state: null }], 0, [{ ...base, shown: [] }], {}), limits) as Map<string, CborValue>
    expect((empty.get('facts') as Map<string, CborValue>[])[0]!.has('shown')).toBe(false)

    const withShown = decodeCanonicalCbor(runMessage(HEX, PUBLIC, [{ name: 'a', state: null }], 0, [{
      ...base,
      shown: [
        {
          of: 'bank',
          root: H,
          by: { throughMs: 1000, authorityMs: 900, step: { number: 2, hash: HEX }, weight: 5 },
          rows: [{ path: ['topic', 'vault', 0], found: 'value', value: { amount: 42, note: B }, taken: ['topic', 'claims'] }],
        },
        {
          of: null,
          root: H,
          by: null,
          rows: [{ path: ['topic', 'x'], found: false, value: null, taken: null }],
        },
      ],
    }], {}), limits) as Map<string, CborValue>
    const encodedShown = (withShown.get('facts') as Map<string, CborValue>[])[0]!.get('shown') as Map<string, CborValue>[]
    expect(encodedShown).toHaveLength(2)
    expect(encodedShown[0]!.get('of')).toBe('bank')
    expect(encodedShown[0]!.get('root')).toEqual(H)
    const by = encodedShown[0]!.get('by') as Map<string, CborValue>
    expect(by.get('throughMs')).toBe(1000n)
    expect(by.get('weight')).toBe(5n)
    expect((by.get('step') as Map<string, CborValue>).get('hash')).toEqual(H)
    const row0 = (encodedShown[0]!.get('rows') as Map<string, CborValue>[])[0]!
    expect(row0.get('path')).toEqual(['topic', 'vault', 0n])
    expect(row0.get('taken')).toEqual(['topic', 'claims'])
    expect((row0.get('value') as Map<string, CborValue>).get('amount')).toBe(42n)
    expect(encodedShown[1]!.get('of')).toBeNull()
    expect(encodedShown[1]!.has('by')).toBe(false)
  })
})
