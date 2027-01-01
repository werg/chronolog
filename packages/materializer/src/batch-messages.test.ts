/** What the host takes from a module: only what the page on batch programs names, written in the one way it can be written. */
import { decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, type CborValue } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import {
  BatchMessageError, judgeMessage, factMessages, MAX_BATCH_ANSWER_BYTES, readAnswer, readJudge,
} from './batch-messages.js'
import { fact, PUBLIC } from './batch-program.test-support.js'
import { MAX_ADOPT_STEPS, MAX_BATCH_NAME_BYTES, MAX_BATCH_SIGNERS, MAX_BATCH_USES } from './batch-types.js'

type Tree = Uint8Array | string | bigint | boolean | null | readonly Tree[] | { readonly [name: string]: Tree }
const cbor = (v: Tree): CborValue => v === null || typeof v !== 'object' || v instanceof Uint8Array ? v
  : Array.isArray(v) ? (v as readonly Tree[]).map(cbor) : new Map(Object.entries(v).map(([k, x]) => [k, cbor(x)]))
const say = (v: Tree): Uint8Array => encodeCanonicalCbor(cbor(v))
const read = (v: Tree) => readAnswer(say(v))

const H = new Uint8Array(32).fill(0xab), HEX = 'ab'.repeat(32), B = Uint8Array.of(1, 2)
const about = { kind: 'about', interfaces: ['ledger'], adopts: [{ module: H, how: 'same' }] }
const judged = { kind: 'judged', code: 'ok', stage: 'program', answer: B }
const adopted = { kind: 'adopted', next: { at: B, left: 5n } }
const entry = {
  id: H, request: H, by: H, datedMs: 5n, fromMs: 1n, untilMs: 9n, seen: { recovery: 0n, height: 3n, digest: H }, chain: { card: H, after: H },
  signatures: [{ by: H, message: B, signature: B }],
}
const row = { table: 'accounts', key: B, value: B, labels: { all: [B] } }
const rows = { kind: 'rows', emptied: ['notes'], rows: [row], next: B }
const whole = {
  about, judged, adopted, rows, done: { kind: 'done' }, answer: { kind: 'answer', bytes: B },
  bound: { kind: 'bound', fuel: 5n, uses: [['a', 'read'], ['b', 'add', 2n], ['c', 'fixed'], ['d', 'spend', 1n]], signers: [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)], entry },
  refused: { kind: 'refused', code: 'x' }, fault: { kind: 'fault', code: 'state' },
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
    expect(read(about)).toEqual({ kind: 'about', about: { interfaces: ['ledger'], adopts: [{ module: HEX, how: 'same', moves: [] }], amounts: [], approves: false, functions: ['run'], below: [] } })
    expect(read({ ...about, approves: true })).toMatchObject({ about: { approves: true } })
    expect(() => read({ ...about, approves: false })).toThrow()
    expect(read(judged)).toEqual({ kind: 'judged', outcome: { code: 'ok', stage: 'program', answer: B } })
    expect(read({ ...judged, lasts: true })).toEqual({ kind: 'judged', outcome: { code: 'ok', stage: 'program', answer: B, lasts: true } })
    expect(() => read({ ...judged, lasts: false })).toThrow()
    expect([read(adopted), read({ kind: 'adopted' })]).toEqual([{ kind: 'adopted', next: { at: B, left: 5 } }, { kind: 'adopted', next: null }])
    expect(read(whole.bound)).toEqual({ kind: 'bound', bound: {
      fuel: 5, uses: [{ name: 'a', how: 'read' }, { name: 'b', how: 'add', turn: 2 }, { name: 'c', how: 'read', fixed: true }, { name: 'd', how: 'write', spends: true, turn: 1 }], signers: [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)],
      entry: { id: H, request: H, by: H, datedMs: 5, fromMs: 1, untilMs: 9, seen: { recovery: 0, height: 3, digest: H }, chain: { card: H, after: H }, signatures: [{ by: H, message: B, signature: B }] },
    } })
    expect(read(rows)).toEqual({ kind: 'rows', part: { emptied: ['notes'], rows: [{ table: 'accounts', key: B, value: B, labels: new Map([['all', [B]]]) }] }, next: B })
    expect(read({ kind: 'rows', rows: [] })).toEqual({ kind: 'rows', part: { emptied: [], rows: [] }, next: null })
    const begun = { topic: 'a', program: H, config: B, notice: 5n, genesis: B }
    expect(read({ kind: 'done', begins: [{ ...begun, laws: [H], tested: [{ law: H, module: H }] }] })).toEqual({ kind: 'done', begins: [
      { topic: 'a', program: HEX, config: B, notice: 5, genesis: B, laws: [HEX], tested: [{ law: HEX, module: HEX }] },
    ] })
    expect(read({ kind: 'done', begins: [begun] })).toEqual({ kind: 'done', begins: [{ topic: 'a', program: HEX, config: B, notice: 5, genesis: B }] })
    // More than a limit can ever be is more than any limit
    expect(read({ kind: 'bound', fuel: 2n ** 63n, uses: [], signers: [] })).toEqual({ kind: 'bound', bound: { fuel: Number.MAX_SAFE_INTEGER, uses: [], signers: [] } })
  })

  it('has every field it must have, each of its kind, and none that nobody knows', () => {
    // These may be left out, alone
    const optional = new Set(['value', 'emptied', 'entry', 'fromMs', 'untilMs', 'seen', 'after', 'signatures', 'next'])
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
          const free = optional.has(field)
          if (!free) refused(rest, `without ${field}`)
          refused({ ...map, [field]: null }, `${field} is null`)
          refused({ ...map, [field]: -1n }, `${field} is below zero`)
        }
      }
    }
    expect(tried).toBeGreaterThan(80)
  })

  it('keeps to the sizes', () => {
    const bad: readonly (readonly [string, Tree])[] = [
      ['a long name', { kind: 'bound', fuel: 1n, uses: [['x'.repeat(MAX_BATCH_NAME_BYTES + 1), 'read']], signers: [] }],
      ['a name that is long in bytes', { kind: 'bound', fuel: 1n, uses: [['é'.repeat(MAX_BATCH_NAME_BYTES / 2 + 1), 'read']], signers: [] }],
      ['too many topics', { kind: 'bound', fuel: 1n, uses: Array.from({ length: MAX_BATCH_USES + 1 }, (_, i) => [String(i).padStart(4, '0'), 'read']), signers: [] }],
      ['a topic twice', { kind: 'bound', fuel: 1n, uses: [['a', 'read'], ['a', 'write']], signers: [] }],
      ['topics out of order', { kind: 'bound', fuel: 1n, uses: [['b', 'read'], ['a', 'read']], signers: [] }],
      ['a first turn that is said', { kind: 'bound', fuel: 1n, uses: [['a', 'write', 0n]], signers: [] }],
      ['a use nobody knows', { kind: 'bound', fuel: 1n, uses: [['a', 'look']], signers: [] }],
      ['a signer twice', { kind: 'bound', fuel: 1n, uses: [], signers: [H, H] }],
      ['signers out of order', { kind: 'bound', fuel: 1n, uses: [], signers: [H, new Uint8Array(32)] }],
      ['a key for a signer', { kind: 'bound', fuel: 1n, uses: [], signers: [B] }],
      ['too many signers', { kind: 'bound', fuel: 1n, uses: [], signers: Array.from({ length: MAX_BATCH_SIGNERS + 1 }, (_, i) => new Uint8Array(32).fill(i >> 8, 0, 1).fill(i & 255, 1)) }],
      ['two signatures of one entry', { kind: 'bound', fuel: 1n, uses: [], signers: [], entry: { ...entry, signatures: [entry.signatures[0]!, entry.signatures[0]!] } }],
      ['too many steps', { ...adopted, next: { at: B, left: BigInt(MAX_ADOPT_STEPS) + 1n } }],
      ['a long answer', { ...judged, answer: new Uint8Array(MAX_BATCH_ANSWER_BYTES + 1) }],
      ['a long code', { ...judged, code: 'x'.repeat(257) }],
      ['no code', { ...judged, code: '' }],
      ['fuel of its own', { ...judged, fuel: 7n }],
      ['a fault nobody knows', { kind: 'fault', code: 'tired' }],
      ['a fault with a digest', { kind: 'fault', code: 'state', digest: H }],
      ['a move of what stays as it is', { ...about, adopts: [{ module: H, how: 'same', moves: ['money'] }] }],
      ['a way of following nobody knows', { ...about, adopts: [{ module: H, how: 'nearly' }] }],
      ['an empty list of tables', { ...rows, emptied: [] }],
      ['another kind', { kind: 'hello' }],
      ['a list', [judged]],
    ]
    for (const [what, message] of bad) expect(() => read(message), what).toThrow(BatchMessageError)
  })

  it('is written in one way', () => {
    const right = say(whole.done)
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
    expect(readAnswer(right)).toEqual({ kind: 'done' })
    for (const [what, bytes] of bad) expect(() => readAnswer(bytes), what).toThrow(BatchMessageError)
  })
})

describe('a judge that one module asks for', () => {
  it('is read only if it is one, for that module', () => {
    // An id is not told of itself: a judge gets the fact as it is
    const step = { topics: [{ name: 'a', root: H }, { name: 'b' }], fact: fact(1, B, 5, Uint8Array.of(3)), evidence: B, committed: H }
    const { fact: _, ...rest } = step, { config, place } = PUBLIC
    const conversion = { ...rest, before: { module: HEX, config: B }, so: { root: H, at: B, left: 3 } }
    expect(readJudge(HEX, judgeMessage(HEX, PUBLIC, conversion))).toEqual({ config, place, step: conversion, fact: undefined })
    const message = judgeMessage(HEX, PUBLIC, step)
    expect(readJudge(HEX, message)).toMatchObject({ config, place, step })
    // What others showed goes on as it stands
    const shown = readJudge(HEX, judgeMessage(HEX, PUBLIC, { ...step, fact: { ...step.fact, shown: [{ of: 'bank', root: H, by: null, rows: [{ path: ['tree', 't', B], found: 'value', value: B, taken: null }] }] } }))!
    expect(shown.step).toEqual(step)
    expect((shown.fact as Map<string, CborValue>).get('shown')).toHaveLength(1)
    expect(readJudge('cd'.repeat(32), message)).toBeNull()
    expect(readJudge(HEX, message.subarray(1))).toBeNull()
    expect(readJudge(HEX, say(whole.done))).toBeNull()
    expect(hexToBytes(HEX)).toEqual(H)
  })

  it('writes what is the same for each fact once, and every message in the one form there is', () => {
    const limits = { maxBytes: 200_000, maxDepth: 16, maxArrayItems: 1024, maxMapItems: 1024, maxTextBytes: 1024, maxBlobBytes: 200_000 }, messages = factMessages(HEX, PUBLIC)
    for (const size of [0, 1, 23, 24, 255, 256, 65_535, 65_536]) {
      const payload = new Uint8Array(size).fill(7), one = fact(size, payload, size, B), { author: _, ...unsigned } = one
      for (const [bytes, kind] of [[messages.bound({ payload, seal: B }), 'bound'], [messages.run(one), 'run'], [messages.run(unsigned), 'run']] as const) {
        const value = decodeCanonicalCbor(bytes, limits) as Map<string, CborValue>
        expect(encodeCanonicalCbor(value)).toEqual(bytes)
        expect([value.get('kind'), value.get('config')]).toEqual([kind, PUBLIC.config])
        const told = kind === 'bound' ? value : value.get('fact') as Map<string, CborValue>
        expect(told.get('payload')).toEqual(payload)
        if (kind === 'bound') expect(told.get('seal')).toEqual(B)
        else expect([told.get('id'), told.get('atMs'), told.get('seal')]).toEqual([one.id, BigInt(one.atMs), one.seal])
      }
      expect((decodeCanonicalCbor(messages.run(one), limits) as Map<string, Map<string, CborValue>>).get('fact')!.get('author')).toEqual(one.author)
    }
  })

  it('omits shown on facts when empty and encodes checked shown parts in canonical CBOR when present', () => {
    const limits = { maxBytes: 65_536, maxDepth: 16, maxArrayItems: 1024, maxMapItems: 1024, maxTextBytes: 1024, maxBlobBytes: 65_536 }
    const base = fact(1, B, 5, Uint8Array.of(3))
    const plain = decodeCanonicalCbor(factMessages(HEX, PUBLIC).run(base), limits) as Map<string, CborValue>
    const plainFact = plain.get('fact') as Map<string, CborValue>
    expect(plainFact.has('shown')).toBe(false)
    const empty = decodeCanonicalCbor(factMessages(HEX, PUBLIC).run({ ...base, shown: [] }), limits) as Map<string, CborValue>
    expect((empty.get('fact') as Map<string, CborValue>).has('shown')).toBe(false)

    const withShown = decodeCanonicalCbor(factMessages(HEX, PUBLIC).run({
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
    }), limits) as Map<string, CborValue>
    const encodedShown = (withShown.get('fact') as Map<string, CborValue>).get('shown') as Map<string, CborValue>[]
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
