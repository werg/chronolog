/** Random parts that show rows of another log, whole and bent, for the two programs that check them (`tools/compare-rust.ts`, rust/core/shown). */
import type { SignerChange } from '@chronolog/authority/signers'
import { bytesToHex, hexToBytes, NO_STEP, type Path } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, shownPart, type EntryPart, type ShownRow, type ShownRows } from '@chronolog/kernel'
import { dice } from '../../authority/src/signers-chains.fixture.js'
import { keyOf as treeKey, Tree } from './index.js'
import { A, AT, claimedSteps, F, fill, KEYS, keyOf, laptop, madeStep, passkey, phone, service, shown as signed, tablet, thief, took, vote, type Person } from './path-check.fixture.js'
import { walkSteps, type LogSigners, type ShownStep } from './signers.js'
import { after, AGAIN, KINDS, RULE, src, SWAP } from './shown.fixture.js'
import { historyAfter, outcomeRoot } from '../../peer-session/src/domain-history.js'
import { type HistoryThere, proveThrough } from '../../peer-session/src/show-outcomes.js'
import { checkShown, firstRecord, inHistory, pathsOf, ShownError, shownValues, wordValues, type SourceRecord, type SourceRule, type WordStart } from './shown.js'

/** Long strings of bytes stand once in `pieces`, and `bytes` joins pieces (by number) and hex. */
export interface ShownCase { readonly record: string | null; readonly bytes: readonly (number | string)[]; readonly at: number | null; readonly out: string }
export interface ShownCases { readonly pieces: readonly string[]; readonly cases: readonly ShownCase[] }

const DAY = 86_400_000
/** What came of the entries of each: none in the first, and of the third also what is hidden. */
const HISTORIES: readonly (HistoryThere | null)[] = [0, 5, 6, 4].map((count, n) => {
  const entries = Array.from({ length: count }, (_, i) => ({
    id: bytesToHex(fill(0x60 + i)), seed: n === 2 ? fill(0x70 + i) : null, parts: [i % 3 === 1 ? { refused: 'no_payment' } : { answer: { amount: i, root: fill(9) } }, { unfinished: true as const }],
  }))
  return count === 0 ? null : { from: null, entries, list: historyAfter(null, entries.map(outcomeRoot)).list }
})
const STATES = [1, 2, 3, 4].map(n => ({
  notes: { ann: `hello ${n}`, 5: 'five' }, out: { bank: { id1: { amount: n }, id2: { amount: 7, ends: F + 100 }, id3: { ends: 'soon' }, id4: { ends: null }, id5: { ends: { no: 1 } } } }, list: [1, [2], 'three'], long: 'long '.repeat(1000 + n),
  ...HISTORIES[n - 1] === null ? {} : { history: historyAfter(null, HISTORIES[n - 1]!.entries.map(outcomeRoot)) },
}))
/** Of what came of entries. The last ones lead nowhere, or through what only looks like a root. */
const OUTCOMES: readonly (readonly (string | number | Uint8Array)[])[] = [['history', 'list', 0, 'id'], ['history', 'list', 0, 'parts', 0, 'answer', 'amount'], ['history', 'list', 1, 'parts', 0, 'refused'], ['history', 'list', 1, 'id'],
  ['history', 'list', 3], ['history', 'list', 3, 'parts', 1], ['history', 'list', 3, 'parts', 0, 'answer'], ['history', 'list', 5, 'id'], ['history', 'list', 9, 'id'], ['history', 'list', 'x', 'id'], ['history', 'list'], ['history'],
  ['history', 'edge', 0], ['history', 'list', 0, 'parts', 0, 'answer', 'root', 'id'], ['history', 'list', 0, 'id', 'id']]
const ROWS: readonly (readonly (string | number | bigint | Uint8Array)[])[] = [['notes', 'ann'], ['notes', 'ben'], ['notes'], ['out', 'bank', 'id1'], ['out', 'bank', 'id2'], ['out', 'bank', 'id3'], ['out', 'bank', 'id4'], ['out', 'bank', 'id5'],
  ['out', 'bank', 'id9'], ['list'], ['list', 2], ['list', 9], ['list', 1, 0], ['long'], ['notes', 5], ['notes', fill(1)], ['notes', -7], ['notes', 2n ** 60n], ['other', 'x']]

/** Of a domain that is private, with a salt on each node. */
const PRIVATE = 3
const statesAsTrees = (): Tree[] => STATES.map((state, i) => Tree.of(state, i === PRIVATE ? [treeKey(fill(0x51))] : undefined))

/** What may be shown beside a row that is taken. With any but the first the proof is a list of proofs, also by the last one alone: its `ends` leads into the history. */
export const BESIDE: readonly (readonly ShownRow[])[] = [[], [{ path: ['history', 'list', 0], taker: null }], [{ path: ['history', 'list', 9], taker: null }], [{ path: ['history', 'list', 1, 'id'], taker: null }], [{ path: ['history', 'list'], taker: ['topic', 'pay'] }]]

interface Chain { readonly from: WordStart; readonly at: LogSigners; readonly steps: readonly ShownStep[]; readonly under: LogSigners; readonly by: readonly Person[] }
/** Ways through the log: with no step, with some, from a step that was seen, and with steps that take each other's place. */
function chains(): Chain[] {
  const one = took(src.from, SWAP), two = took(one, AGAIN), first = madeStep(SWAP, NO_STEP, { kinds: KINDS, log: src.log }), second = madeStep(AGAIN, one.signers.step, { log: src.log })
  const thiefs: readonly SignerChange[] = [{ admit: tablet.id, lists: { roots: 5 } }], owners: readonly SignerChange[] = [{ remove: [laptop.id] }], others: readonly SignerChange[] = [{ remove: [phone.id] }]
  const bad = took(src.from, thiefs), good = took(src.from, owners), gone = took(src.from, others), begin = { from: src.first, at: src.from }
  // Where the time before the step ends too
  const ends: readonly SignerChange[] = [...SWAP, { goesOn: { authority: [F, [fill(1), fill(2)].map(bytesToHex)], notes: [0, []] } }], ended = took(src.from, ends)
  const weak = (changes: readonly SignerChange[], at: number, kinds = {}) => madeStep(changes, NO_STEP, { asks: phone, says: [laptop, passkey], kinds, log: src.log, at })
  // A step that a sign-in alone made, by itself, with its late yes, and gone back over
  const { bare, alone, late, back } = claimedSteps(src.from), claims = (steps: readonly ShownStep[], ...by: Person[]) => ({ ...begin, steps: [bare, ...steps], under: walkSteps(src.from, [bare, ...steps], keyOf, undefined, true), by })
  return [
    { ...begin, steps: [], under: src.from, by: [phone, laptop, service] }, { ...begin, steps: [first], under: one, by: [phone, tablet, service] }, { ...begin, steps: [first, second], under: two, by: [tablet, service] },
    { from: after(src.from, SWAP, one), at: one, steps: [], under: one, by: [phone, tablet, service] }, { from: after(src.from, SWAP, one), at: one, steps: [second], under: two, by: [tablet, service] },
    { ...begin, steps: [weak(thiefs, AT, KINDS)], under: bad, by: [tablet] }, { ...begin, steps: [madeStep(owners, NO_STEP, { log: src.log })], under: good, by: [phone, service] },
    { ...begin, steps: [weak(owners, AT)], under: good, by: [phone, service] }, { ...begin, steps: [madeStep(others, NO_STEP, { log: src.log, at: AT + 6 * DAY })], under: gone, by: [laptop, service] },
    { ...begin, steps: [madeStep(others, NO_STEP, { log: src.log, at: AT + 8 * DAY })], under: gone, by: [laptop, service] },
    claims([alone], tablet, phone), claims([late], tablet, phone), claims([alone, back], phone, laptop),
    { ...begin, steps: [madeStep(ends, NO_STEP, { kinds: KINDS, log: src.log })], under: ended, by: [phone, tablet, service] },
  ]
}

const flipped = (bytes: Uint8Array, below: (n: number) => number, most = bytes.length): Uint8Array => { const at = below(most), bit = below(8); return bytes.map((b, i) => (i === at ? b ^ 1 << bit : b)) }
type Values = unknown[] | Record<string, unknown>
/** `value` with one thing in it changed. */
function bent(value: unknown, below: (n: number) => number): unknown {
  const copy = decodeKernelCbor(encodeKernelCbor(value)), all: [Values, string | number][] = []
  const walk = (v: unknown): void => {
    if (v === null || typeof v !== 'object' || v instanceof Uint8Array) return
    for (const key of Array.isArray(v) ? v.keys() : Object.keys(v)) { all.push([v as Values, key]); walk((v as Record<string, unknown>)[key]) }
  }
  walk(copy)
  if (all.length === 0) return copy
  const [inside, key] = all[below(all.length)]! as [Record<string, unknown>, string], is = inside[key], how = below(4)
  if (Array.isArray(inside) && how === 0) inside.splice(Number(key), 1)
  else if (Array.isArray(inside) && how === 1) inside.splice(Number(key), 0, is)
  else if (!Array.isArray(inside) && how === 0) Reflect.deleteProperty(inside, key)
  else if (!Array.isArray(inside) && how === 1) inside[`${key}x`] = is
  else if (is instanceof Uint8Array) inside[key] = below(3) === 0 ? is.slice(1) : flipped(is, below)
  else if (typeof is === 'number') inside[key] = [is + 1, is - 1, 0, null, 2 ** 40][below(5)]
  else if (typeof is === 'string') inside[key] = [is.slice(1), `${is}0`, '', null, is.replace(/[0-9a-f]/u, c => (c === '0' ? '1' : '0'))][below(5)]
  else if (typeof is === 'boolean') inside[key] = !is
  else inside[key] = is === null ? below(2) : null
  return copy
}

/** `bytes`, which are those of `value`, with each of its long pieces as its place in `pieces`. */
export function inPieces(pieces: Map<string, number>, value: unknown, bytes: Uint8Array): (number | string)[] {
  let rest = bytesToHex(bytes)
  const parts: (number | string)[] = [], long: Uint8Array[] = []
  const walk = (v: unknown): void => { if (v instanceof Uint8Array) { if (v.length > 1000) long.push(v) } else if (v !== null && typeof v === 'object') for (const x of Object.values(v)) walk(x) }
  walk(value)
  for (const piece of long) {
    const hex = bytesToHex(piece), from = rest.indexOf(hex)
    if (from < 0) continue
    if (!pieces.has(hex)) pieces.set(hex, pieces.size)
    parts.push(rest.slice(0, from), pieces.get(hex)!)
    rest = rest.slice(from + hex.length)
  }
  return [...parts, rest]
}
/** The bytes again. */
export const joined = (pieces: readonly string[], parts: readonly (number | string)[]): Uint8Array => hexToBytes(parts.map(b => (typeof b === 'number' ? pieces[b]! : b)).join(''))

/** `count` cases by a seed. The same seed gives the same ones but for the signatures, which are random. */
export async function shownCases(seed: number, count: number, each = Infinity): Promise<ShownCases> {
  const next = dice(seed), below = (n: number) => Math.floor(next() * n), chance = (p: number) => next() < p, pick = <T>(all: readonly T[]): T => all[below(all.length)]!
  const ways = chains(), trees = statesAsTrees(), pieces = new Map<string, number>(), cases: ShownCase[] = [], votes = new Map<string, ReturnType<typeof vote>>()
  const voteOf = (by: Person, way: number, tree: number, n: number, sealed: boolean) => {
    const name = `${by.id} ${way} ${tree} ${n} ${sealed}`, { number, hash } = ways[way]!.under.signers.step, known = votes.get(name)
    if (known !== undefined) return known
    const made = vote(by, { log: src.log, step: { number, hash }, over: trees[tree]!.root, through: F + n, authority: A + (n >> 1), ...(sealed ? { sealing: fill(0x44), picture: fill(3) } : {}) })
    votes.set(name, made)
    return made
  }
  const proofOf = async (tree: number, rows: readonly ShownRow[]) => rows.length === 0 ? new Uint8Array()
    : await proveThrough(pathsOf(rows), async paths => trees[tree]!.record(t => { for (const path of paths) t.get(path) }, { neighbours: true }), HISTORIES[tree] ?? null)
  const show = async (): Promise<readonly [ShownRows['of'], unknown[]]> => {
    const way = below(ways.length), { from, at, steps, by } = ways[way]!, tree = below(trees.length), n = below(6), sealed = chance(0.2)
    const who = chance(0.1) ? [...by, thief].slice(-2) : by.filter((_, i) => i < 2 || chance(0.5)), of = chance(0.7) ? 'home' : chance(0.8) ? src.of : null
    const rows: ShownRow[] = Array.from({ length: below(4) }, () => ({ path: pick(chance(0.3) ? OUTCOMES : chance(0.7) ? ROWS.slice(0, 8) : ROWS), taker: chance(0.3) ? ['topic', 'pay'] : null })), over = trees[tree]!
    const word = wordValues(from, at, 'app', steps, who.map(p => voteOf(p, way, tree, n, sealed)))
    if (chance(0.15)) {
      // Its author did sign what makes no sense
      const again = (entry: { readonly parts: readonly { readonly part: EntryPart }[] }, by: Person, domain: string) => { try { return shownValues(signed(by, bent(entry.parts.map(p => p.part), below) as EntryPart[], { log: src.log, domain })) } catch { return null } }
      const said = steps.length > 0 && chance(0.7) ? again(steps[0]!.ask, steps[0]!.ask.parts[0]!.part[1] === 'signers_ask' && way < 3 ? passkey : phone, 'authority') : null
      if (said !== null) (word[1] as unknown[][])[0]![0] = said
      else { const vote = again(voteOf(who[0]!, way, tree, n, sealed), who[0]!, 'votes/app'); if (vote !== null) (word[2] as unknown[])[1] = vote }
    }
    // Kinds that a later version may know
    const kind = below(60)
    if (kind < 2) (word[2] as unknown[])[0] = kind === 0 ? 'sample' : 'early'
    else if (kind < 4) (word[0] as unknown[])[0] = 'jump'
    let proof = await proofOf(tree, rows)
    if (rows.some(r => inHistory(r.path)) && chance(0.15)) proof = encodeKernelCbor(bent(decodeKernelCbor(proof), below))
    return [of, [...shownPart(0, { of, root: over.root, word: of === null || (of === 'home' && chance(0.2)) ? null : word, rows, proof })]]
  }
  const ruleOf = (): SourceRule => ({
    ...RULE, at: chance(0.8) ? [['notes'], ['out', 'bank'], ['list'], ['long'], ['history']] : [['notes']], need: chance(0.6) ? null : pick([[1, 2], [2, 3], [0, 1]] as const), who: chance(0.7) ? null : chance(0.5) ? [service.id] : [phone.id, service.id],
    old: pick([null, 1000, 2, 0]), age: chance(0.8) ? null : 50, stronger: chance(0.7) ? 'follow' : 'stop', from: null,
  })
  const got = new Map<string, number>()
  let record: SourceRecord | null = null
  for (let i = 0; i < count; i++) {
    if (record === null || chance(0.12)) record = chance(0.95) ? firstRecord(ruleOf()) : null
    const [, part] = await show(), whole = [part, KEYS.filter(() => chance(0.98))], value = chance(0.35) ? bent(whole, below) : whole
    let bytes = encodeKernelCbor(value)
    if (chance(0.03)) bytes = flipped(bytes, below, 40)
    const at = chance(0.2) ? null : F + pick([0, 40, 60, 100, 101, -60_002]), held: SourceRecord | null = record
    let out: string
    try {
      const { given, record: after, takes } = checkShown(bytes, held, at)
      out = bytesToHex(encodeKernelCbor({ given, record: after, takes }))
      if (after !== null) record = after
    } catch (error) { if (!(error instanceof ShownError)) throw error; out = error.code }
    const way = out.startsWith('shown:') ? out : (part[4] as [Path, unknown][]).some(([path]) => inHistory(path)) ? 'outcome' : 'taken'
    if ((got.get(way) ?? 0) >= each) continue
    got.set(way, (got.get(way) ?? 0) + 1)
    cases.push({ record: held === null ? null : bytesToHex(encodeKernelCbor(held)), bytes: inPieces(pieces, value, bytes), at, out })
  }
  // One row is taken with one mark, whatever else is shown with it and however it is proved
  for (const beside of BESIDE) {
    const { from, at, steps, by } = ways[0]!, rows: ShownRow[] = [{ path: ['out', 'bank', 'id1'], taker: ['topic', 'pay'] }, ...beside]
    const value = [[...shownPart(0, { of: src.of, root: trees[PRIVATE]!.root, word: wordValues(from, at, 'app', steps, by.slice(0, 2).map(p => voteOf(p, 0, PRIVATE, 0, false))), rows, proof: await proofOf(PRIVATE, rows) })], KEYS]
    const bytes = encodeKernelCbor(value), { given, record: after, takes } = checkShown(bytes, null, F)
    cases.push({ record: null, bytes: inPieces(pieces, value, bytes), at: F, out: bytesToHex(encodeKernelCbor({ given, record: after, takes })) })
  }
  return { pieces: [...pieces.keys()], cases }
}
