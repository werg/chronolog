/** Parts that show rows by a proof in zero knowledge, for the two programs that read them (rust/core/shown). Whether the proof itself holds is not looked at: a verifier that says yes stands in. */
import { bytesToHex, concatBytes, type Path } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, keysBeside, type EntryPart, type Given, outboxPurposeContext, readShown, shownPart, type WholeKey, type ZkShownProof } from '@chronolog/kernel'
import { F, fill, KEYS } from './path-check.fixture.js'
import { keyOf as treeKey, Tree } from './index.js'
import { inPieces } from './shown-cases.fixture.js'
import { show, src } from './shown.fixture.js'
import { readWord, ShownError, takeShown } from './shown.js'
import { findPlace, hashPair, parseWitness } from './witness.js'

export interface ZkCase { readonly name: string; readonly bytes: readonly (number | string)[]; readonly at: number | null; readonly out: string }
export interface ZkCases { readonly pieces: readonly string[]; readonly cases: readonly ZkCase[] }
const SHAPES = ['seat', 'message', 'total', 'lasting', 'map_message', 'balance'], TAKER = ['topic', 'pay'], LAG = 10 * 60_000
const record = (n: number) => new Uint8Array(64).fill(n)

/** What the part comes to, in words: the code of the refusal, or what its statement says and the marks of what is taken. */
export function zkOutcome(bytes: Uint8Array, at: number | null): string {
  const [part, keys] = decodeKernelCbor(bytes) as [EntryPart, WholeKey[]], shown = readShown(part)
  if (shown === null) return 'shown:form'
  let zk: NonNullable<Given['zk']>, marks: string
  try {
    const { given, takes } = takeShown(shown, null, at, (of, root, word) => readWord(of, root, word, keysBeside(keys)), { early: false, barred: [], verifyZk: () => true })
    zk = given.zk!
    marks = takes.map(t => bytesToHex(t.mark)).join()
  } catch (error) { if (!(error instanceof ShownError)) throw error; return error.code }
  return [zk.verifier, SHAPES.indexOf(zk.shape), zk.depth, bytesToHex(encodeKernelCbor(zk.anchorPath)), ...[zk.listRoot, zk.mark, zk.scope].map(bytesToHex), zk.cohortsMask, zk.forbiddenCohortsMask, zk.validAtMinute, zk.secretBeforeMinute, zk.memberSinceMaxMinute, zk.least, zk.msgKind, zk.to, bytesToHex(zk.purpose),
    zk.taken === null ? '-' : bytesToHex(encodeKernelCbor(zk.taken)), marks].join(' ')
}

export function zkCases(): ZkCases {
  const base = Tree.of({ out: { bank: { id1: { a: 1 }, id2: { a: 2 } } }, balances: { ann: 'x', ben: 'y' }, seats: [], one: [] }, [treeKey(fill(0x52))])
  const tree = base.with([{ path: ['seats', 0], record: record(1) }, { path: ['seats', 1], record: record(2) }, { path: ['one', 0], record: record(3) }])
  if ('found' in tree) throw new Error('no tree')
  const signed = show(src.of, src, { over: tree, rows: [] })
  // The date of the statement is a whole minute, and `end` the last ms that it is good for
  const minute = Math.floor(F / 60_000), end = minute * 60_000 + LAG, cases: ZkCase[] = [], pieces = new Map<string, number>()
  const add = (name: string, shape: string, path: Path, { mark = 7, taker = null, at = F, depth = 1, scope = fill(8), root, inside }: { mark?: number; taker?: Path | null; at?: number | null; depth?: number; scope?: Uint8Array; root?: Uint8Array; inside?: Path } = {}) => {
    const witness = tree.record(t => { t.get(inside ?? path) }, { neighbours: true }), there = findPlace(parseWitness(witness).root, path)
    if (there === null || (there.kind !== 'list' && there.kind !== 'map')) throw new Error(name)
    const numbers = new Uint8Array(48), view = new DataView(numbers.buffer), code = SHAPES.indexOf(shape)
    view.setBigUint64(0, 5n, true); view.setBigUint64(8, 8n, true); view.setUint32(16, minute, true); view.setUint32(28, 1_000, true); view.setUint32(36, 1, true); view.setUint32(40, 7, true); view.setUint32(44, 55, true)
    // Only a seat says since when
    if (code === 0 || code === 3) { view.setUint32(20, minute - 10, true); view.setUint32(24, 0xffff_ffff, true) }
    const statement = concatBytes(new Uint8Array([code, depth, code >= 4 ? 1 : 0]), root ?? there.innerRoot, fill(mark), scope, numbers, fill(9))
    const proof: ZkShownProof = ['zk', 'zk-shown', statement, fill(1), path, witness, there.salt]
    const shown = { ...signed, rows: taker === null ? [] : [{ path, taker }], proof }
    const value = [shownPart(0, shown), KEYS], bytes = encodeKernelCbor(value)
    cases.push({ name, bytes: inPieces(pieces, value, bytes), at, out: zkOutcome(bytes, at) })
  }
  const context = outboxPurposeContext(TAKER, { log: src.log, domain: 'app', map: ['out', 'bank'] })
  add('a seat', 'seat', ['seats'])
  add('a seat that is taken, at the last moment', 'seat', ['seats'], { taker: TAKER, at: end })
  for (const shape of ['seat', 'lasting', 'message']) add(`${shape} of a time too long ago`, shape, ['seats'], { at: end + 1 })
  add('a message of the outbox', 'map_message', ['out', 'bank'], { taker: TAKER, scope: context, at: end })
  add('a message of the outbox, of a time too long ago', 'map_message', ['out', 'bank'], { taker: TAKER, scope: context, at: end + 1 })
  add('a message of the outbox, for somebody else', 'map_message', ['out', 'bank'], { taker: TAKER })
  add('without a date to go by', 'seat', ['seats'], { at: null })
  // They have no mark, so nothing would keep them from being taken again
  add('a total', 'total', ['seats'], { mark: 0, at: end + 1 })
  add('a balance', 'balance', ['balances'], { mark: 0, at: end + 1 })
  add('a total that is taken', 'total', ['seats'], { mark: 0, taker: TAKER })
  add('a balance that is taken', 'balance', ['balances'], { mark: 0, taker: TAKER })
  add('a total that is taken with a mark', 'total', ['seats'], { taker: TAKER })
  add('a seat that is taken without a mark', 'seat', ['seats'], { mark: 0, taker: TAKER })
  // The one item of a list stands alone, and a proof has it as half of a pair
  const one = findPlace(parseWitness(tree.prove(['one', 0])).root, ['one', 0])!.digest, lifted = hashPair('list-inner', one, new Uint8Array(32))
  add('a list of one', 'seat', ['one'], { root: lifted, inside: ['one', 0] })
  add('a list of one, by another root', 'seat', ['one'], { root: one, inside: ['one', 0] })
  add('a list of one whose item is not there', 'seat', ['one'], { root: lifted })
  add('another list', 'seat', ['seats'], { root: fill(3) })
  return { pieces: [...pieces.keys()], cases }
}
