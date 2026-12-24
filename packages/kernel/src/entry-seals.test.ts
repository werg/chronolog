import { existsSync, readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { bytesToHex, blake3Sync, concatBytes, equalBytes, hexToBytes, KEY_SCHEME, principalIdSync, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { approvalOf, copyBySealing, decodeKernelCbor, encodeKernelCbor, entryContents, entryCopy, entryId, entryPart, entryRoot, headBytes, keysBeside, partDigest, sealChecks, sealEntries, withoutSeal, sealHolds, showPart, shownPartRoot,
  type Entry, type EntryHead, type EntryPart, type EntrySeal, type EntrySealing, type ShownPart } from './index.js'

// `vectors/entry-seals-v2.json`: what a proof of one step is shown of an entry, for other implementations to check as this one does.
const FILE = new URL('../vectors/entry-seals-v2.json', import.meta.url)

/** An entry as a step sees it: its head, parts of it with their way to the root, and its seal. Bytes are hex, parts and heads their CBOR. */
interface Shown {
  readonly head: string
  /** By their names. Each with what one checks it by. */
  readonly parts: Readonly<Record<string, { readonly part: string; readonly salt: string; readonly place: number; readonly way: readonly string[] }>>
  /** The digest that stands for its sealing (`copyBySealing`), or null: it is public, or lies within another entry. */
  readonly sealing: string | null
  /** The author's whole key. */
  readonly key: string
  readonly seal: { readonly signature: string; readonly count: number; readonly index: number; readonly path: readonly string[] }
}
interface Vector {
  readonly name: string
  readonly entry: Shown
  /** The entry that carries it, where its author is hidden: signed by a pseudonym, and the one whose id the log has. */
  readonly outer: Shown | null
  readonly answer: 'ok' | 'wrong'
  /** What comes out on the way, for the right ones. */
  readonly steps?: { readonly root: string; readonly id: string; readonly copy: string; readonly message: string; readonly outer?: { readonly root: string; readonly id: string; readonly copy: string; readonly message: string } }
}

const keyOf = (n: number) => { const seed = new Uint8Array(32).fill(n), key = mldsa65PublicKeyFromSeedSync(seed); return { seed, key, id: principalIdSync(key) } }
const ann = keyOf(1), ben = keyOf(2), pseudonym = keyOf(3)
const LOG = new Uint8Array(32).fill(0xa1), SEED = sha256Sync(utf8('seed of the entry')), AT = 1_700_000_000_000

/** A signature has random bytes in it, so a recorded one stays as long as it holds. */
const recorded = existsSync(FILE) ? [...readFileSync(FILE, 'utf8').matchAll(/"signature": "([0-9a-f]+)"/g)].map(m => hexToBytes(m[1]!)) : []
function signed(copies: readonly Uint8Array[], author: typeof ann, index = 0): EntrySeal {
  const fresh = sealEntries(copies, author.seed)[index]!, entry = { id: copies[index]!, copy: copies[index]! }
  const old = recorded.find(signature => sealHolds({ ...fresh, signatures: [signature] }, entry, author.key))
  if (old !== undefined) return { ...fresh, signatures: [old] }
  recorded.push(fresh.signatures[0]!)
  return fresh
}

const partOf = ({ part, salt, place, way }: ShownPart) => ({ part: bytesToHex(encodeKernelCbor(part)), salt: bytesToHex(salt), place, way: way.map(bytesToHex) })
const sealingDigest = (s: EntrySealing) => blake3Sync(encodeKernelCbor([s.group, s.epoch, s.nonce, blake3Sync(s.ciphertext)]))
function shown(entry: Omit<Entry, 'seal'>, names: readonly string[], sealing: EntrySealing | null, author: typeof ann, seal: EntrySeal): Shown {
  const at = (name: string) => entry.parts.findIndex(part => part[0] === name)
  const { count, index, path } = seal.together ?? { count: 1, index: 0, path: [] }
  return {
    head: bytesToHex(headBytes(entry.head)), parts: Object.fromEntries(names.map(name => [name, partOf(showPart(entry.seed, entry.parts, at(name)))])),
    sealing: sealing === null ? null : bytesToHex(sealingDigest(sealing)), key: bytesToHex(author.key),
    seal: { signature: bytesToHex(seal.signatures[0]!), count, index, path: path.map(bytesToHex) },
  }
}

const PAY: EntryPart = ['do/0', 'account/ann', 'pay', { amount: 25, to: 'ben' }], TIP: EntryPart = ['do/1', 'account/ann', 'pay', { amount: 1, to: 'cat' }]
const approve = (seed: Uint8Array, parts: readonly EntryPart[]): EntryPart[] => [...parts, ['approved', approvalOf(seed, parts)]]
const said = approve(SEED, [['request', 'coffee'], PAY, TIP])
const headOf = (by: Uint8Array, at: number | null = AT): EntryHead => ({ log: LOG, domain: 'ledger', by, at })
const idOf = (e: Omit<Entry, 'seal'>) => entryId(e.head, entryRoot(e.seed, e.parts))
const sealed = (contents: Uint8Array): EntrySealing => ({ group: new Uint8Array(32).fill(0x61), epoch: new Uint8Array(32).fill(0x62), nonce: new Uint8Array(24).fill(0x6e), ciphertext: concatBytes(contents, new Uint8Array(16)) })

const readPart = (s: Shown, name: string): ShownPart | null => {
  const p = s.parts[name]
  return p === undefined ? null : { part: decode(p.part) as EntryPart, salt: hexToBytes(p.salt), place: p.place, way: p.way.map(hexToBytes) }
}
const decode = (hex: string) => decodeKernelCbor(hexToBytes(hex))

/** The check itself: every part leads to one root, the head names the key, the seal holds. Null: wrong. */
function check(s: Shown): { root: Uint8Array; id: Uint8Array; copy: Uint8Array; message: Uint8Array } | null {
  const roots = Object.keys(s.parts).map(name => shownPartRoot(readPart(s, name)!, name)), [root] = roots, key = hexToBytes(s.key)
  const [, log, domain, by, at] = decode(s.head) as [number, Uint8Array, string, Uint8Array, number | null]
  if (root === undefined || root === null || !roots.every(r => r !== null && equalBytes(r, root)) || !equalBytes(principalIdSync(key), by)) return null
  const id = entryId({ log, domain, by, at }, root), copy = s.sealing === null ? id : copyBySealing(id, hexToBytes(s.sealing))
  const { signature, count, index, path } = s.seal
  const seal = { signatures: [hexToBytes(signature)], ...(count === 1 ? {} : { together: { count, index, path: path.map(hexToBytes) } }) }
  return sealHolds(seal, { id, copy }, key) ? { root, id, copy, message: sealChecks(seal, { id, copy }, key)![0]!.message } : null
}

/** What a step answers that settles the command `do/0`: the entry is its author's, and they agreed to exactly this command. */
function answer({ entry, outer }: Pick<Vector, 'entry' | 'outer'>): 'ok' | 'wrong' {
  const own = check(entry), pay = readPart(entry, 'do/0'), approved = readPart(entry, 'approved')
  if (own === null || pay === null || approved === null) return 'wrong'
  // One digest for each command, in their order
  if (!equalBytes((approved.part[1] as Uint8Array[])[0]!, partDigest(pay.part, pay.salt))) return 'wrong'
  if (outer === null) return 'ok'
  // The outer entry's part is all of the one within: its head, seed, parts and seal
  const carried = check(outer) === null ? undefined : readPart(outer, 'entry')?.part
  if (carried === undefined) return 'wrong'
  const [, head, seed, parts, within] = carried as unknown as [string, unknown, Uint8Array, EntryPart[], unknown]
  const { signature, count, index, path } = entry.seal, seal = [[hexToBytes(signature)], ...(count === 1 ? [] : [count, index, path.map(hexToBytes)])]
  return equalBytes(encodeKernelCbor(head), hexToBytes(entry.head)) && equalBytes(entryRoot(seed, parts), own.root) && equalBytes(encodeKernelCbor(within), encodeKernelCbor(seal)) ? 'ok' : 'wrong'
}

const stepsOf = (s: Shown) => { const c = check(s)!; return { root: bytesToHex(c.root), id: bytesToHex(c.id), copy: bytesToHex(c.copy), message: bytesToHex(c.message) } }

/** Every vector, made here. */
function vectors(): Vector[] {
  const NAMES = ['do/0', 'approved'], own = { head: headOf(ann.id), seed: SEED, parts: said }, id = idOf(own)
  const plain = (parts: EntryPart[], names = NAMES) => { const e = { head: headOf(ann.id), seed: SEED, parts }; return shown(e, names, null, ann, signed([idOf(e)], ann)) }
  const open = plain(said), sealing = sealed(entryContents(SEED, said))
  // The one within is signed over its id, by its author; the one around it over its copy, by the pseudonym
  const around = { head: headOf(pseudonym.id, null), seed: sha256Sync(utf8('seed of the outer entry')), parts: [entryPart({ ...own, seal: signed([id], ann) })] }
  const aroundSealing = sealed(entryContents(around.seed, around.parts, keysBeside([[KEY_SCHEME, ann.key]])))
  const outer = shown(around, ['entry'], aroundSealing, pseudonym, signed([entryCopy(idOf(around), aroundSealing)], pseudonym))
  const others = [4, 5].map(n => sha256Sync(new Uint8Array([n])))
  const cases: [string, Shown, Shown | null][] = [
    ['public', open, null],
    ['private', shown(own, NAMES, sealing, ann, signed([entryCopy(id, sealing)], ann)), null],
    ['hidden author', open, outer],
    ['the second of three signed together', shown(own, NAMES, null, ann, signed([others[0]!, id, others[1]!], ann, 1)), null],
  ]
  const pay = open.parts['do/0']!, tip = shown(own, ['do/1'], null, ann, signed([id], ann)).parts['do/1']!
  const wrong = (name: string, entry: Shown, over: Shown | null = null): Vector => ({ name, entry, outer: over, answer: 'wrong' })
  return [
    ...cases.flatMap(([name, entry, over]): Vector[] => [
      { name, entry, outer: over, answer: 'ok', steps: { ...stepsOf(entry), ...(over === null ? {} : { outer: stepsOf(over) }) } },
      over === null ? wrong(`${name}: another's key`, { ...entry, key: bytesToHex(ben.key) }) : wrong(`${name}: another's key for the pseudonym`, entry, { ...over, key: bytesToHex(ben.key) }),
      wrong(`${name}: the path of another part`, { ...entry, parts: { ...entry.parts, 'do/0': { ...pay, place: tip.place, way: tip.way } } }, over),
    ]),
    wrong('public: nobody was asked', plain(said.slice(0, 3), ['do/0'])),
    wrong('public: another command was agreed to', plain([...said.slice(0, 3), ['approved', [partDigest(TIP, hexToBytes(tip.salt)), partDigest(PAY, hexToBytes(pay.salt))]]])),
  ]
}

it('a step checks who signed an entry, and that they agreed to its command', async () => {
  const all = vectors()
  expect(all.map(v => [v.name, answer(v)])).toEqual(all.map(v => [v.name, v.answer]))
  await expect(`${JSON.stringify(all, null, 1)}\n`).toMatchFileSnapshot('../vectors/entry-seals-v2.json')
})

it('a signature is cut off an entry without a trace, whatever stands in its seal', () => {
  const head = { log: new Uint8Array(32).fill(1), domain: 'app', by: ann.id, at: 5 }, signature = new Uint8Array(3309).fill(9), way = new Uint8Array(32).fill(3)
  const seals: EntrySeal[] = [{ signatures: [signature] }, { signatures: Array.from({ length: 30 }, () => signature) },
    ...[[2, 0, 1], [30, 23, 5], [300, 24, 9], [1024, 1023, 24]].map(([count, index, length]) => ({ signatures: [signature], together: { count: count!, index: index!, path: Array.from({ length: length! }, () => way) } }))]
  for (const seal of seals) {
    const entry = { head, seed: SEED, parts: said }
    expect(bytesToHex(withoutSeal(encodeKernelCbor([[head.log, head.domain, head.by, head.at], entry.seed, entry.parts, seal.together === undefined ? [seal.signatures] : [seal.signatures, seal.together.count, seal.together.index, seal.together.path]]), seal)))
      .toBe(bytesToHex(encodeKernelCbor([[head.log, head.domain, head.by, head.at], entry.seed, entry.parts, null])))
  }
})
