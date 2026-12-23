/** Writes packages/kernel/vectors/entry-v2.json. Signatures are hedged, so every run makes other ones; `entry.test.ts` checks the file against the text of docs/ENTRY_FORMAT.md. */
import { writeFileSync } from 'node:fs'
import { authorId, bytesToHex as hex, hexToBytes, utf8 } from '@chronolog/canonical'
import { encryptEpochPayload, mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/crypto'
import { alongMessage, closingDigest, copyPath, decodeEntry, encodeEntry, encodeKernelCbor, encodeRun, encodeSentEntry, entryContents, entryCopy, entryId, entryRoot, entrySalt, headBytes, HISTORY_START, historyAfter, MAX_REQUEST_MS, onceMark, programEntryId, sealEntries, showPart, voteParts, type EntryHead, type EntryPart, type EntrySealing } from '@chronolog/kernel'

const fill = (n: number, length = 32) => new Uint8Array(length).fill(n)
const signers = ['ada', 'ben', 'cleo'].map((name, i) => {
  const signingSeed = fill(0x41 + i), key = mldsa65PublicKeyFromSeedSync(signingSeed)
  return { name, signingSeed, key, id: authorId('ml-dsa-65', key) }
})
const [ada, ben, cleo] = signers as [typeof signers[0], typeof signers[0], typeof signers[0]]
const json = (value: unknown) => JSON.stringify(value, (_, v: unknown) => v instanceof Uint8Array ? { hex: hex(v) } : v)
const headOf = (over: Partial<EntryHead> = {}): EntryHead => ({ log: fill(0x10), domain: 'notes', recovery: 0, by: ada.id, at: 1_766_500_000_000, ...over })
const values = (h: EntryHead) => ({ log: hex(h.log), domain: h.domain, recovery: h.recovery, by: hex(h.by), at: h.at })

interface Sealing { readonly group: number; readonly epoch: number; readonly nonce: number; readonly key: number; readonly instead?: { readonly seed: Uint8Array; readonly parts: readonly EntryPart[] } }
async function entry(name: string, head: EntryHead, seed: Uint8Array, parts: readonly EntryPart[], sealings: readonly (Sealing | null)[], along: readonly typeof ada[] = [], author = ada) {
  const root = entryRoot(seed, parts), id = entryId(head, root)
  const others = along.map(who => signMLDSA65Sync(who.signingSeed, alongMessage(id)))
  const copies = []
  for (const s of sealings) {
    let sealing: EntrySealing | null = null, contents = new Uint8Array()
    if (s !== null) {
      contents = Uint8Array.from(entryContents(s.instead?.seed ?? seed, s.instead?.parts ?? parts))
      const { nonce, ciphertext } = await encryptEpochPayload(fill(s.key), BigInt(s.epoch), contents, id, fill(s.nonce, 24))
      sealing = { group: fill(s.group), epoch: s.epoch, nonce, ciphertext }
    }
    const copy = entryCopy(id, sealing), signatures = [sealEntries([copy], author.signingSeed)[0]!.signatures[0]!, ...others]
    const bytes = sealing === null ? encodeEntry({ head, seed, parts, seal: { signatures } })
      : encodeSentEntry({ head, root, content: parts[0]![0] === 'content' ? showPart(seed, parts, 0) : null, sealing, seal: { signatures } })
    copies.push({
      good: s?.instead === undefined, copy: hex(copy),
      sealing: sealing === null ? null : { group: hex(sealing.group), epoch: sealing.epoch, nonce: hex(sealing.nonce), key: hex(fill(s!.key)), contents: hex(contents), ciphertext: hex(sealing.ciphertext) },
      signatures: signatures.map(hex), bytes: hex(bytes),
    })
  }
  return {
    name, author: author.name, along: along.map(a => a.name), values: values(head), head: hex(headBytes(head)), seed: hex(seed),
    parts: parts.map((part, i) => ({ json: json(part), cbor: hex(encodeKernelCbor(part)), salt: hex(entrySalt(seed, i)) })),
    root: hex(root), id: hex(id), copies,
    shown: parts.map((_, part) => { const { place, way } = showPart(seed, parts, part); return { part, place, way: way.map(hex) } }),
  }
}

const one: EntryPart[] = [['request', 'r-1'], ['do/0', 'notes', 'add', { text: 'Milk' }]]
const five: EntryPart[] = [['request', 'r-2'], ['do/0', 'notes', 'add', { text: 'Bread' }], ['do/1', 'notes', 'add', { text: 'Käse', price: 2.5 }, 5000], ['note/0', 'guest_name', 'Ada'], ['expects', [['notes', null], ['shops', fill(0x77)]]]]
const both: EntryPart[] = [...one, ['with', [ben.id, cleo.id].sort((a, b) => hex(a) < hex(b) ? -1 : 1)]]
const alongInOrder = [ben, cleo].sort((a, b) => hex(a.id) < hex(b.id) ? -1 : 1)
const first: Sealing = { group: 0x20, epoch: 3, nonce: 0x31, key: 0x51 }, second: Sealing = { group: 0x20, epoch: 4, nonce: 0x32, key: 0x52 }
const entries = [
  await entry('public, one command', headOf(), fill(0x61), one, [null]),
  await entry('public, five parts, so eight leaves', headOf({ recovery: 2 }), fill(0x62), five, [null]),
  await entry('public, two sign along', headOf(), fill(0x63), both, [null], alongInOrder),
  await entry('private, one id under two sealings', headOf({ domain: 'secret' }), fill(0x64), one, [first, second]),
  await entry('private, a broken sealing and then a good one', headOf({ domain: 'secret' }), fill(0x65), one, [{ ...first, instead: { seed: fill(0x65), parts: [one[0]!, ['do/0', 'notes', 'add', { text: 'Wine' }]] } }, second]),
  await entry('private, two sign along the id alone, sealed twice', headOf({ domain: 'secret' }), fill(0x66), both, [first, second], alongInOrder),
  await entry('private, names content', headOf({ domain: 'secret' }), fill(0x67), [['content', [fill(0x71), fill(0x72)]], ...one], [first]),
]
const inner = headOf({ domain: 'secret' }), innerCopy = entryId(inner, entryRoot(fill(0x68), one))
const innerValue: EntryPart = ['entry', [2, inner.log, inner.domain, inner.recovery, inner.by, inner.at], fill(0x68), one, [[sealEntries([innerCopy], ada.signingSeed)[0]!.signatures[0]!]]]
entries.push(await entry('public, naming the one before it, in a domain without chains', headOf(), fill(0x6c), [...one, ['after', fill(0x78)]], [null]))
entries.push(await entry('private, the author hidden behind a pseudonym', headOf({ domain: 'secret', by: cleo.id, at: null }), fill(0x69), [innerValue], [first], [], cleo))

const e1 = fill(0x81), e2 = fill(0x82), then = historyAfter(HISTORY_START, e1), cash = { topic: 'account/ada', from: 1_766_400_000_000 }, shop = { ...cash, topic: 'account/ben' }
const placed = voteParts({ places: [{ ...cash, after: HISTORY_START, entry: e1 }, { ...cash, after: then, entry: e2 }, { ...cash, after: then, entry: e2, from: cash.from + 60_000 }, { ...shop, after: HISTORY_START, entry: e1 }] })
const vote: EntryPart[] = [['request', 'v-1'], ['after', null], ...placed]
entries.push(await entry('public, a vote on places in two topics', headOf({ domain: 'votes/ledger' }), fill(0x6a), vote, [null]),
  await entry('private, the same vote', headOf({ domain: 'votes/secret' }), fill(0x6b), vote, [first]))
// Votes in one chain: one that closes nothing, one that closes up to its own date and says all there is, one that closes less, and one whose values are wrong
const at = 1_766_500_000_000, inClosing = [0x84, 0x85, 0x86, 0x87, 0x88].map(n => fill(n)), closing = closingDigest(at - 5, inClosing)
const place = { ...cash, after: then }, window = { topic: null, after: HISTORY_START, from: cash.from }, firstVotes = [fill(0xa1), fill(0xa2), fill(0xa3)]
const agreed = voteParts({ agreements: [
  { ...place, try: 1, step: 'precommit', answer: e2 }, { ...place, try: 1, step: 'prevote', answer: e2 },
  { ...place, try: 1, step: 'propose', answer: e2, backed: 0, votes: firstVotes, throughMs: null }, { ...place, try: 0, step: 'precommit', answer: null },
  { ...window, try: 0, step: 'propose', answer: closing, backed: null, votes: firstVotes, throughMs: at - 5 },
] })
const chained: { readonly name: string; readonly parts: EntryPart[]; readonly says: boolean }[] = [
  { name: 'a vote that closes nothing', says: true, parts: voteParts({ list: [{ copy: e2, at: at - 9 }, { copy: e1, at: at - 9 }, { copy: fill(0x83), at: null }] }) },
  { name: 'a vote with every part, closing up to its own date', says: true, parts: [...voteParts({ list: [{ copy: fill(0x84), at: at - 5 }], also: [fill(0x92), fill(0x91)], closed: at + 1, root: { through: at - 5, authority: at - 7, root: fill(0x93) }, seen: [fill(0x95), fill(0x94)], places: [{ ...place, entry: e2 }] }), ...agreed] },
  { name: 'the next one, which closes less', says: true, parts: voteParts({ also: [fill(0x91)], closed: at - 5 }) },
  { name: 'one that closes more than its own date: it says nothing, and keeps its place', says: false, parts: voteParts({ closed: at + 9 }) },
  { name: 'one with nothing to say', says: true, parts: [] },
  { name: 'one that only says which votes it had', says: true, parts: voteParts({ seen: [fill(0x96)] }) },
  { name: 'one with an early root', says: true, parts: voteParts({ list: [{ copy: fill(0x89), at: at + 6 }], root: { through: null, authority: at - 7, root: fill(0x97) } }) },
  { name: 'one with an early root of the authority', says: true, parts: voteParts({ root: { through: null, authority: null, root: fill(0x98) } }) },
]
const chain = []
let before: Uint8Array | null = null
for (const [n, v] of chained.entries()) {
  const own: EntryPart[] = [['request', `c-${n}`], ['after', before], ...v.parts], h = headOf({ domain: 'votes/ledger', at: at + n }), seed = fill(0xb0 + n)
  chain.push({ says: v.says, ...await entry(v.name, h, seed, own, [null]) })
  before = entryId(h, entryRoot(seed, own))
}
// Entry 5 with a broken signature: 6 stands for it if it is by the same author, and signed itself
const unsigned = async (name: string, domain: string, author: typeof ada, first: EntryPart[]) => {
  const [h5, h6] = [headOf({ domain, at: at + 6 }), headOf({ domain, at: at + 7, by: author.id })]
  const parts5: EntryPart[] = [['request', 'c-6'], ...first], id5 = entryId(h5, entryRoot(fill(0xc5), parts5)), parts6: EntryPart[] = [['request', 'c-7'], ['after', id5]]
  const five = await entry('5', h5, fill(0xc5), parts5, [null]), six = await entry('6', h6, fill(0xc6), parts6, [null], [], author)
  const broken = encodeEntry({ head: h5, seed: fill(0xc5), parts: parts5, seal: { signatures: [fill(0x99, 3309)] } })
  return { name, author: author.name, five: { id: five.id, bytes: hex(broken) }, six: { id: six.id, bytes: six.copies[0]!.bytes }, fiveCounts: author === ada,
    ...(author === ada ? { run: hex(encodeRun([{ ...decodeEntry(broken), seal: null }, decodeEntry(hexToBytes(six.copies[0]!.bytes))])) } : {}) }
}
const standsFor = [
  await unsigned('votes of one voter', 'votes/ledger', ada, [['after', before]]), await unsigned('votes of two voters', 'votes/ledger', ben, [['after', before]]),
  await unsigned('entries of one author in a domain without chains', 'notes', ada, [one[1]!]), await unsigned('entries of two authors there', 'notes', ben, [one[1]!]),
]
const changed = (list: readonly EntryPart[], name: string) => (n: number, row: number, over: Record<number, unknown> = {}): EntryPart => [`${name}/${n}`, ...list[row]!.slice(1).map((v, i) => i in over ? over[i] : v)]
const rowOf = changed(placed, 'place'), stepOf = changed(agreed, 'agree')
const refused = ([
  ['two places in the wrong order', [rowOf(0, 1), rowOf(1, 0)]],
  ['one place twice', [rowOf(0, 0), rowOf(1, 0)]],
  ['one place with two entries', [rowOf(0, 0), rowOf(1, 0, { 3: e2 })]],
  ['a place where nothing comes', [rowOf(0, 0, { 3: null })]],
  ['a place in the history of closings', [rowOf(0, 0, { 0: null })]],
  ['a topic without a name', [rowOf(0, 0, { 0: '' })]],
  ['no start of a segment', [rowOf(0, 0, { 2: null })]],
  ['an entry of 31 bytes', [rowOf(0, 0, { 3: fill(0x81, 31) })]],
  ['one copy listed twice', [['list/0', e1, 5], ['list/1', e1, 6]]],
  ['a date before a hidden one', [['list/0', e1, 5], ['list/1', e2, null]]],
  ['a listing without its date', [['list/0', e1]]],
  ['also, not ascending', [['also', [e2, e1]]]],
  ['also, one twice', [['also', [e1, e1]]]],
  ['also, with nothing', [['also', []]]],
  ['a root without the authority', [['root', 5, null, e1]]],
  ['an early root of nothing', [['root', null, null, null]]],
  ['a root at half a ms', [['root', 0.5, 5, e1]]],
  ['closed without a time', [['closed', null]]],
  ['seen, with nothing', [['seen', []]]],
  ['seen, not ascending', [['seen', [e2, e1]]]],
  ['seen, 17 of them', [['seen', Array.from({ length: 17 }, (_, i) => fill(i + 1))]]],
  ['seen as one digest', [['seen', e1]]],
  ['two steps in the wrong order', [stepOf(0, 3), stepOf(1, 2)]],
  ['one step with two answers', [stepOf(0, 3), stepOf(1, 3, { 5: e1 })]],
  ['a step of another name', [stepOf(0, 3, { 4: 'commit' })]],
  ['try 0.5', [stepOf(0, 3, { 3: 0.5 })]],
  ['a try before the first', [stepOf(0, 3, { 3: -1 })]],
  ['a prevote with the values of a proposal', [stepOf(0, 2, { 4: 'prevote' })]],
  ['a proposal of nothing', [stepOf(0, 2, { 5: null })]],
  ['a proposal backed by its own try', [stepOf(0, 2, { 6: 1 })]],
  ['a proposal that rests on no votes', [stepOf(0, 2, { 7: [] })]],
  ['a proposal that names a vote twice', [stepOf(0, 2, { 7: [e1, e1] })]],
  ['a proposal for a place with a time', [stepOf(0, 2, { 8: 5 })]],
  ['a proposal for a closing without a time', [stepOf(0, 0, { 8: null })]],
] as [string, EntryPart[]][]).map(([name, parts]) => ({ name, json: json(parts), cbor: hex(encodeKernelCbor(parts)) }))

const plain = headOf(), wire = (format: number, list: unknown, tail: readonly number[] = []) => hex(Uint8Array.of(
  ...encodeKernelCbor([[format, plain.log, plain.domain, plain.recovery, plain.by, plain.at], fill(0x6c), list, [[fill(0x99, 3309)]]]), ...tail))
const refusedEntries = [
  { name: 'a format this one is not', code: 'ENTRY_FORMAT_UNKNOWN', bytes: wire(3, one) },
  { name: 'one name twice', code: 'ENTRY_PARTS', bytes: wire(2, [...one, one[1]]) },
  { name: 'a name this format does not have', code: 'ENTRY_PARTS', bytes: wire(2, [...one, ['notice', 1]]) },
  { name: 'numbered parts with a gap', code: 'ENTRY_PARTS', bytes: wire(2, [...one, ['do/2', 'notes', 'add', null]]) },
  { name: 'content after another part', code: 'ENTRY_PARTS', bytes: wire(2, [...one, ['content', [fill(0x71)]]]) },
  { name: 'no seal', code: 'ENTRY_BYTES', bytes: hex(encodeKernelCbor([[2, plain.log, plain.domain, plain.recovery, plain.by, plain.at], fill(0x6c), one, null])) },
  { name: 'no parts', code: 'ENTRY_PARTS', bytes: wire(2, []) },
  { name: 'a byte after the end', code: null, bytes: wire(2, one, [0]) },
]

const copies = [1, 2, 3, 4, 5].map(n => fill(0xa0 + n)), seals = sealEntries(copies, ada.signingSeed)
const message = seals.map(s => s.together!)
const payload = utf8('a payment as the program reads it'), programHead = headOf({ domain: 'ledger', by: ben.id })
const { blake3Key, blake3Keyed, blake3Sync } = await import('@chronolog/canonical')
const key = blake3Key(blake3Sync(utf8('chronolog/entry/v2/together'))), pair = (a: Uint8Array, b: Uint8Array) => blake3Keyed(key, Uint8Array.of(...a, ...b))
const togetherRoot = pair(pair(pair(copies[0]!, copies[1]!), pair(copies[2]!, copies[3]!)), copies[4]!)
writeFileSync(new URL('../packages/kernel/vectors/entry-v2.json', import.meta.url), JSON.stringify({
  about: 'Vectors for docs/ENTRY_FORMAT.md, made by tools/entry-vectors.ts. Bytes are hex; in the parts\' JSON they stand as {"hex": …}. Keys of ML-DSA-65 come from their 32-byte seed.',
  signers: signers.map(s => ({ name: s.name, signingSeed: hex(s.signingSeed), id: hex(s.id) })),
  entries,
  refused: refusedEntries,
  chain,
  standsFor,
  together: { author: 'ada', copies: copies.map(hex), root: hex(togetherRoot), signature: hex(seals[0]!.signatures[0]!), paths: message.map(t => t.path.map(hex)) },
  requests: {
    marks: ([[ada.id, { id: 'fee-2026-12', ends: at + 5 }], [ada.id, { id: 'fee-2026-12', ends: null }], [ada.id, { id: 'fee-2026-12', ends: at + 6 }], [ben.id, { id: 'fee-2026-12', ends: at + 5 }], ['account-1', { id: 'fee-2026-12', ends: at + 5 }]] as const)
      .map(([person, request]) => ({ person: JSON.stringify(typeof person === 'string' ? person : { hex: hex(person) }), ...request, mark: hex(onceMark(person, request)) })),
    dates: [[at - 1, 'operation:over'], [at, null], [at + MAX_REQUEST_MS, null], [at + MAX_REQUEST_MS + 1, 'operation:too_far'], [null, null]].map(([ends, refused]) => ({ at, ends, refused })),
    parts: ([
      ['no end', false, ['request', 'r'], { id: 'r' }], ['no end, private', true, ['request', 'r'], { id: 'r' }],
      ['an end', false, ['request', 'r', 5], { id: 'r', ends: 5 }], ['for good', false, ['request', 'r', null], { id: 'r', ends: null }],
      ['an end, private', true, ['request', 'r', 5, 1], { id: 'r', ends: 5, key: 1 }], ['for good, private', true, ['request', 'r', null, 2], { id: 'r', ends: null, key: 2 }],
      ['private without a key', true, ['request', 'r', 5], null], ['public with a key', false, ['request', 'r', 5, 1], null],
      ['key 0', true, ['request', 'r', 5, 0], null], ['key 1.5', true, ['request', 'r', 5, 1.5], null], ['a fifth value', true, ['request', 'r', 5, 1, 1], null],
      ['without an id', false, ['request'], null], ['an empty id', false, ['request', ''], null], ['an id of 129 characters', false, ['request', 'r'.repeat(129)], null],
      ['an end that is text', false, ['request', 'r', '5'], null], ['an end before 1970', false, ['request', 'r', -1], null], ['half a ms', false, ['request', 'r', 0.5], null],
    ] as const).map(([name, isPrivate, part, reads]) => ({ name, private: isPrivate, json: json([part]), cbor: hex(encodeKernelCbor([part])), reads })),
  },
  votes: { histories: [{ entries: [], digest: hex(HISTORY_START) }, { entries: [hex(e1)], digest: hex(then) }, { entries: [e1, e2].map(hex), digest: hex(historyAfter(then, e2)) }], sayNothing: refused,
    closings: [[], inClosing.slice(0, 1), inClosing].map(copies => ({ throughMs: at - 5, copies: copies.map(hex), digest: hex(closingDigest(at - 5, copies)), paths: copies.map((_, i) => copyPath(copies, i).map(hex)) })) },
  program: { values: values(programHead), head: hex(headBytes(programHead)), payload: hex(payload), id: hex(programEntryId(programHead, payload)) },
}, null, 1) + '\n')
