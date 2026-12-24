/** Writes packages/kernel/vectors/entry-v2.json. Signatures are hedged, so every run makes other ones; `entry.test.ts` checks the file against the text of docs/ENTRY_FORMAT.md. */
import { writeFileSync } from 'node:fs'
import { principalIdSync, bytesToHex as hex, hexToBytes, utf8, NO_STEP, KEY_SCHEME } from '@chronolog/canonical'
import { encryptEpochPayload, epochKeyCommitment, mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/crypto'
import { alongMessage, closingDigest, copyPath, encodeEntry, encodeKernelCbor, encodeSentEntry, entryContents, entryCopy, entryId, entryRoot, entrySalt, headBytes, HISTORY_START, historyAfter, MAX_REQUEST_MS, onceMark, sealEntries, showPart, voteParts, type EntryHead, type EntryPart, type EntrySealing, effectId, requestId, STEPS_TOPIC, type AgreementStep, decodeKernelCbor, keysBeside, requestMark, commandId, commandsBase, historyClosed, NEXT_CLOSING, settlementDigest, type Settles, withoutSeal } from '@chronolog/kernel'

const fill = (n: number, length = 32) => new Uint8Array(length).fill(n)
const signers = ['ada', 'ben', 'cleo'].map((name, i) => {
  const signingSeed = fill(0x41 + i), key = mldsa65PublicKeyFromSeedSync(signingSeed)
  return { name, signingSeed, key, id: principalIdSync(key) }
})
const [ada, ben, cleo] = signers as [typeof signers[0], typeof signers[0], typeof signers[0]]
const json = (value: unknown) => JSON.stringify(value, (_, v: unknown) => v instanceof Uint8Array ? { hex: hex(v) } : v)
const headOf = (over: Partial<EntryHead> = {}): EntryHead => ({ log: fill(0x10), domain: 'notes', by: ada.id, at: 1_766_500_000_000, ...over })
const values = (h: EntryHead) => ({ log: hex(h.log), domain: h.domain, by: hex(h.by), at: h.at })

interface Sealing { readonly group: number; readonly nonce: number; readonly key: number; readonly instead?: { readonly seed: Uint8Array; readonly parts: readonly EntryPart[] }; readonly keys?: (keys: readonly unknown[]) => readonly unknown[] }
const keyOf = keysBeside(signers.map(s => [KEY_SCHEME, s.key]))
async function entry(name: string, head: EntryHead, seed: Uint8Array, parts: readonly EntryPart[], sealings: readonly (Sealing | null)[], along: readonly typeof ada[] = [], author = ada) {
  const root = entryRoot(seed, parts), id = entryId(head, root)
  const others = along.map(who => signMLDSA65Sync(who.signingSeed, alongMessage(id)))
  const copies = []
  for (const s of sealings) {
    let sealing: EntrySealing | null = null, contents = new Uint8Array()
    if (s !== null) {
      contents = Uint8Array.from(entryContents(s.instead?.seed ?? seed, s.instead?.parts ?? parts, keyOf))
      if (s.keys !== undefined) { const [sealed, inside, keys] = decodeKernelCbor(contents) as unknown[]; contents = Uint8Array.from(encodeKernelCbor([sealed, inside, s.keys(keys as unknown[])])) }
      const { nonce, ciphertext } = await encryptEpochPayload(fill(s.key), contents, id, fill(s.nonce, 24))
      sealing = { group: fill(s.group), epoch: hexToBytes(epochKeyCommitment(fill(s.key))), nonce, ciphertext }
    }
    const copy = entryCopy(id, sealing), signatures = [sealEntries([copy], author.signingSeed)[0]!.signatures[0]!, ...others]
    const bytes = sealing === null ? encodeEntry({ head, seed, parts, seal: { signatures } })
      : encodeSentEntry({ head, root, content: parts[0]![0] === 'content' ? showPart(seed, parts, 0) : null, sealing, seal: { signatures } })
    copies.push({
      good: s?.instead === undefined && s?.keys === undefined, copy: hex(copy),
      sealing: sealing === null ? null : { group: hex(sealing.group), epoch: hex(sealing.epoch), nonce: hex(sealing.nonce), key: hex(fill(s!.key)), contents: hex(contents), ciphertext: hex(sealing.ciphertext) },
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
const first: Sealing = { group: 0x20, nonce: 0x31, key: 0x51 }, second: Sealing = { group: 0x20, nonce: 0x32, key: 0x52 }
const entries = [
  await entry('public, one command', headOf(), fill(0x61), one, [null]),
  await entry('public, five parts, so eight leaves', headOf(), fill(0x62), five, [null]),
  await entry('public, two sign along', headOf(), fill(0x63), both, [null], alongInOrder),
  await entry('private, one id under two sealings', headOf({ domain: 'secret' }), fill(0x64), one, [first, second]),
  await entry('private, a broken sealing and then a good one', headOf({ domain: 'secret' }), fill(0x65), one, [{ ...first, instead: { seed: fill(0x65), parts: [one[0]!, ['do/0', 'notes', 'add', { text: 'Wine' }]] } }, second]),
  await entry('private, two sign along the id alone, sealed twice', headOf({ domain: 'secret' }), fill(0x66), both, [first, second], alongInOrder),
  await entry('private, names content', headOf({ domain: 'secret' }), fill(0x67), [['content', [fill(0x71), fill(0x72)]], ...one], [first]),
]
const signersOf: EntryPart = ['signers', [ben.id, cleo.id].sort((a, b) => hex(a) < hex(b) ? -1 : 1)]
entries.push(await entry('public, with signatures of two others that its programs check', headOf(), fill(0x6f), [...one, signersOf], [null]),
  await entry('private, the same: a key too few, a key too many, and then a good one', headOf({ domain: 'secret' }), fill(0x70), [...one, signersOf],
    [{ ...first, keys: keys => keys.slice(1) }, { ...first, nonce: 0x33, keys: () => [ada, ben, cleo].sort((a, b) => hex(a.key) < hex(b.key) ? -1 : 1).map(who => [KEY_SCHEME, who.key]) }, second]))
const inner = headOf({ domain: 'secret' }), innerCopy = entryId(inner, entryRoot(fill(0x68), one))
const innerValue: EntryPart = ['entry', [2, inner.log, inner.domain, inner.by, inner.at], fill(0x68), one, [[sealEntries([innerCopy], ada.signingSeed)[0]!.signatures[0]!]]]
// Rows of another log, with the word of two who signed there. In a private domain their keys are inside, and a copy with one too few, one too many or in another order is none
const voteOf = (by: Uint8Array) => [[2, fill(0x12), 'votes/ledger', by, 1_766_500_000_000], [[['root', 0, 0, fill(0x91)], fill(0x92), 0, [fill(0x93), fill(0x94)]]], [[fill(0x95, 64)]], null]
const shows: EntryPart[] = [...one, ['shown/0', 'ledger', fill(0x91), [['step', fill(0x96), [['roots', fill(0x97)]], 1, fill(0x98), fill(0x99)], [], ['votes', voteOf(ben.id), voteOf(cleo.id)]], [[['topic', 'transfers', 7], ['topic', 'notes']], [['topic', 'rate'], null]], fill(0x9a, 40)],
  ['shown/1', null, fill(0x9b), null, [[['topic', 'rate'], null]], fill(0x9c, 40)]]
entries.push(await entry('public, shows rows of another log', headOf(), fill(0x6d), shows, [null]),
  await entry('private, shows rows of another log, with the keys of who signed there', headOf({ domain: 'secret' }), fill(0x6e), shows,
    [first, { ...second, keys: keys => keys.slice(1) }, { ...second, keys: keys => [...keys, [KEY_SCHEME, ada.key]] }, { ...second, keys: keys => [...keys].reverse() }]))
entries.push(await entry('public, naming the one before it, in a domain without chains', headOf(), fill(0x6c), [...one, ['after', fill(0x78)]], [null]))
entries.push(await entry('public, what its author\'s clock said when its programs ran, a minute before its date', headOf(), fill(0x73), [...one, ['clock', headOf().at! - 60_000]], [null]))
entries.push(await entry('private, the author hidden behind a pseudonym', headOf({ domain: 'secret', by: cleo.id, at: null }), fill(0x69), [innerValue], [first], [], cleo))

const e1 = fill(0x81), e2 = fill(0x82), then = historyAfter(HISTORY_START, e1), cash = { under: NO_STEP, topic: 'account/ada', from: 1_766_400_000_000 }, shop = { ...cash, topic: 'account/ben' }
const placed = voteParts({ places: [{ ...cash, after: HISTORY_START, entry: e1 }, { ...cash, after: then, entry: e2 }, { ...cash, after: then, entry: e2, from: cash.from + 60_000 }, { ...shop, after: HISTORY_START, entry: e1 }] })
const vote: EntryPart[] = [['request', 'v-1'], ['after', null], ...placed]
entries.push(await entry('public, a vote on places in two topics', headOf({ domain: 'votes/ledger' }), fill(0x6a), vote, [null]),
  await entry('private, the same vote', headOf({ domain: 'votes/secret' }), fill(0x6b), vote, [first]))
// Votes in one chain: one that closes nothing, one that closes up to its own date and says all there is, one that closes less, and one whose values are wrong
const at = 1_766_500_000_000, inClosing = [0x84, 0x85, 0x86, 0x87, 0x88].map(n => fill(n)), span = { afterMs: at - 600_000, throughMs: at - 5 }, closing = closingDigest(span, inClosing)
const place = { ...cash, after: then }, window = { under: NO_STEP, topic: null, after: HISTORY_START, from: cash.from }, firstVotes = [fill(0xa1), fill(0xa2), fill(0xa3)]
// The second settlement of these voters. Of two topics its votes named different things: an entry comes next in one, and in the other nothing before it closes
const settles: Settles = { number: 1, places: [{ topic: cash.topic, after: then, answer: e2 }, { topic: shop.topic, after: HISTORY_START, answer: NEXT_CLOSING }] }
const firstSettled = settlementDigest(firstVotes, { number: 0, places: [] }), settled = settlementDigest(firstVotes, settles), next = { ...window, after: firstSettled }
const agreed = voteParts({ agreements: [
  { ...next, try: 1, step: 'precommit', answer: settled }, { ...next, try: 1, step: 'prevote', answer: settled },
  { ...next, try: 1, step: 'propose', answer: settled, backed: 0, votes: firstVotes, span: null, settles }, { ...next, try: 0, step: 'precommit', answer: null },
  { ...window, try: 0, step: 'propose', answer: closing, backed: null, votes: firstVotes, span },
] })
// Several parties settle the first step of their log and then the second. Nobody names one beforehand, so the proposal rests on no votes
const steps = { under: NO_STEP, topic: STEPS_TOPIC, after: HISTORY_START, from: 0 }, firstStep = { number: 1, hash: hex(fill(0x9b)) }, proposal = { step: 'propose', backed: null, votes: [], span: null } as const
const onSteps = [
  { ...steps, try: 0, step: 'prevote', answer: null }, { ...steps, try: 1, ...proposal, answer: hexToBytes(firstStep.hash) }, { ...steps, try: 1, step: 'prevote', answer: hexToBytes(firstStep.hash) }, { ...steps, try: 1, step: 'precommit', answer: hexToBytes(firstStep.hash) },
] satisfies AgreementStep[]
for (const [n, said] of [onSteps, [{ ...steps, under: firstStep, after: hexToBytes(firstStep.hash), try: 0, step: 'precommit', answer: fill(0x9c) } satisfies AgreementStep]].entries()) {
  entries.push(await entry(`public, one of several parties votes on step ${n + 1}`, headOf({ domain: 'votes/authority', at: at + n }), fill(0x6d + n), [['request', `v-${n + 1}`], ['after', n === 0 ? null : hexToBytes(entries.at(-1)!.id)], ...voteParts({ agreements: said })], [null]))
}
const chained: { readonly name: string; readonly parts: EntryPart[]; readonly says: boolean }[] = [
  { name: 'a vote that closes nothing', says: true, parts: voteParts({ list: [{ copy: e2, at: at - 9 }, { copy: e1, at: at - 9 }, { copy: fill(0x83), at: null }] }) },
  { name: 'a vote with every part, closing up to its own date', says: true, parts: [...voteParts({ list: [{ copy: fill(0x84), at: at - 5 }], also: [fill(0x92), fill(0x91)], closed: at + 1, root: { through: at - 5, authority: at - 7, root: fill(0x93) }, seen: [fill(0x95), fill(0x94)], places: [{ ...place, entry: e2 }] }), ...agreed.slice(1)] },
  { name: 'the next one, which closes less', says: true, parts: voteParts({ also: [fill(0x91)], closed: at - 5 }) },
  { name: 'one that closes more than its own date: it says nothing, and keeps its place', says: false, parts: voteParts({ closed: at + 9 }) },
  { name: 'one with nothing to say', says: true, parts: voteParts({}) },
  { name: 'one that only says which votes it had', says: true, parts: voteParts({ seen: [fill(0x96)] }) },
  { name: 'one with an early root', says: true, parts: voteParts({ list: [{ copy: fill(0x89), at: at + 6 }], root: { through: null, authority: at - 7, root: fill(0x97) } }) },
  { name: 'one under the log\'s second step', says: true, parts: voteParts({ under: { number: 2, hash: hex(fill(0x9a)) }, places: [{ ...place, under: { number: 2, hash: hex(fill(0x9a)) }, entry: e1 }], root: { through: at - 5, authority: at - 7, root: fill(0x99) } }) },
  { name: 'the next one, on a closing under that step', says: true, parts: voteParts({ agreements: [{ ...window, under: { number: 2, hash: hex(fill(0x9a)) }, try: 0, step: 'propose', answer: closing, backed: null, votes: firstVotes, span }] }) },
  { name: 'one under another second step', says: true, parts: voteParts({ places: [{ ...place, under: { number: 2, hash: hex(fill(0x9d)) }, entry: e2 }] }) },
  { name: 'one under the first step, after a stronger one came', says: true, parts: voteParts({ places: [{ ...place, under: { number: 1, hash: hex(fill(0x9e)) }, entry: e1 }] }) },
  { name: 'one with an early root of the authority', says: true, parts: voteParts({ root: { through: null, authority: null, root: fill(0x98) } }) },
  { name: 'one with a root and what its signer made of that state', says: true, parts: voteParts({ root: { through: at - 5, authority: at - 7, root: fill(0x99), picture: fill(0x9b) } }) },
  { name: 'one that says what came in among the topics of its group', says: true, parts: voteParts({ came: { from: at - 1_000, group: 3, span: { afterMs: at - 1_001, throughMs: at - 5 }, digest: closingDigest({ afterMs: at - 1_001, throughMs: at - 5 }, [e1, e2]) } }) },
  { name: 'one by which a proof puts out two devices, and a third takes the place of one of them', says: true, parts: voteParts({ root: { through: at - 4, authority: at - 4, root: fill(0x9c) }, out: { devices: [fill(0xd2), fill(0xd1)], place: fill(0xd3) } }) },
  { name: 'one that puts out a device and has no root: it says nothing', says: false, parts: voteParts({ out: { devices: [fill(0xd1)], place: null } }) },
]
const chain: ({ readonly says: boolean } & Awaited<ReturnType<typeof entry>>)[] = []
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
    ...(author === ada ? { run: hex(encodeKernelCbor([withoutSeal(broken), hexToBytes(six.copies[0]!.bytes)].map(bytes => decodeKernelCbor(bytes)))) } : {}) }
}
const standsFor = [
  await unsigned('votes of one voter', 'votes/ledger', ada, [['after', before]]), await unsigned('votes of two voters', 'votes/ledger', ben, [['after', before]]),
  await unsigned('entries of one author in a domain without chains', 'notes', ada, [one[1]!]), await unsigned('entries of two authors there', 'notes', ben, [one[1]!]),
]
const changed = (list: readonly EntryPart[], name: string) => (n: number, row: number, over: Record<number, unknown> = {}): EntryPart => [`${name}/${n}`, ...list[row]!.slice(1).map((v, i) => i in over ? over[i] : v)]
const rowOf = changed(placed.slice(1), 'place'), stepOf = changed(agreed.slice(1), 'agree')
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
  ['a root without the authority', [['root', 5, null, e1, null]]],
  ['an early root of nothing', [['root', null, null, null, null]]],
  ['a root at half a ms', [['root', 0.5, 5, e1, null]]],
  ['a root that leaves the picture out', [['root', 5, 4, e1]]],
  ['a picture that is no hash', [['root', 5, 4, e1, 'x']]],
  ['an early root with a picture', [['root', null, 4, e1, e1]]],
  ['closed without a time', [['closed', null]]],
  ['seen, with nothing', [['seen', []]]],
  ['seen, not ascending', [['seen', [e2, e1]]]],
  ['seen, 17 of them', [['seen', Array.from({ length: 17 }, (_, i) => fill(i + 1))]]],
  ['seen as one digest', [['seen', e1]]],
  ['what came in, without a group', [['came', at - 9, null, at - 10, at - 5, e1]]],
  ['what came in, without a digest', [['came', at - 9, 0, at - 10, at - 5]]],
  ['what came in, in no time at all', [['came', at - 9, 0, at - 5, at - 5, e1]]],
  ['what came in before the segment began', [['came', at - 9, 0, at - 20, at - 10, e1]]],
  ['what came in later than the vote', [['came', at - 9, 0, at - 10, at + 1_000_000, e1]]],
  ['a listing without `under`', [['list/0', e1, 5]], 'votes/ledger', null],
  ['a root without `under`', [['root', 5, 4, e1, null]], 'votes/ledger', null],
  ['`under` with nothing', [['under']]],
  ['no step, and a hash', [['under', null, e1]]],
  ['a step without its hash', [['under', 1]]],
  ['a step 0', [['under', 0, e1]]],
  ['a step with a hash of 31 bytes', [['under', 1, fill(0x81, 31)]]],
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
  ['an agreement on one topic alone', [stepOf(0, 3, { 0: cash.topic })]],
  ['a proposal on one topic alone', [stepOf(0, 2, { 0: cash.topic, 5: e2, 8: null })]],
  ['a proposal about nothing', [stepOf(0, 0, { 8: null })]],
  ['a proposal for a closing without its end', [stepOf(0, 0, { 8: [span.afterMs, null] })]],
  ['a proposal for a closing that doesn\'t say where it starts', [stepOf(0, 0, { 8: [null, span.throughMs] })]],
  ['a proposal for a closing that ends before it starts', [stepOf(0, 0, { 8: [span.afterMs, span.afterMs - 1] })]],
  ['a settlement under another digest', [stepOf(0, 2, { 5: firstSettled })]],
  ['a settlement by other votes than its digest covers', [stepOf(0, 2, { 7: firstVotes.slice(1) })]],
  ...([['with the topics in the wrong order', [1, 0]], ['with one topic twice', [0, 0]]] as const).map(([name, order]): [string, EntryPart[]] => {
    const says = { number: 1, places: order.map(i => settles.places[i]!) }
    return [`a settlement ${name}`, [stepOf(0, 2, { 5: settlementDigest(firstVotes, says), 8: [1, says.places.map(p => [p.topic, p.after, p.answer])] })]]
  }),
  ['a settlement of a topic without an answer', [stepOf(0, 2, { 8: [1, [[cash.topic, then, null]]] })]],
  ['a proposal of a step that names a vote', [stepOf(0, 2, { 0: STEPS_TOPIC, 1: HISTORY_START, 2: 0 })], 'votes/authority'],
  ['a step with the start of a segment', [stepOf(0, 3, { 0: STEPS_TOPIC, 1: HISTORY_START })], 'votes/authority'],
  ['a first word on a step', [rowOf(0, 0, { 0: STEPS_TOPIC, 1: HISTORY_START, 2: 0 })], 'votes/authority'],
  ['a step after another one than the vote is given under', [stepOf(0, 3, { 0: STEPS_TOPIC, 1: fill(0x9b), 2: 0 })], 'votes/authority'],
  ['a first word where the step says who votes', [['under', 2, fill(0x9a)], rowOf(0, 0, { 1: fill(0x9a), 2: 0 })]],
  ['a closing without the start of a segment', [stepOf(0, 0, { 2: 0 })]],
  ['a closing by whom a step names, whatever the time', [['under', 2, fill(0x9a)], stepOf(0, 0, { 1: fill(0x9a), 2: 0, 7: [] })]],
  ['a proposal without votes in a program\'s topic of that name', [stepOf(0, 2, { 0: STEPS_TOPIC, 1: HISTORY_START, 2: 0, 7: [] })]],
] as [string, EntryPart[], string?, null?][]).map(([name, said, domain = 'votes/ledger', under]) => {
  const parts: EntryPart[] = under === null || said.some(p => p[0] === 'under') ? said : [['under', null], ...said]
  return { name, domain, json: json(parts), cbor: hex(encodeKernelCbor(parts)) }
})
// A root shown to somebody who gets nothing else of the vote: `under` and `root` with their ways, the head and the seal
const shownRoot = (name: string, holds: boolean, of: number, from: Record<string, number>) => {
  const v = chain[of]!
  return { name, holds, values: v.values, author: v.author, id: v.id, signature: v.copies[0]!.signatures[0]!, parts: Object.entries(from).map(([part, n]) => {
    const { parts, shown } = chain[n]!, i = parts.findIndex(p => (JSON.parse(p.json) as [string])[0] === part), { place, way } = shown[i]!
    return { name: part, json: parts[i]!.json, salt: parts[i]!.salt, place, way }
  }) }
}
const roots = [
  shownRoot('a root under the second step', true, 7, { under: 7, root: 7 }), shownRoot('a root before the first step', true, 1, { under: 1, root: 1 }),
  shownRoot('with `under` from another vote', false, 7, { under: 1, root: 7 }), shownRoot('without `under`', false, 7, { root: 7 }),
]

const plain = headOf(), wire = (format: number, list: unknown, tail: readonly number[] = []) => hex(Uint8Array.of(
  ...encodeKernelCbor([[format, plain.log, plain.domain, plain.by, plain.at], fill(0x6c), list, [[fill(0x99, 3309)]]]), ...tail))
const refusedEntries = [
  { name: 'a format this one is not', code: 'ENTRY_FORMAT_UNKNOWN', bytes: wire(3, one) },
  { name: 'one name twice', code: 'ENTRY_PARTS', bytes: wire(2, [...one, one[1]]) },
  { name: 'a name this format does not have', code: 'ENTRY_PARTS', bytes: wire(2, [...one, ['notice', 1]]) },
  { name: 'numbered parts with a gap', code: 'ENTRY_PARTS', bytes: wire(2, [...one, ['do/2', 'notes', 'add', null]]) },
  { name: 'content after another part', code: 'ENTRY_PARTS', bytes: wire(2, [...one, ['content', [fill(0x71)]]]) },
  { name: 'no seal', code: 'ENTRY_BYTES', bytes: hex(encodeKernelCbor([[2, plain.log, plain.domain, plain.by, plain.at], fill(0x6c), one, null])) },
  { name: 'no parts', code: 'ENTRY_PARTS', bytes: wire(2, []) },
  { name: 'a byte after the end', code: null, bytes: wire(2, one, [0]) },
]

const copies = [1, 2, 3, 4, 5].map(n => fill(0xa0 + n)), seals = sealEntries(copies, ada.signingSeed)
const message = seals.map(s => s.together!)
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
    named: ([[fill(0x11), 'account-1', 'fee-2026-12', at + 5], [fill(0x11), 'account-1', 'fee-2026-12', null], [fill(0x11), 'account-1', 'fee-2026-12', at + 6], [fill(0x11), 'account-1', 'Käse', null], [fill(0x12), 'account-1', 'fee-2026-12', at + 5],
      // The same bill, asked for by somebody else
      [fill(0x11), 'account-2', 'fee-2026-12', at + 5], [fill(0x11), ada.id, 'fee-2026-12', at + 5]] as const)
      .map(([log, person, name, ends]) => ({ log: hex(log), person: JSON.stringify(typeof person === 'string' ? person : { hex: hex(person) }), name, ends, id: requestId(log, person, name, ends) })),
    marks: ([[ada.id, { id: 'fee-2026-12', ends: at + 5 }], [ada.id, { id: 'fee-2026-12', ends: null }], [ada.id, { id: 'fee-2026-12', ends: at + 6 }], [ben.id, { id: 'fee-2026-12', ends: at + 5 }], ['account-1', { id: 'fee-2026-12', ends: at + 5 }]] as const)
      .map(([person, request]) => ({ log: hex(fill(0x11)), domain: 'app', person: JSON.stringify(typeof person === 'string' ? person : { hex: hex(person) }), ...request, mark: hex(requestMark(person, { log: fill(0x11), domain: 'app' }, request)) })),
    // Rows of another log: by who takes them, whose they are, and where they stand
    rows: ([
      [['topic', 'payments'], 0x12, 'ledger', ['topic', 'transfers', 'out', 'acct:ann'], fill(0x31)], [['topic', 'refunds'], 0x12, 'ledger', ['topic', 'transfers', 'out', 'acct:ann'], fill(0x31)],
      [['topic', 'payments'], 0x13, 'ledger', ['topic', 'transfers', 'out', 'acct:ann'], fill(0x31)], [['topic', 'payments'], 0x12, 'notes', ['topic', 'transfers', 'out', 'acct:ann'], fill(0x31)],
      [['topic', 'payments'], 0x12, 'ledger', ['topic', 'transfers', 'out', 'acct:ben'], fill(0x31)], [['topic', 'payments'], 0x12, 'ledger', ['topic', 'transfers', 'out', 'acct:ann'], fill(0x32)],
      [['topic', 'payments'], 0x12, 'ledger', ['topic', 'transfers', 'out', 'acct:ann'], '7'], [['topic', 'payments'], 0x12, 'ledger', ['topic', 'transfers', 'out', 'acct:ann'], 7],
      [['topic', 'escrow', 'account', fill(0x41)], 0x12, 'ledger', ['topic', 'Käse', -3], 'Käse'],
    ] as const).map(([taker, log, domain, map, key]) => ({ taker: json(taker), log: hex(fill(log)), domain, map: json(map), key: json(key), mark: hex(onceMark(taker, { log: fill(log), domain, map, key })) })),
    dates: [[at - 1, 'operation:over'], [at, null], [at + MAX_REQUEST_MS, null], [at + MAX_REQUEST_MS + 1, 'operation:too_far'], [null, null]].map(([ends, refused]) => ({ at, ends, refused })),
    parts: ([
      ['no end', ['request', 'r'], { id: 'r' }], ['an end', ['request', 'r', 5], { id: 'r', ends: 5 }], ['for good', ['request', 'r', null], { id: 'r', ends: null }],
      ['a fourth value', ['request', 'r', 5, 1], null], ['without an id', ['request'], null], ['an empty id', ['request', ''], null], ['an id of 129 characters', ['request', 'r'.repeat(129)], null],
      ['an end that is text', ['request', 'r', '5'], null], ['an end before 1970', ['request', 'r', -1], null], ['half a ms', ['request', 'r', 0.5], null],
    ] as const).map(([name, part, reads]) => ({ name, json: json([part]), cbor: hex(encodeKernelCbor([part])), reads })),
  },
  commands: ([
    ['one command', { id: 'r-1' }, [['notes', 'add', { text: 'Käse' }]], ada, [0]], ['by somebody else', { id: 'r-1' }, [['notes', 'add', { text: 'Käse' }]], ben, [0]],
    ['something else under the same name', { id: 'r-1' }, [['notes', 'add', { text: 'Brot' }]], ada, [0]], ['an end', { id: 'r-1', ends: at + 5 }, [['notes', 'add', { text: 'Käse' }]], ada, [0]],
    ['for good', { id: 'r-1', ends: null }, [['notes', 'add', { text: 'Käse' }]], ada, [0]],
    ['the second of two', { id: 'r-1' }, [['notes', 'add', null], ['notes', 'add', null]], ada, [1]], ['what the first of two sends on', { id: 'r-1' }, [['notes', 'add', null], ['notes', 'add', null]], ada, [0, 2]],
  ] as const).map(([name, request, commands, author, place]) => {
    const head = headOf({ domain: 'app', by: author.id })
    return { name, log: hex(head.log), domain: head.domain, by: hex(head.by), request, commands: JSON.stringify(commands), place, id: commandId(commandsBase(head, request, commands), place) }
  }),
  effects: ([[e1, 0, 'send'], [e1, 1, 'send'], [e1, 0, 'send/1'], [e2, 0, 'send']] as const).map(([entry, command, slot]) => ({ entry: hex(entry), command, slot, id: hex(effectId(entry, command, slot)) })),
  votes: { histories: [{ entries: [], digest: hex(HISTORY_START) }, { entries: [hex(e1)], digest: hex(then) }, { entries: [e1, e2].map(hex), digest: hex(historyAfter(then, e2)) }], closedThrough: [0, at].map(ms => ({ ms, digest: hex(historyClosed(ms)) })),
    settlements: [{ votes: firstVotes, says: { number: 0, places: [] } }, { votes: firstVotes, says: settles }].map(({ votes, says }) => ({ votes: votes.map(hex), number: says.number, places: says.places.map(p => [p.topic, hex(p.after), hex(p.answer)]), digest: hex(settlementDigest(votes, says)) })), sayNothing: refused, roots,
    closings: [[], inClosing.slice(0, 1), inClosing].map(copies => ({ ...span, copies: copies.map(hex), digest: hex(closingDigest(span, copies)), paths: copies.map((_, i) => copyPath(copies, i).map(hex)) })) },
}, null, 1) + '\n')
