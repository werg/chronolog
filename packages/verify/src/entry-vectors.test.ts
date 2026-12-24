import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { blake3 } from '@noble/hashes/blake3.js'
import { principalIdSync, bytesToHex as hex, hexToBytes, utf8, NO_STEP, sameStep } from '@chronolog/canonical'
import { decryptEpochPayload, mldsa65PublicKeyFromSeedSync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { byStep, closingDigest, closingHolds, commandId, commandsBase, decodeEntry, decodeKernelCbor, decodeRun, decodeSentEntry, effectId, encodeEntry, encodeKernelCbor, encodeRun, encodeSentEntry, entryCopy, entryId, entryRoot, entrySalt, headBytes, HISTORY_START, historyAfter, onceMark, onceRefusal, readContents, readRequest, readVote, requestId, requestMark, sealHolds, shownPartRoot, showPart, stoodFor, voteParts, type EntryHead, type EntryPart, type RootAt, type VoteRoot, historyClosed, NEXT_CLOSING, settlementDigest } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'

type Step = string | number | Uint8Array

/**
 * The published vectors, computed here a second time from the text of docs/ENTRY_FORMAT.md alone,
 * with a library's BLAKE3 and none of `entry.ts`'s own hashing.
 */
describe('vectors/entry-v2.json', () => {
  const file = JSON.parse(readFileSync(new URL('../../kernel/vectors/entry-v2.json', import.meta.url), 'utf8')) as Vectors
  const keyed = (use: string, ...bytes: Uint8Array[]) => blake3(Uint8Array.from(bytes.flatMap(b => [...b])), { key: blake3(utf8(`chronolog/entry/v2/${use}`)) })
  /** The place of a map's key (docs/STATE_TREE.md §1): text 1, bytes 2, a whole number 3 in eight bytes. */
  const placeOf = (key: string | number | Uint8Array) => {
    const number = new Uint8Array(8)
    if (typeof key === 'number') new DataView(number.buffer).setBigInt64(0, BigInt(key), true)
    const [kind, bytes] = typeof key === 'string' ? [1, utf8(key)] as const : typeof key === 'number' ? [3, number] as const : [2, key] as const
    return blake3(Uint8Array.of(kind, ...bytes), { key: blake3(utf8('chronolog/state-tree/v1/key')) })
  }
  const u32 = (n: number) => Uint8Array.of(n & 255, n >> 8 & 255, n >> 16 & 255, n >>> 24)
  const signed = (text: string, ...bytes: Uint8Array[]) => Uint8Array.from([...utf8(text), ...bytes.flatMap(b => [...b])])
  const tree = (list: Uint8Array[]): Uint8Array => {
    if (list.length === 1) return list[0]!
    const k = 2 ** (Math.ceil(Math.log2(list.length)) - 1)
    return keyed('together', tree(list.slice(0, k)), tree(list.slice(k)))
  }
  const keyOf = (name: string) => mldsa65PublicKeyFromSeedSync(hexToBytes(file.signers.find(s => s.name === name)!.signingSeed))

  it.each([...file.entries, ...file.chain].map(e => [e.name, e] as const))('%s', async (_, v) => {
    const seed = hexToBytes(v.seed), size = Math.max(4, 2 ** Math.ceil(Math.log2(v.parts.length)))
    const leaves = Array.from({ length: size }, (_, i) => {
      const salt = keyed('salt', seed, u32(i), new Uint8Array(28))
      const part = v.parts[i]
      if (part !== undefined) expect(part.salt).toBe(hex(salt))
      return hex(part === undefined ? keyed('empty', salt, new Uint8Array(32)) : keyed('part', salt, blake3(hexToBytes(part.cbor))))
    }).sort()
    let level = leaves.map(hexToBytes)
    while (level.length > 1) level = level.flatMap((l, i) => i % 2 === 0 ? [keyed('inner', l, level[i + 1]!)] : [])
    expect(hex(level[0]!)).toBe(v.root)
    const id = keyed('id', blake3(hexToBytes(v.head)), level[0]!)
    expect(hex(id)).toBe(v.id)
    for (const c of v.copies) {
      const copy = c.sealing === null ? id : keyed('sent', id, blake3(encodeKernelCbor([hexToBytes(c.sealing.group), hexToBytes(c.sealing.epoch), hexToBytes(c.sealing.nonce), blake3(hexToBytes(c.sealing.ciphertext))])))
      expect(hex(copy)).toBe(c.copy)
      expect(verifyMLDSA65Sync(keyOf(v.author), signed('chronolog/entries/v2', u32(1), copy), hexToBytes(c.signatures[0]!))).toBe(true)
      for (const [i, name] of v.along.entries()) expect(verifyMLDSA65Sync(keyOf(name), signed('chronolog/entry-with/v2', id), hexToBytes(c.signatures[i + 1]!))).toBe(true)
      expect(c.signatures.length).toBe(1 + v.along.length)
      if (c.sealing === null) continue
      // What a member finds inside, sealed for this entry's id and no other
      const payload = { nonce: hexToBytes(c.sealing.nonce), ciphertext: hexToBytes(c.sealing.ciphertext) }
      const contents = await decryptEpochPayload(hexToBytes(c.sealing.key), payload, id)
      await expect(decryptEpochPayload(hexToBytes(c.sealing.key), payload, new Uint8Array(32).fill(9))).rejects.toThrow()
      expect(hex(contents)).toBe(c.sealing.contents)
      const sent = decodeSentEntry(hexToBytes(c.bytes)), read = readContents(sent, contents)
      expect(read !== null).toBe(c.good)
      if (read === null) continue
      expect(read.parts.map(p => hex(encodeKernelCbor(p)))).toEqual(v.parts.map(p => p.cbor))
      // The keys of all who signed inside, by their bytes
      const inside = v.parts.flatMap(({ cbor }) => {
        const [name, ids, , word] = decodeKernelCbor(hexToBytes(cbor)) as [string, unknown[], unknown, [unknown, unknown, [string, ...[[unknown, unknown, unknown, Uint8Array]][]]] | null]
        return name === 'with' || name === 'signers' ? ids as Uint8Array[] : name === 'entry' ? [ids[3] as Uint8Array] : name.startsWith('shown/') ? (word?.[2] ?? []).slice(1).map(vote => (vote as [[unknown, unknown, unknown, Uint8Array]])[0][3]) : []
      }).map(hex)
      expect(read.keys.map(([scheme, key]) => [scheme, hex(key)])).toEqual(file.signers.filter(s => inside.includes(s.id)).map(s => ['ml-dsa-65', hex(keyOf(s.name))]).sort((a, b) => a[1]! < b[1]! ? -1 : 1))
    }
    for (const s of v.shown) {
      let digest = leaves[leaves.indexOf(hex(keyed('part', hexToBytes(v.parts[s.part]!.salt), blake3(hexToBytes(v.parts[s.part]!.cbor)))))]!
      for (const [up, beside] of s.way.entries()) digest = hex(Math.floor(s.place / 2 ** up) % 2 === 1 ? keyed('inner', hexToBytes(beside), hexToBytes(digest)) : keyed('inner', hexToBytes(digest), hexToBytes(beside)))
      expect(digest).toBe(v.root)
    }
  })

  it('the ids of those who sign', () => {
    for (const s of file.signers) {
      const text = signed('chronolog/principal/v2', encodeKernelCbor(['ml-dsa-65', keyOf(s.name)]))
      expect(createHash('sha256').update(text).digest('hex')).toBe(s.id)
      expect(hex(principalIdSync(keyOf(s.name)))).toBe(s.id)
    }
    for (const v of file.entries) expect(v.values.by).toBe(file.signers.find(s => s.name === v.author)!.id)
  })

  it('signed together', () => {
    const t = file.together, copies = t.copies.map(hexToBytes)
    expect(hex(tree(copies))).toBe(t.root)
    expect(verifyMLDSA65Sync(keyOf(t.author), signed('chronolog/entries/v2', u32(copies.length), tree(copies)), hexToBytes(t.signature))).toBe(true)
    for (const [index, copy] of copies.entries()) {
      const together = { count: copies.length, index, path: t.paths[index]!.map(hexToBytes) }
      expect(sealHolds({ signatures: [hexToBytes(t.signature)], together }, { id: copy, copy }, keyOf(t.author))).toBe(true)
    }
  })

  it('places in topics\' histories', () => {
    for (const h of file.votes.histories) {
      expect(hex(h.entries.map(hexToBytes).reduce((after, e) => keyed('place', after, e), new Uint8Array(32)))).toBe(h.digest)
      expect(hex(h.entries.map(hexToBytes).reduce(historyAfter, HISTORY_START))).toBe(h.digest)
    }
    const votes = file.entries.map(e => e.parts.map(p => partOf(p.json))).filter(parts => parts.some(p => p[0] === 'place/0'))
    expect(votes.length).toBe(2)
    for (const parts of votes) {
      const places = readVote({ domain: 'votes/ledger', at: 0 }, parts)!.places
      // The rows as text sort as they do: ASCII names, digests of one length, dates of as many figures
      const rows = places.map(p => `${p.topic} ${hex(p.after)} ${p.from}`)
      expect(rows.length).toBe(4)
      expect(rows).toEqual([...new Set(rows)].sort())
      expect(voteParts({ places: [...places].reverse() }).map(p => hex(encodeKernelCbor(p)))).toEqual(parts.slice(2).map(p => hex(encodeKernelCbor(p))))
    }
    // Several parties settle the steps of their log, without first words
    const [one, two] = file.entries.filter(e => e.values.domain === 'votes/authority').map(e => e.parts.map(p => partOf(p.json))) as [EntryPart[], EntryPart[]]
    const domain = 'votes/authority', first = readVote({ domain, at: 0 }, one)!, second = readVote({ domain, at: 0 }, two)!, zeros = '00'.repeat(32), hash = '9b'.repeat(32)
    expect(first.under).toEqual(NO_STEP)
    expect(first.agreements.map(a => [a.topic, hex(a.after), a.from, a.try, a.step, a.answer === null ? null : hex(a.answer)])).toEqual([
      ['steps', zeros, 0, 0, 'prevote', null], ['steps', zeros, 0, 1, 'propose', hash], ['steps', zeros, 0, 1, 'prevote', hash], ['steps', zeros, 0, 1, 'precommit', hash]])
    expect(first.agreements[1]).toMatchObject({ backed: null, votes: [], span: null })
    expect(second.under).toEqual({ number: 1, hash })
    expect(second.agreements).toMatchObject([{ after: hexToBytes(hash), from: 0, answer: new Uint8Array(32).fill(0x9c) }])
    for (const [said, parts] of [[first, one], [second, two]] as const) expect(voteParts(said).map(p => hex(encodeKernelCbor(p)))).toEqual(parts.slice(2).map(p => hex(encodeKernelCbor(p))))
    for (const r of file.votes.sayNothing) {
      expect(hex(encodeKernelCbor(read(r.json))), r.name).toBe(r.cbor)
      expect(readVote({ domain: r.domain, at: 1_766_500_000_000 }, read(r.json) as EntryPart[]), r.name).toBeNull()
    }
  })

  it('a root shown without the rest of its vote, and only with the step it stands under', () => {
    expect(file.votes.roots.map(r => r.holds)).toEqual([true, true, false, false])
    for (const r of file.votes.roots) {
      const rootOf = (name: string) => {
        const p = r.parts.find(p => p.name === name)
        if (p === undefined) return null
        const leaf = keyed('part', hexToBytes(p.salt), blake3(encodeKernelCbor(read(p.json))))
        const by = p.way.map(hexToBytes).reduce((digest, beside, up) => Math.floor(p.place / 2 ** up) % 2 === 1 ? keyed('inner', beside, digest) : keyed('inner', digest, beside), leaf)
        expect(hex(shownPartRoot({ part: partOf(p.json), salt: hexToBytes(p.salt), place: p.place, way: p.way.map(hexToBytes) }, name)!)).toBe(hex(by))
        return by
      }
      const root = rootOf('root')!, under = rootOf('under'), id = keyed('id', blake3(headBytes(headOf(r.values))), root)
      // The root and its signature always fit. What it stands under has to be in the same vote
      expect(hex(id)).toBe(r.id)
      expect(verifyMLDSA65Sync(keyOf(r.author), signed('chronolog/entries/v2', u32(1), id), hexToBytes(r.signature))).toBe(true)
      expect(under !== null && hex(under) === hex(root), r.name).toBe(r.holds)
    }
    const stepOf = (n: number) => partOf(file.votes.roots[n]!.parts.find(p => p.name === 'under')!.json)
    expect([0, 1].map(stepOf)).toEqual([['under', 2, new Uint8Array(32).fill(0x9a)], ['under', null]])
  })

  it('settlements, and topics closed through a time', () => {
    for (const { ms, digest } of file.votes.closedThrough) {
      expect(hex(keyed('place', new Uint8Array(32), blake3(encodeKernelCbor(['closed', ms]))))).toBe(digest)
      expect(hex(historyClosed(ms))).toBe(digest)
    }
    expect(file.votes.settlements.map(s => s.places.length)).toEqual([0, 2])
    for (const s of file.votes.settlements) {
      const votes = s.votes.map(hexToBytes), places = s.places.map(([topic, after, answer]) => [topic, hexToBytes(after), hexToBytes(answer)] as const)
      expect(hex(keyed('settled', blake3(encodeKernelCbor(votes)), blake3(encodeKernelCbor([s.number, places]))))).toBe(s.digest)
      expect(hex(settlementDigest(votes, { number: s.number, places: places.map(([topic, after, answer]) => ({ topic, after, answer })) }))).toBe(s.digest)
    }
  })

  it('closings, and that one copy is in without the others', () => {
    expect(file.votes.closings.map(c => c.copies.length)).toEqual([0, 1, 5])
    for (const c of file.votes.closings) {
      const copies = c.copies.map(hexToBytes), count = copies.length
      const digest = keyed('closing', blake3(encodeKernelCbor([c.afterMs, c.throughMs, count])), count === 0 ? new Uint8Array(32) : tree(copies))
      expect(hex(digest)).toBe(c.digest)
      expect(hex(closingDigest(c, copies))).toBe(c.digest)
      for (const [index, copy] of copies.entries()) {
        const place = { count, index, path: c.paths[index]!.map(hexToBytes) }
        expect(closingHolds(digest, c, copy, place)).toBe(true)
        expect(closingHolds(digest, { ...c, throughMs: c.throughMs + 1 }, copy, place)).toBe(false)
        expect(closingHolds(digest, { ...c, afterMs: c.afterMs - 1 }, copy, place)).toBe(false)
        expect(closingHolds(digest, c, new Uint8Array(32), place)).toBe(false)
        expect(closingHolds(digest, c, copy, { ...place, count: count + 1 })).toBe(false)
        if (count > 1) expect(closingHolds(digest, c, copy, { ...place, index: (index + 1) % count })).toBe(false)
      }
    }
  })

  it('a chain of votes: a malformed one keeps its place and says nothing', () => {
    const votes = file.chain.map(v => ({ ...v, entry: decodeEntry(hexToBytes(v.copies[0]!.bytes)) }))
    expect(votes.map(v => { const after = v.entry.parts[1]![1] as Uint8Array | null; return after === null ? null : hex(after) })).toEqual([null, ...file.chain.slice(0, -1).map(v => v.id)])
    const said = votes.map(v => readVote(v.entry.head, v.entry.parts))
    expect(said.map(v => v !== null)).toEqual(file.chain.map(v => v.says))
    // Whoever shows no date comes first, then by date, then by copy
    expect(said[0]!.list.map(l => [hex(l.copy).slice(0, 2), l.at])).toEqual([['83', null], ['81', 1_766_499_999_991], ['82', 1_766_499_999_991]])
    expect(said[0]!.closed).toBeNull()
    expect(said[1]!.closed).toBe(votes[1]!.entry.head.at)
    expect(said[1]!.also.map(id => hex(id).slice(0, 2))).toEqual(['91', '92'])
    expect(said[1]!.seen.map(id => hex(id).slice(0, 2))).toEqual(['94', '95'])
    expect(said[1]!.agreements.map(a => [a.topic, a.try, a.step, a.answer === null ? null : hex(a.answer).slice(0, 2)])).toEqual([
      [null, 0, 'propose', file.votes.closings[2]!.digest.slice(0, 2)], [null, 0, 'precommit', null],
      ...['propose', 'prevote', 'precommit'].map(step => [null, 1, step, file.votes.settlements[1]!.digest.slice(0, 2)])])
    // The second settlement, after the first: one entry comes, and one topic closes with nothing
    const settled = said[1]!.agreements[2]!
    expect(hex(settled.after)).toBe(file.votes.settlements[0]!.digest)
    expect(settled).toMatchObject({ span: null, settles: { number: 1, places: [{ topic: 'account/ada', answer: hexToBytes('82'.repeat(32)) }, { topic: 'account/ben', answer: NEXT_CLOSING }] } })
    expect(said[5]).toEqual({ under: NO_STEP, list: [], also: [], closed: null, root: null, seen: [new Uint8Array(32).fill(0x96)], came: null, places: [], agreements: [] })
    const at = 1_766_500_000_000, span = { afterMs: at - 1_001, throughMs: at - 5 }
    expect(said.at(-1)!.came).toEqual({ from: at - 1_000, group: 3, span, digest: closingDigest(span, [0x81, 0x82].map(n => new Uint8Array(32).fill(n))) })
    // A root at a cut, and two early ones: they close nothing
    expect([1, 6, 11].map(i => said[i]!.root).map(r => [r!.through, r!.authority, hex(r!.root).slice(0, 2)])).toEqual([[1_766_499_999_995, 1_766_499_999_993, '93'], [null, 1_766_499_999_993, '97'], [null, null, '98']])
    // One names what its signer made of that state besides
    expect([1, 12].map(i => said[i]!.root as VoteRoot & RootAt).map(r => r.picture)).toEqual([undefined, new Uint8Array(32).fill(0x9b)])
    expect([said[6]!.closed, said[11]!.closed]).toEqual([null, null])
    // The step stands once in the vote and goes for each of its questions: on the same place another word is no lie under another step
    const step = { number: 2, hash: '9a'.repeat(32) }, other = { number: 2, hash: '9d'.repeat(32) }, first = { number: 1, hash: '9e'.repeat(32) }
    expect(said.map(v => v?.under ?? NO_STEP)).toEqual([...Array.from({ length: 7 }, () => NO_STEP), step, step, other, first, NO_STEP, NO_STEP, NO_STEP])
    expect(said[7]!.places).toEqual([{ ...said[1]!.places[0], under: step, entry: new Uint8Array(32).fill(0x81) }])
    expect(said[1]!.places[0]!.entry).not.toEqual(said[7]!.places[0]!.entry)
    // Whom the step names, they agree on where everything goes on, and nobody names a first word there
    expect(said[8]!.agreements).toEqual([{ under: step, topic: null, after: hexToBytes(step.hash), from: 0, try: 0, step: 'propose', answer: said[1]!.agreements[0]!.answer, backed: null, votes: [], span: { afterMs: 1_766_499_400_000, throughMs: 1_766_499_999_995 } }])
    expect([said[8]!, said[1]!].map(v => byStep(v.agreements[0]!))).toEqual([true, false])
    // Neither the same number nor a lower one makes it the same step or a wrong one
    expect([said[9]!, said[10]!].map(v => v.places)).toEqual([[{ ...said[1]!.places[0], under: other }], [{ ...said[7]!.places[0], under: first }]])
    expect([[step, { ...step }], [step, other], [step, first], [step, NO_STEP]].map(([a, b]) => sameStep(a!, b!))).toEqual([true, false, false, false])
    expect(() => voteParts({ places: [...said[1]!.places, ...said[7]!.places] })).toThrow('VOTE_STEP')
    expect(() => voteParts({ under: { ...step, hash: '00'.repeat(32) }, places: said[7]!.places })).toThrow('VOTE_STEP')
    expect(said[2]!.closed!).toBeLessThan(said[1]!.closed!)
    for (const [i, v] of votes.entries()) if (said[i] !== null) expect(voteParts(said[i]!).map(p => hex(encodeKernelCbor(p)))).toEqual(v.entry.parts.slice(2).map(p => hex(encodeKernelCbor(p))))
  })

  it('a signed entry stands for the author\'s own entries before it', () => {
    expect(file.standsFor.map(s => s.fiveCounts)).toEqual([true, false, true, false])
    for (const s of file.standsFor) {
      const votes = [s.five, s.six].map((v, i) => {
        const entry = decodeEntry(hexToBytes(v.bytes)), id = entryId(entry.head, entryRoot(entry.seed, entry.parts)), by = i === 0 ? 'ada' : s.author
        expect(hex(id)).toBe(v.id)
        const holds = sealHolds(entry.seal, { id, copy: id }, keyOf(by))
        expect(holds).toBe(i === 1)
        return { id, head: entry.head, parts: entry.parts, signed: holds }
      })
      const both = s.fiveCounts ? [s.five.id, s.six.id].sort() : [s.six.id]
      expect([...stoodFor(votes)].sort(), s.name).toEqual(both)
      expect([...stoodFor([...votes].reverse())].sort(), s.name).toEqual(both)
      expect([...stoodFor(votes.slice(0, 1))]).toEqual([])
      expect([...stoodFor(votes.map(v => ({ ...v, signed: false })))]).toEqual([])
      if (s.run === undefined) {
        expect(() => decodeRun(encodeRun([{ ...decodeEntry(hexToBytes(s.five.bytes)), seal: null }, decodeEntry(hexToBytes(s.six.bytes))]))).toThrow('ENTRY_BYTES')
        continue
      }
      const run = decodeRun(hexToBytes(s.run))
      expect(hex(encodeRun(run))).toBe(s.run)
      expect(run.map(e => e.seal === null)).toEqual([true, false])
      expect(() => decodeRun(encodeRun([run[1]!, run[0]!]))).toThrow('ENTRY_BYTES')
      // On its own an entry without a seal is none
      expect(() => decodeEntry(encodeRun(run.slice(0, 1)))).toThrow()
      expect(() => decodeEntry(encodeKernelCbor((decodeKernelCbor(hexToBytes(s.run!)) as unknown[])[0]))).toThrow('ENTRY_BYTES')
    }
  })

  it('what programs know a command by', () => {
    for (const v of file.commands) {
      const commands = JSON.parse(v.commands) as [string, string, unknown][], ends = 'ends' in v.request ? [v.request.ends] : []
      const base = keyed('command', blake3(encodeKernelCbor([hexToBytes(v.log), v.domain, hexToBytes(v.by), v.request.id, ...ends])), blake3(encodeKernelCbor(commands)))
      expect(hex(keyed('command', base, blake3(encodeKernelCbor(v.place)))), v.name).toBe(v.id)
      expect(commandId(commandsBase({ log: hexToBytes(v.log), domain: v.domain, by: hexToBytes(v.by) }, v.request, commands), v.place), v.name).toBe(v.id)
    }
    expect(new Set(file.commands.map(v => v.id)).size).toBe(7)
  })

  it('requests that count once', () => {
    const { named, marks, rows, dates, parts } = file.requests
    for (const n of named) {
      const who = read(n.person) as string | Uint8Array
      expect(hex(keyed('request', blake3(encodeKernelCbor([hexToBytes(n.log), who, n.name, n.ends])), new Uint8Array(32)))).toBe(n.id)
      expect(requestId(hexToBytes(n.log), who, n.name, n.ends)).toBe(n.id)
    }
    expect(new Set(named.map(n => n.id)).size).toBe(7)
    for (const m of marks) {
      const person = read(m.person) as string | Uint8Array
      expect(hex(keyed('once', blake3(encodeKernelCbor([person, [hexToBytes(m.log), m.domain], ['request', m.ends]])), placeOf(m.id)))).toBe(m.mark)
      expect(hex(requestMark(person, { log: hexToBytes(m.log), domain: m.domain }, m))).toBe(m.mark)
    }
    for (const r of rows) {
      const taker = read(r.taker) as Step[], map = read(r.map) as Step[], key = read(r.key) as Step
      expect(hex(keyed('once', blake3(encodeKernelCbor([taker, [hexToBytes(r.log), r.domain], map])), placeOf(key)))).toBe(r.mark)
      expect(hex(onceMark(taker, { log: hexToBytes(r.log), domain: r.domain, map, key }))).toBe(r.mark)
    }
    expect(new Set([...marks, ...rows].map(m => m.mark)).size).toBe(5 + 9)
    const day = 24 * 60 * 60_000
    for (const { at, ends, refused } of dates) {
      expect(ends === null ? null : ends < at ? 'operation:over' : ends - at > 32 * day ? 'operation:too_far' : null).toBe(refused)
      expect(onceRefusal({ id: 'r', ends }, at)).toBe(refused)
    }
    expect(dates.map(d => d.refused)).toEqual(['operation:over', null, null, 'operation:too_far', null])
    // Without an end nothing is ever refused, and nothing remembered
    expect(onceRefusal({ id: 'r' }, 5)).toBeNull()
    expect(parts.map(p => p.reads === null)).toEqual([...Array<boolean>(3).fill(false), ...Array<boolean>(7).fill(true)])
    for (const p of parts) {
      expect(hex(encodeKernelCbor(read(p.json))), p.name).toBe(p.cbor)
      expect(readRequest(read(p.json) as EntryPart[]), p.name).toEqual(p.reads)
    }
  })

  it('ids of effects', () => {
    for (const e of file.effects) {
      expect(hex(keyed('effect', hexToBytes(e.entry), blake3(encodeKernelCbor([e.command, e.slot]))))).toBe(e.id)
      expect(hex(effectId(hexToBytes(e.entry), e.command, e.slot))).toBe(e.id)
    }
    expect(new Set(file.effects.map(e => e.id)).size).toBe(4)
  })

  it('entries that are none', () => {
    expect(file.refused.length).toBe(8)
    for (const r of file.refused) expect(() => decodeEntry(hexToBytes(r.bytes)), r.name).toThrow(r.code ?? undefined)
  })

  it('the module makes the same, from the same values', () => {
    for (const v of [...file.entries, ...file.chain]) {
      const list = v.parts.map(p => partOf(p.json)), h = headOf(v.values)
      expect(list.map(p => hex(encodeKernelCbor(p)))).toEqual(v.parts.map(p => p.cbor))
      expect(list.map((_, i) => hex(entrySalt(hexToBytes(v.seed), i)))).toEqual(v.parts.map(p => p.salt))
      const root = entryRoot(hexToBytes(v.seed), list), id = entryId(h, root)
      expect([hex(root), hex(id)]).toEqual([v.root, v.id])
      for (const c of v.copies) expect(hex(entryCopy(id, c.sealing === null ? null : { group: hexToBytes(c.sealing.group), epoch: hexToBytes(c.sealing.epoch), nonce: hexToBytes(c.sealing.nonce), ciphertext: hexToBytes(c.sealing.ciphertext) }))).toBe(c.copy)
      for (const s of v.shown) {
        const { place, way } = showPart(hexToBytes(v.seed), list, s.part)
        expect([place, way.map(hex)]).toEqual([s.place, s.way])
      }
      for (const c of v.copies) if (c.sealing === null) expect(hex(encodeEntry(decodeEntry(hexToBytes(c.bytes))))).toBe(c.bytes)
        else expect(hex(encodeSentEntry(decodeSentEntry(hexToBytes(c.bytes))))).toBe(c.bytes)
    }
  })
})

interface HeadValues { readonly log: string; readonly domain: string; readonly recovery: number; readonly by: string; readonly at: number | null }
/** A part from its JSON, where bytes stand as `{ "hex": … }`. */
const read = (json: string): unknown => JSON.parse(json, (_, value: unknown) => typeof value === 'object' && value !== null && Object.keys(value).join() === 'hex' ? hexToBytes((value as { hex: string }).hex) : value)
const partOf = (json: string) => read(json) as EntryPart
const headOf = (v: HeadValues): EntryHead => ({ ...v, log: hexToBytes(v.log), by: hexToBytes(v.by) })
interface Bytes { readonly id: string; readonly bytes: string }
interface VectorEntry {
  readonly name: string; readonly author: string; readonly along: readonly string[]; readonly values: HeadValues; readonly head: string; readonly seed: string
  readonly parts: readonly { readonly json: string; readonly cbor: string; readonly salt: string }[]
  readonly root: string; readonly id: string
  readonly copies: readonly {
    readonly sealing: { readonly group: string; readonly epoch: string; readonly nonce: string; readonly ciphertext: string; readonly key: string; readonly contents: string } | null
    readonly good: boolean; readonly copy: string; readonly bytes: string; readonly signatures: readonly string[]
  }[]
  readonly shown: readonly { readonly part: number; readonly place: number; readonly way: readonly string[] }[]
}
interface Vectors {
  readonly signers: readonly { readonly name: string; readonly signingSeed: string; readonly id: string }[]
  readonly entries: readonly VectorEntry[]
  readonly together: { readonly author: string; readonly copies: readonly string[]; readonly root: string; readonly signature: string; readonly paths: readonly (readonly string[])[] }
  readonly refused: readonly { readonly name: string; readonly code: string | null; readonly bytes: string }[]
  readonly chain: readonly (VectorEntry & { readonly says: boolean })[]
  readonly standsFor: readonly { readonly name: string; readonly author: string; readonly five: Bytes; readonly six: Bytes; readonly fiveCounts: boolean; readonly run?: string }[]
  readonly requests: {
    readonly marks: readonly { readonly log: string; readonly domain: string; readonly person: string; readonly id: string; readonly ends: number | null; readonly mark: string }[]
    readonly rows: readonly { readonly taker: string; readonly log: string; readonly domain: string; readonly map: string; readonly key: string; readonly mark: string }[]
    readonly dates: readonly { readonly at: number; readonly ends: number | null; readonly refused: string | null }[]
    readonly parts: readonly { readonly name: string; readonly json: string; readonly cbor: string; readonly reads: { readonly id: string; readonly ends?: number | null } | null }[]
    readonly named: readonly { readonly log: string; readonly person: string; readonly name: string; readonly ends: number | null; readonly id: string }[]
  }
  readonly commands: readonly { readonly name: string; readonly log: string; readonly domain: string; readonly by: string; readonly request: { readonly id: string; readonly ends?: number | null }; readonly commands: string; readonly place: readonly number[]; readonly id: string }[]
  readonly effects: readonly { readonly entry: string; readonly command: number; readonly slot: string; readonly id: string }[]
  readonly votes: {
    readonly histories: readonly { readonly entries: readonly string[]; readonly digest: string }[]
    readonly closedThrough: readonly { readonly ms: number; readonly digest: string }[]
    readonly settlements: readonly { readonly votes: readonly string[]; readonly number: number; readonly places: readonly (readonly [string, string, string])[]; readonly digest: string }[]
    readonly sayNothing: readonly { readonly name: string; readonly domain: string; readonly json: string; readonly cbor: string }[]
    readonly roots: readonly {
      readonly name: string; readonly holds: boolean; readonly values: HeadValues; readonly author: string; readonly id: string; readonly signature: string
      readonly parts: readonly { readonly name: string; readonly json: string; readonly salt: string; readonly place: number; readonly way: readonly string[] }[]
    }[]
    readonly closings: readonly { readonly afterMs: number; readonly throughMs: number; readonly copies: readonly string[]; readonly digest: string; readonly paths: readonly (readonly string[])[] }[]
  }
}
