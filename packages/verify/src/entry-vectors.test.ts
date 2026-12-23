import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { blake3 } from '@noble/hashes/blake3.js'
import { bytesToHex as hex, hexToBytes, utf8 } from '@chronolog/canonical'
import { decryptEpochPayload, mldsa65PublicKeyFromSeedSync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { authorId, closingDigest, closingHolds, decodeEntry, decodeKernelCbor, decodeRun, decodeSentEntry, encodeEntry, encodeKernelCbor, encodeRun, encodeSentEntry, entryCopy, entryId, entryRoot, entrySalt, HISTORY_START, historyAfter, onceMark, onceRefusal, programEntryId, readContents, readRequest, readVote, sealHolds, showPart, stoodFor, voteParts, type EntryHead, type EntryPart } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'

/**
 * The published vectors, computed here a second time from the text of docs/ENTRY_FORMAT.md alone,
 * with a library's BLAKE3 and none of `entry.ts`'s own hashing.
 */
describe('vectors/entry-v2.json', () => {
  const file = JSON.parse(readFileSync(new URL('../../kernel/vectors/entry-v2.json', import.meta.url), 'utf8')) as Vectors
  const keyed = (use: string, ...bytes: Uint8Array[]) => blake3(Uint8Array.from(bytes.flatMap(b => [...b])), { key: blake3(utf8(`chronolog/entry/v2/${use}`)) })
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
      const copy = c.sealing === null ? id : keyed('sent', id, blake3(encodeKernelCbor([hexToBytes(c.sealing.group), c.sealing.epoch, hexToBytes(c.sealing.nonce), blake3(hexToBytes(c.sealing.ciphertext))])))
      expect(hex(copy)).toBe(c.copy)
      expect(verifyMLDSA65Sync(keyOf(v.author), signed('chronolog/entries/v2', u32(1), copy), hexToBytes(c.signatures[0]!))).toBe(true)
      for (const [i, name] of v.along.entries()) expect(verifyMLDSA65Sync(keyOf(name), signed('chronolog/entry-with/v2', id), hexToBytes(c.signatures[i + 1]!))).toBe(true)
      expect(c.signatures.length).toBe(1 + v.along.length)
      if (c.sealing === null) continue
      // What a member finds inside, sealed for this entry's id and no other
      const payload = { epoch: BigInt(c.sealing.epoch), nonce: hexToBytes(c.sealing.nonce), ciphertext: hexToBytes(c.sealing.ciphertext) }
      const contents = await decryptEpochPayload(hexToBytes(c.sealing.key), payload, id)
      await expect(decryptEpochPayload(hexToBytes(c.sealing.key), payload, new Uint8Array(32).fill(9))).rejects.toThrow()
      expect(hex(contents)).toBe(c.sealing.contents)
      const sent = decodeSentEntry(hexToBytes(c.bytes)), read = readContents(sent, contents)
      expect(read !== null).toBe(c.good)
      if (read !== null) expect(read.parts.map(p => hex(encodeKernelCbor(p)))).toEqual(v.parts.map(p => p.cbor))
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
      expect(hex(authorId('ml-dsa-65', keyOf(s.name)))).toBe(s.id)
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
      const places = readVote({ at: 0 }, parts)!.places
      // The rows as text sort as they do: ASCII names, digests of one length, dates of as many figures
      const rows = places.map(p => `${p.topic} ${hex(p.after)} ${p.from}`)
      expect(rows.length).toBe(4)
      expect(rows).toEqual([...new Set(rows)].sort())
      expect(voteParts({ places: [...places].reverse() }).map(p => hex(encodeKernelCbor(p)))).toEqual(parts.slice(2).map(p => hex(encodeKernelCbor(p))))
    }
    expect(file.votes.sayNothing.length).toBe(34)
    for (const r of file.votes.sayNothing) {
      expect(hex(encodeKernelCbor(read(r.json))), r.name).toBe(r.cbor)
      expect(readVote({ at: 1_766_500_000_000 }, read(r.json) as EntryPart[]), r.name).toBeNull()
    }
  })

  it('closings, and that one copy is in without the others', () => {
    expect(file.votes.closings.map(c => c.copies.length)).toEqual([0, 1, 5])
    for (const c of file.votes.closings) {
      const copies = c.copies.map(hexToBytes), count = copies.length
      const digest = keyed('closing', blake3(encodeKernelCbor([c.throughMs, count])), count === 0 ? new Uint8Array(32) : tree(copies))
      expect(hex(digest)).toBe(c.digest)
      expect(hex(closingDigest(c.throughMs, copies))).toBe(c.digest)
      for (const [index, copy] of copies.entries()) {
        const place = { count, index, path: c.paths[index]!.map(hexToBytes) }
        expect(closingHolds(digest, c.throughMs, copy, place)).toBe(true)
        expect(closingHolds(digest, c.throughMs + 1, copy, place)).toBe(false)
        expect(closingHolds(digest, c.throughMs, new Uint8Array(32), place)).toBe(false)
        expect(closingHolds(digest, c.throughMs, copy, { ...place, count: count + 1 })).toBe(false)
        if (count > 1) expect(closingHolds(digest, c.throughMs, copy, { ...place, index: (index + 1) % count })).toBe(false)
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
      [null, 0, 'propose', file.votes.closings[2]!.digest.slice(0, 2)], ['account/ada', 0, 'precommit', null],
      ['account/ada', 1, 'propose', '82'], ['account/ada', 1, 'prevote', '82'], ['account/ada', 1, 'precommit', '82']])
    expect(said[5]).toEqual({ list: [], also: [], closed: null, root: null, seen: [new Uint8Array(32).fill(0x96)], places: [], agreements: [] })
    // A root at a cut, and two early ones: they close nothing
    expect([1, 6, 7].map(i => said[i]!.root).map(r => [r!.through, r!.authority, hex(r!.root).slice(0, 2)])).toEqual([[1_766_499_999_995, 1_766_499_999_993, '93'], [null, 1_766_499_999_993, '97'], [null, null, '98']])
    expect([said[6]!.closed, said[7]!.closed]).toEqual([null, null])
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

  it('requests that count once', () => {
    const { marks, dates, parts } = file.requests
    for (const m of marks) {
      const person = read(m.person) as string | Uint8Array
      expect(hex(keyed('once', blake3(encodeKernelCbor([person, m.id, m.ends])), new Uint8Array(32)))).toBe(m.mark)
      expect(hex(onceMark(person, m))).toBe(m.mark)
    }
    expect(new Set(marks.map(m => m.mark)).size).toBe(5)
    const day = 24 * 60 * 60_000
    for (const { at, ends, refused } of dates) {
      expect(ends === null ? null : ends < at ? 'operation:over' : ends - at > 32 * day ? 'operation:too_far' : null).toBe(refused)
      expect(onceRefusal({ id: 'r', ends }, at)).toBe(refused)
    }
    expect(dates.map(d => d.refused)).toEqual(['operation:over', null, null, 'operation:too_far', null])
    // Without an end nothing is ever refused, and nothing remembered
    expect(onceRefusal({ id: 'r' }, 5)).toBeNull()
    expect(parts.map(p => p.reads === null)).toEqual([...Array<boolean>(6).fill(false), ...Array<boolean>(11).fill(true)])
    for (const p of parts) {
      expect(hex(encodeKernelCbor(read(p.json))), p.name).toBe(p.cbor)
      expect(readRequest(read(p.json) as EntryPart[], p.private), p.name).toEqual(p.reads)
    }
  })

  it('entries that are none', () => {
    expect(file.refused.length).toBe(8)
    for (const r of file.refused) expect(() => decodeEntry(hexToBytes(r.bytes)), r.name).toThrow(r.code ?? undefined)
  })

  it('an entry that a program vouches for', () => {
    const v = file.program, headCbor = hexToBytes(v.head)
    expect(hex(keyed('id/program', blake3(headCbor), blake3(encodeKernelCbor(['do/0', hexToBytes(v.payload)]))))).toBe(v.id)
  })

  it('the module makes the same, from the same values', () => {
    for (const v of [...file.entries, ...file.chain]) {
      const list = v.parts.map(p => partOf(p.json)), h = headOf(v.values)
      expect(list.map(p => hex(encodeKernelCbor(p)))).toEqual(v.parts.map(p => p.cbor))
      expect(list.map((_, i) => hex(entrySalt(hexToBytes(v.seed), i)))).toEqual(v.parts.map(p => p.salt))
      const root = entryRoot(hexToBytes(v.seed), list), id = entryId(h, root)
      expect([hex(root), hex(id)]).toEqual([v.root, v.id])
      for (const c of v.copies) expect(hex(entryCopy(id, c.sealing === null ? null : { group: hexToBytes(c.sealing.group), epoch: c.sealing.epoch, nonce: hexToBytes(c.sealing.nonce), ciphertext: hexToBytes(c.sealing.ciphertext) }))).toBe(c.copy)
      for (const s of v.shown) {
        const { place, way } = showPart(hexToBytes(v.seed), list, s.part)
        expect([place, way.map(hex)]).toEqual([s.place, s.way])
      }
      for (const c of v.copies) if (c.sealing === null) expect(hex(encodeEntry(decodeEntry(hexToBytes(c.bytes))))).toBe(c.bytes)
        else expect(hex(encodeSentEntry(decodeSentEntry(hexToBytes(c.bytes))))).toBe(c.bytes)
    }
    expect(hex(programEntryId(headOf(file.program.values), hexToBytes(file.program.payload)))).toBe(file.program.id)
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
    readonly sealing: { readonly group: string; readonly epoch: number; readonly nonce: string; readonly ciphertext: string; readonly key: string; readonly contents: string } | null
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
    readonly marks: readonly { readonly person: string; readonly id: string; readonly ends: number | null; readonly mark: string }[]
    readonly dates: readonly { readonly at: number; readonly ends: number | null; readonly refused: string | null }[]
    readonly parts: readonly { readonly name: string; readonly private: boolean; readonly json: string; readonly cbor: string; readonly reads: { readonly id: string; readonly ends?: number | null; readonly key?: number } | null }[]
  }
  readonly votes: {
    readonly histories: readonly { readonly entries: readonly string[]; readonly digest: string }[]
    readonly sayNothing: readonly { readonly name: string; readonly json: string; readonly cbor: string }[]
    readonly closings: readonly { readonly throughMs: number; readonly copies: readonly string[]; readonly digest: string; readonly paths: readonly (readonly string[])[] }[]
  }
  readonly program: { readonly values: HeadValues; readonly head: string; readonly payload: string; readonly id: string }
}
