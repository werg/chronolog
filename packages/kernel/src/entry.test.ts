import { bytesToHex, hexToBytes, perfCounters, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/crypto'
import { describe, expect, it } from 'vitest'
import { alongMessage, decodeAnyEntry, decodeEntry, encodeEntry, entryCopy, entryId, entryRoot, sealEntries, sealHolds, showPart, shownPartRoot, type EntryHead, type EntryPart } from './entry.js'
import { encodeKernelCbor } from './cbor-helper.js'

const hex = bytesToHex, seedOf = (n: number) => new Uint8Array(32).fill(n)
const head: EntryHead = { log: seedOf(1), domain: 'notes', by: seedOf(2), at: 1_766_500_000_000 }
const parts = (n: number): EntryPart[] => [['request', 'r-1'], ...Array.from({ length: n }, (_, i): EntryPart => [`do/${i}`, 'notes', 'add', { text: `note ${i}` }])]

describe('the signed entry', () => {
  it('shows one part alone, and only under its own name', () => {
    for (const n of [1, 3, 4, 9]) {
      const all = parts(n), root = entryRoot(seedOf(3), all)
      for (const [i, part] of all.entries()) {
        const shown = showPart(seedOf(3), all, i)
        expect(hex(shownPartRoot(shown, part[0])!)).toBe(hex(root))
        expect(shownPartRoot(shown, 'do/99')).toBeNull()
        expect(hex(shownPartRoot({ ...shown, part: [part[0], 'other'] }, part[0])!)).not.toBe(hex(root))
      }
    }
    const shown = showPart(seedOf(3), parts(1), 0)
    expect(shownPartRoot({ ...shown, way: shown.way.slice(1) }, 'request')).toBeNull()
    expect(shownPartRoot({ ...shown, way: Array.from({ length: 11 }, () => shown.way[0]!) }, 'request')).toBeNull()
    expect(shownPartRoot({ ...shown, place: shown.place + 4 }, 'request')).toBeNull()
  })

  it('is read once from the same bytes, and other bytes are read for themselves', () => {
    const bare = (text: string) => encodeEntry({ head, seed: seedOf(3), parts: [['request', text]], seal: null }), bytes = bare('one'), counted = () => perfCounters()['cbor.decode.bytes'] ?? 0
    const before = counted(), entry = decodeAnyEntry(bytes)
    const entryText = (from: Uint8Array) => { const read = decodeAnyEntry(from); return 'parts' in read ? read.parts[0]![1] : null }
    expect([decodeAnyEntry(bytes), decodeAnyEntry(bytes)].every(again => again === entry)).toBe(true)
    expect(counted() - before).toBe(bytes.length)
    expect(decodeAnyEntry(bytes.slice())).toEqual(entry)
    expect(decodeAnyEntry(bare('two'))).toMatchObject({ parts: [['request', 'two']] })
    // Refused bytes are refused each time
    const broken = bytes.slice(0, -1)
    for (let i = 0; i < 2; i++) expect(() => decodeAnyEntry(broken)).toThrow()
    // More entries than it remembers: each is still answered with its own
    const many = Array.from({ length: 1_500 }, (_, i) => bare(`n${i}`))
    for (let round = 0; round < 2; round++) expect(many.every((one, i) => decodeAnyEntry(one) !== entry && entryText(one) === `n${i}`)).toBe(true)
  })

  it('covers each value of the head and each part, but neither seal nor sealing', () => {
    const root = entryRoot(seedOf(3), parts(2)), id = hex(entryId(head, root))
    for (const other of [{ log: seedOf(9) }, { domain: 'other' }, { by: seedOf(9) }, { at: head.at! + 1 }, { at: null }]) expect(hex(entryId({ ...head, ...other }, root))).not.toBe(id)
    expect(hex(entryRoot(seedOf(4), parts(2)))).not.toBe(hex(root))
    expect(() => entryRoot(seedOf(3), [...parts(1), ['request', 'r-2']])).toThrow('ENTRY_PARTS')
    const sealing = { group: seedOf(5), epoch: seedOf(7), nonce: new Uint8Array(24), ciphertext: utf8('sealed') }
    const copy = hex(entryCopy(hexToBytes(id), sealing))
    for (const other of [{ group: seedOf(6) }, { epoch: seedOf(8) }, { nonce: new Uint8Array(24).fill(1) }, { ciphertext: utf8('Sealed') }]) expect(hex(entryCopy(hexToBytes(id), { ...sealing, ...other }))).not.toBe(copy)
  })

  it('signs up to 1,024 entries at once, each holding alone and none in another\'s place', () => {
    const key = mldsa65PublicKeyFromSeedSync(seedOf(7))
    for (const n of [1, 2, 3, 7]) {
      const copies = Array.from({ length: n }, (_, i) => seedOf(100 + i)), seals = sealEntries(copies, seedOf(7))
      for (const [i, copy] of copies.entries()) {
        expect(sealHolds(seals[i]!, { id: copy, copy }, key)).toBe(true)
        expect(sealHolds(seals[i]!, { id: seedOf(99), copy: seedOf(99) }, key)).toBe(false)
        if (n > 1) expect(sealHolds(seals[(i + 1) % n]!, { id: copy, copy }, key)).toBe(false)
      }
    }
    expect(() => sealEntries(Array.from({ length: 1025 }, () => seedOf(1)), seedOf(7))).toThrow('ENTRY_TOGETHER')
  })

  it('needs everybody who signs along, over the id alone', () => {
    const [author, one, two] = [7, 8, 9].map(n => mldsa65PublicKeyFromSeedSync(seedOf(n))) as [Uint8Array, Uint8Array, Uint8Array]
    const id = seedOf(20), copy = seedOf(21), own = sealEntries([copy], seedOf(7))[0]!.signatures[0]!
    const along = [8, 9].map(n => signMLDSA65Sync(seedOf(n), alongMessage(id)))
    expect(sealHolds({ signatures: [own, ...along] }, { id, copy }, author, [one, two])).toBe(true)
    expect(sealHolds({ signatures: [own, along[1]!, along[0]!] }, { id, copy }, author, [one, two])).toBe(false)
    expect(sealHolds({ signatures: [own, along[0]!] }, { id, copy }, author, [one, two])).toBe(false)
    // Sealed again: only the author signs again
    const again = sealEntries([seedOf(22)], seedOf(7))[0]!.signatures[0]!
    expect(sealHolds({ signatures: [again, ...along] }, { id, copy: seedOf(22) }, author, [one, two])).toBe(true)
  })

  it('reads back what it wrote, and refuses another format, a doubled part and loose bytes', () => {
    const seal = sealEntries([seedOf(1), seedOf(2)], seedOf(7))[1]!, entry = { head, seed: seedOf(3), parts: parts(2), seal }
    const bytes = encodeEntry(entry)
    expect(hex(encodeEntry(decodeEntry(bytes)))).toBe(hex(bytes))
    const raw = (format: number, list: unknown) => encodeKernelCbor([[format, head.log, 'notes', head.by, head.at], seedOf(3), list, [seal.signatures]])
    expect(() => decodeEntry(raw(3, parts(1)))).toThrow('ENTRY_FORMAT_UNKNOWN')
    expect(() => decodeEntry(raw(2, [['request', 'a'], ['request', 'b']]))).toThrow('ENTRY_PARTS')
    expect(() => decodeEntry(raw(2, [['seal', seedOf(1)]]))).toThrow('ENTRY_PARTS')
    expect(() => decodeEntry(Uint8Array.of(...bytes, 0))).toThrow()
  })
})
