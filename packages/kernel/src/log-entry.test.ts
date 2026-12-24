import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { approvalOf, entryPart, sealEntries, entryId, entryRoot, type Entry, type EntryPart } from './entry.js'
import { draftOf, draftParts, readEntry, readShownRequest, showRequest, signDrafts } from './log-entry.js'

const id = (n: number) => new Uint8Array(32).fill(n)
const head = { log: id(1), domain: 'app', by: id(2), at: 1_000 }, seed = id(3)
const of = (...parts: EntryPart[]) => ({ head, seed, parts: [['request', 'r-1'], ...parts] as EntryPart[] })
const signed = (entry: Omit<Entry, 'seal'>): Entry => ({ ...entry, seal: sealEntries([entryId(entry.head, entryRoot(entry.seed, entry.parts))], id(9))[0]! })

describe('what the parts of an entry say', () => {
  it('its commands with their places, its statements and notes, and what it rests on', () => {
    const entry = readEntry({ head, seed, parts: [
      ['content', [id(4), id(5)]], ['request', 'r-1', null], ['do/0', 'notes', 'add', { text: 'Milk' }], ['do/1', 'notes', 'add', null, 5_000],
      ['say/0', 'ban', { who: id(6) }], ['note/0', 'guest_name', 'Ada'], ['expects', [['notes', null], ['shops', id(7)]]], ['with', [id(6), id(8)]], ['family', id(1)], ['after', id(4)],
    ] })
    expect(entry).toMatchObject({
      id: bytesToHex(entryId(head, entryRoot(seed, entry.parts))), by: bytesToHex(id(2)), request: { id: 'r-1', ends: null }, wrong: null, takes: null,
      commands: [{ topic: 'notes', command: 'add', input: { text: 'Milk' } }, { topic: 'notes', command: 'add', input: null, fuel: 5_000 }],
      says: [{ relation: 'ban', value: { who: id(6) } }], notes: [{ relation: 'guest_name', value: 'Ada' }],
      expects: [{ topic: 'notes', entry: null }, { topic: 'shops', entry: bytesToHex(id(7)) }],
      content: [bytesToHex(id(4)), bytesToHex(id(5))], along: [id(6), id(8)], family: bytesToHex(id(1)),
    })
    expect(entry.copy).toBe(entry.id)
    expect(entry.commands[0]).not.toHaveProperty('fuel')
  })

  it.each<[string, EntryPart]>([
    ['a command without a topic', ['do/0', '', 'add', null]],
    ['a command without its input', ['do/0', 'notes', 'add']],
    ['no fuel at all', ['do/0', 'notes', 'add', null, 0]],
    ['a statement with a value too many', ['say/0', 'ban', {}, 1]],
    ['a topic expected twice', ['expects', [['notes', null], ['notes', id(7)]]]],
    ['an expectation as text', ['expects', [['notes', bytesToHex(id(7))]]]],
    ['signers in another order', ['with', [id(8), id(6)]]],
    ['a signer named twice', ['with', [id(6), id(6)]]],
    ['no family', ['family', null]],
    ['an entry that is none', ['entry', 1, 2, 3, 4]],
  ])('says nothing but that it is wrong, with %s', (_, part) => {
    const other: EntryPart = part[0] === 'do/0' ? ['note/0', 'preview', 1] : ['do/0', 'notes', 'add', null]
    expect(readEntry(of(...(part[0] === 'entry' ? [part] : [other, part])))).toMatchObject({ wrong: part[0], commands: [], says: [], notes: [], request: { id: 'r-1' } })
  })

  it('its request alone, to whoever has nothing else of it', () => {
    const { parts } = of(['do/0', 'notes', 'add', 1], ['note/0', 'guest_name', 'Ada'], ['note/1', 'credential', { who: 'ann' }]), asks = (ends: number | null): EntryPart[] => [['request', 'r-1', ends], ...parts.slice(1)]
    const entry = { head, seed, parts: asks(5_000) }, own = entryId(head, entryRoot(seed, entry.parts)), shown = showRequest(entry, 'credential')
    expect(readShownRequest(own, shown)).toMatchObject({ id: bytesToHex(own), by: bytesToHex(id(2)), head, request: { id: 'r-1', ends: 5_000 }, commands: [], notes: [{ relation: 'credential', value: { who: 'ann' } }] })
    expect(readShownRequest(own, showRequest(entry, 'none'))).toMatchObject({ request: { id: 'r-1', ends: 5_000 }, notes: [] })
    // Not of this entry, cut short, or nothing that counts once
    expect(readShownRequest(id(7), shown)).toBeNull()
    expect(readShownRequest(own, shown.slice(0, -1))).toBeNull()
    for (const [with_, counts] of [[asks(null), true], [parts, false], [asks(999), false], [asks(40 * 86_400_000), false]] as const) {
      expect(readShownRequest(entryId(head, entryRoot(seed, with_)), showRequest({ head, seed, parts: with_ }, 'credential')) !== null).toBe(counts)
    }
  })

  it('that its author agreed to its commands, only if it names all of them, in their order', () => {
    const commands = [{ topic: 'notes', command: 'add', input: 1 }, { topic: 'notes', command: 'add', input: 2 }], draft = { request: { id: 'r-1' }, commands, content: ['ab'.repeat(32)] }
    const parts = draftParts({ ...draft, approved: true }, seed), named = approvalOf(seed, parts), rest = parts.slice(0, -1)
    expect(readEntry({ head, seed, parts })).toMatchObject({ approved: true, wrong: null, commands })
    expect(readEntry({ head, seed, parts: draftParts(draft, seed) })).toMatchObject({ approved: false, wrong: null })
    // Of the same commands in another entry: its seed is another
    for (const value of [named.slice(0, 1), [...named].reverse(), [...named, id(4)], [], null, approvalOf(id(4), parts)]) {
      expect(readEntry({ head, seed, parts: [...rest, ['approved', value]] })).toMatchObject({ approved: false, wrong: 'approved', commands: [] })
    }
    expect(readEntry({ head, seed, parts: [['request', 'r-1'], ['say/0', 'ban', {}], ['approved', []]] }).wrong).toBe('approved')
  })

  it('that its author agreed to its statements too, and which page asked', () => {
    const draft = { request: { id: 'r-1' }, says: [{ relation: 'unrelease', value: { branch: 'main' } }], approved: { from: 'https://home.example' } }, parts = draftParts(draft, seed)
    const entry = readEntry({ head, seed, parts })
    expect(entry).toMatchObject({ approved: true, askedFrom: 'https://home.example', says: draft.says, wrong: null })
    expect(draftParts(draftOf(entry), seed)).toEqual(parts)
    const [, named] = parts.at(-1)!, rest = parts.slice(0, -1)
    expect(readEntry({ head, seed, parts: [...rest, ['approved', named]] })).toMatchObject({ approved: true, askedFrom: null })
    for (const from of [null, '', 'home.example', 'https://home.example/', 'https://Home.example', 'https://home.example:', 'https://a@home.example', 'file://x', ['https://home.example']]) {
      expect([from, readEntry({ head, seed, parts: [...rest, ['approved', named, from]] }).wrong]).toEqual([from, 'approved'])
    }
    expect(readEntry({ head, seed, parts: [...rest, ['approved', named, 'https://home.example', 1]] }).wrong).toBe('approved')
    // Nothing was asked about
    expect(draftParts({ request: { id: 'r-1' }, approved: true }, seed)).toEqual([['request', 'r-1']])
  })

  it('no approval of what was agreed to in another log', () => {
    const me = { signingSeed: id(9), publicKey: mldsa65PublicKeyFromSeedSync(id(9)) }, at = 1_000
    const [there] = signDrafts(me, [{ log: id(8), domain: 'app', at, request: { id: 'r-2' }, commands: [{ topic: 'notes', command: 'add', input: 1 }], family: bytesToHex(id(8)), approved: true }])
    expect(readEntry(there!).approved).toBe(true)
    const here = readEntry(signDrafts(me, [{ log: id(1), domain: 'app', at, takes: there!, approved: true }])[0]!)
    expect(here).toMatchObject({ approved: false, wrong: null, takes: { entry: { approved: true } } })
  })

  it('and with a request that is none', () => {
    expect(readEntry({ head, seed, parts: [['request', ''], ['do/0', 'notes', 'add', null]] })).toMatchObject({ wrong: 'request', request: null, commands: [] })
  })

  it('an entry taken over from another log, and only one that may be', () => {
    const there = { ...head, log: id(8) }, add: EntryPart = ['do/0', 'notes', 'add', 1], family: EntryPart = ['family', id(8)], request: EntryPart = ['request', 'r-2']
    const taken = (parts: EntryPart[], beside: EntryPart[] = []) => readEntry(of(...beside, entryPart(signed({ head: there, seed, parts }))))
    const entry = taken([request, add, family])
    expect(entry).toMatchObject({ wrong: null, commands: [] })
    expect(entry.takes!.entry).toMatchObject({ request: { id: 'r-2' }, commands: [{ topic: 'notes', input: 1 }], id: bytesToHex(entryId(there, entryRoot(seed, [request, add, family]))) })
    expect(entry.takes!.signed.seal.signatures).toHaveLength(1)
    expect(taken([request, add]).wrong).toBe('entry')
    expect(taken([request, family]).wrong).toBe('entry')
    expect(taken([request, add, ['say/0', 'ban', {}], family]).wrong).toBe('entry')
    expect(taken([request, add, family], [['do/0', 'notes', 'add', 2]]).wrong).toBe('entry')
    // Nor one that was taken over itself
    const twice = signed(of(family, entryPart(signed({ head: there, seed, parts: [request, add, family] }))))
    expect(readEntry(of(entryPart(twice))).wrong).toBe('entry')
  })
})
