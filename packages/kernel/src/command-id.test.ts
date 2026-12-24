import { bytesToHex } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { expect, it } from 'vitest'
import { entryBy } from './entry.fixture.js'
import { commandIdOf, readEntry, signDrafts, type EntryDraft } from './log-entry.js'

const ada = new Uint8Array(32).fill(1), ben = new Uint8Array(32).fill(2)
const add = (input: unknown, topic = 'notes') => ({ topic, command: 'add', input })
const draft = (commands = [add('milk')], more: Partial<EntryDraft> = {}): EntryDraft => ({ request: { id: 'mine' }, commands, ...more })
const idsOf = (seed: Uint8Array, at: number, d: EntryDraft & { readonly log?: string; readonly domain?: string }) => {
  const entry = entryBy(seed, at, d)
  return entry.commands.map((_, i) => commandIdOf(entry, i))
}

it('stays when a write is signed again, whatever changes besides what it asks for', () => {
  const [id] = idsOf(ada, 5, draft())
  for (const [at, more] of [[9, {}], [5, { expects: [{ topic: 'notes', entry: null }] }], [5, { notes: [{ relation: 'claim', value: 'x' }] }], [5, { approved: true }],
    [5, { content: ['c'.repeat(64)] }], [5, { commands: [{ ...add('milk'), fuel: 9 }] }]] as const) expect(idsOf(ada, at, draft(undefined, more)), JSON.stringify(more)).toEqual([id])
})

it('is another one for another author, log, domain, request or end, and for the same author with something else', () => {
  const all = [
    idsOf(ada, 5, draft()), idsOf(ben, 5, draft()), idsOf(ada, 5, { ...draft(), log: 'b'.repeat(64) }), idsOf(ada, 5, { ...draft(), domain: 'other' }),
    idsOf(ada, 5, draft(undefined, { request: { id: 'other' } })), idsOf(ada, 5, draft(undefined, { request: { id: 'mine', ends: 9 } })), idsOf(ada, 5, draft(undefined, { request: { id: 'mine', ends: null } })),
    idsOf(ada, 5, draft([add('bread')])), idsOf(ada, 5, draft([add('milk', 'lists')])),
    // The same command beside another one, and twice in one write
    idsOf(ada, 5, draft([add('milk'), add('milk')])),
  ].flat()
  expect(new Set(all).size).toBe(11)
  const entry = entryBy(ada, 5, draft())
  expect(new Set([commandIdOf(entry, 0), commandIdOf(entry, 0, 1), commandIdOf(entry, 0, 2), commandIdOf(entry, 1)]).size).toBe(4)
})

it('is the one of the log it was written in when another log takes it over', () => {
  const me = { signingSeed: ada, publicKey: mldsa65PublicKeyFromSeedSync(ada) }, copy = new Uint8Array(32).fill(8), root = new Uint8Array(32).fill(9)
  const [there] = signDrafts(me, [{ ...draft(), log: copy, domain: 'app', at: 5, family: bytesToHex(root) }])
  const [here] = signDrafts({ signingSeed: ben, publicKey: mldsa65PublicKeyFromSeedSync(ben) }, [{ log: root, domain: 'app', at: 7, takes: there! }])
  expect(commandIdOf(readEntry(here!), 0)).toBe(commandIdOf(readEntry(there!), 0))
  expect(commandIdOf(readEntry(there!), 0)).toBe(idsOf(ada, 5, { ...draft(), log: bytesToHex(copy) })[0])
})
