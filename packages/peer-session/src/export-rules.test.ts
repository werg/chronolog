// What a domain exports is under the roots that its signers sign. Whoever gets a checkpoint whose exports are not what its entries give reads it all the same,
// says so (`wrongRoots`), and goes by the entries once it has them.
import { bytesToHex } from '@chronolog/canonical'
import { noRows, SharedMap, type DomainExportData, type DomainRows } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import type * as ExportRules from '@chronolog/protocol/export-data'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { DomainTree, type StateNode } from './domain-tree.js'
import { tallyPage } from './tally-page.fixture.js'

const exported = vi.hoisted(() => ({ wrong: false }))
vi.mock('@chronolog/protocol/export-data', async original => {
  const now = await original<typeof ExportRules>()
  return { ...now, materializeExportData: (...args: Parameters<typeof now.materializeExportData>) => exported.wrong ? { layout: 'value' as const, value: { wrong: true } } : now.materializeExportData(...args) }
})

for (const sealed of [false, true]) it(`a checkpoint with wrong exports opens the page, and the next one follows it (${sealed ? 'private' : 'public'})`, async () => {
  const p = await tallyPage(sealed, { exports: { all: {} } }), kept = new MemoryBytesStore(), first = await p.open(p.owner, 0, kept)
  await first.write('tally', 'vote', 'ann')
  await p.settle(first)
  p.clock.t++
  exported.wrong = true
  try {
    await first.publishCheckpoint(AUTHORITY_DOMAIN)
    expect(await first.publishCheckpoint('/')).toHaveLength(1)
  } finally { exported.wrong = false }
  await first.close()

  // It starts from that state, and then finds that the entries give another root. What the page shows is the same by both
  const reader = await p.open(p.voter, 1_000)
  expect(reader.session.entriesUnchecked()).toBeGreaterThan(0)
  expect(await reader.query('tally', null)).toEqual({ ann: 1 })
  await vi.waitFor(() => { expect(reader.status.wrongRoots).toMatchObject([{ domain: '/', signedBy: [p.owner.id] }]) }, { timeout: 20_000 })
  await vi.waitFor(() => { expect(reader.session.entriesUnchecked()).toBe(0) }, { timeout: 20_000 })
  expect(await reader.query('tally', null)).toEqual({ ann: 1 })
  const wrong = reader.status.wrongRoots[0]!.stateRoot

  // Its signer goes on from it too, and what it signs next is what the entries give. (By the same store: a key signs nothing more without the journal of what it signed)
  const owner = await p.open(p.owner, 60_000, kept)
  await owner.write('tally', 'vote', 'ben')
  await p.settle(owner, reader)
  expect(await reader.query('tally', null)).toEqual({ ann: 1, ben: 1 })
  expect(await owner.session.readExport('tally', 'all')).toEqual({ ann: 1, ben: 1 })
  p.clock.t++
  expect(await owner.publishCheckpoint('/')).toHaveLength(1)
  const last = await p.open(p.voter, 1_000)
  expect(last.session.entriesUnchecked()).toBeGreaterThan(0)
  expect(await last.query('tally', null)).toEqual({ ann: 1, ben: 1 })
  await vi.waitFor(() => { expect(last.session.entriesUnchecked()).toBe(0) }, { timeout: 20_000 })
  expect(last.status.wrongRoots.filter(w => w.stateRoot !== wrong)).toEqual([])
}, 60_000)

it('what a topic exports no more goes from a state that was opened too', async () => {
  const exporting = (...topics: string[]): DomainRows =>
    ({ ...noRows(), exports: new SharedMap(topics.map(topic => [topic, new Map<string, DomainExportData>([['all', { layout: 'value', value: { of: topic } }]])] as const)) })
  const { ref, nodes } = new DomainTree().save(exporting('a', 'b')), held = new Map(nodes.map((node): [string, StateNode] => [node.hash, node]))
  const read = (hashes: readonly string[]) => Promise.resolve(hashes.map(hash => held.get(hash)!))
  const opened = new DomainTree(undefined, { all: read, here: read, bad: () => undefined }), { rows } = await opened.open(ref)
  for (const left of [exporting('a'), exporting()]) expect(bytesToHex(opened.root({ ...rows, exports: left.exports }))).toBe(bytesToHex(new DomainTree().root(left)))
})
