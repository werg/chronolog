/** A page that several hosts keep: a device goes to the next one where the first doesn't answer or doesn't have the page, and back. */
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { pageWithHosts, type Out, type TestHost } from './hosts.fixture.js'
import { HOST_BACK_MS } from './log-host-choice.js'
import type { LogApplicationSession } from './log-application.js'
import { contentOf } from './log-programs.js'
import { restoreLog } from './log-restore.js'
import { createLogIdentity } from './log-session.js'
import { signHostRequest } from './datalog-authority.js'
import { publicNames } from './public-name.js'

const SOON = { timeout: 10_000, interval: 20 }
const read = (app: LogApplicationSession, topic: string) => app.topic(topic)

/** The page is at both hosts, both are listed, and the owner and a writer have it open. */
async function twice() {
  const p = await pageWithHosts(), [one, two] = p.hosts as unknown as readonly [TestHost, TestHost], store = new MemoryBytesStore(), writer = createLogIdentity(), theirs = new MemoryBytesStore()
  const ada = await p.open(p.owner, store)
  ada.session.setGroupKey('c5'.repeat(32), p.key)
  await ada.caughtUp()
  await ada.admitMember({ principalHex: writer.id, role: 'writer' })
  expect((await ada.session.submitAuthority([{ relation: 'hosts', hosts: p.hosts.map(h => h.listed) }])).ok).toBe(true)
  const ben = await p.open(writer, theirs)
  await ben.sync(); await ada.sync(); await ben.sync()
  p.clock.t += 10
  await ada.write('a', 'add', 'before'); await ada.write('b', 'add', 'secret'); await ada.sync(); await ben.sync()
  await copy(p, one, two)
  await ada.sync(); await ben.sync()
  p.calls()
  return { ...p, one, two, ada, ben, writer, store, theirs }
}

/** What `from` has, given to `to` as that host gives it. */
async function copy(p: Awaited<ReturnType<typeof pageWithHosts>>, from: TestHost, to: TestHost): Promise<void> {
  const signer = p.owner, logId = p.genesis.logId, reader = signHostRequest({ to: from.service.address, action: 'read', logId, body: null, issuedAtMs: p.now(), signer })
  const entries = [], votes = new Map<string, Uint8Array[]>(), keys = []
  for (const domain of [AUTHORITY_DOMAIN, ...p.genesis.domains.map(d => d.domain)]) {
    const page = await from.service.pullAfter(logId, domain, '', { reader, votesAfter: '' })
    entries.push(...page.entries); keys.push(...page.keys); votes.set(domain, page.votes.map(v => v.entry!))
  }
  // And all content that an entry names
  const hashes = new Set<string>()
  for (const e of entries) if (e.entry !== undefined) for (const hash of contentOf(e)) hashes.add(hash)
  const nodes = (await from.service.getContent(logId, publicNames([...hashes]), { closure: true })).nodes
  await restoreLog({ service: p.reach(to.listed.address), history: { genesis: p.genesis, entries, votes, keys }, signer, now: p.now })
  if (hashes.size > 0) await to.service.putContent(signHostRequest({ to: to.service.address, action: 'put_content', logId, body: { nodes, roots: [...hashes] }, issuedAtMs: p.now(), signer }))
}

describe.each<[Out]>([['refuses'], ['hangs']])('the first host %s', out => {
  it('a device writes and reads on at the second, and so does everybody else', async () => {
    const p = await twice()
    p.one.out = out
    await p.ada.write('a', 'add', 'while one was away')
    await p.ada.sync().catch(() => undefined)
    await expect.poll(async () => { await p.ada.sync(); return [p.ada.status.syncError, p.ada.status.pendingOperations] }, SOON).toEqual([null, 0])
    await expect.poll(async () => { await p.ben.sync(); return read(p.ben, 'a') }, SOON).toEqual(['before', 'while one was away'])
    expect(read(p.ben, 'b')).toEqual(['secret'])
    expect(p.two.calls).toContain('compareCopies')
  }, 60_000)

  it('a device opens the page from what it has kept, and reads on at the second', async () => {
    const p = await twice()
    await p.ben.sync()
    await copy(p, p.one, p.two)
    await p.ben.close()
    p.calls()
    p.one.out = out
    const ben = await p.open(p.writer, p.theirs)
    await expect.poll(async () => { await ben.sync(); return ben.status.syncError }, SOON).toBe(null)
    expect([read(ben, 'a'), read(ben, 'b')]).toEqual([['before'], ['secret']])
    // Both had the same: one request says so
    expect(p.two.calls.filter(m => m === 'compareCopies')).toHaveLength(1)
    expect(p.two.calls.filter(m => m === 'entriesNamed')).toEqual([])
  }, 60_000)

  it('a new device that knows the address of the second opens the page there', async () => {
    const p = await twice(), device = createLogIdentity()
    await p.ada.admitMember({ principalHex: device.id, role: 'writer' })
    await copy(p, p.one, p.two)
    p.one.out = out
    const cy = await p.open(device, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 150 } })
    await expect.poll(async () => { await cy.sync(); return cy.status.syncError }, SOON).toBe(null)
    expect(read(cy, 'a')).toEqual(['before'])
    await cy.write('a', 'add', 'from cy'); await cy.sync()
    expect([cy.status.syncError, cy.status.pendingOperations]).toEqual([null, 0])
  }, 60_000)

  it('what a device gave to the first alone it gives to the second as well', async () => {
    const p = await twice()
    p.clock.t += 10
    await p.ben.write('a', 'add', 'one had it alone'); await p.ben.sync()
    expect(p.ben.status.pendingOperations).toBe(0)
    p.one.out = out
    await expect.poll(async () => { await p.ben.sync(); return p.ben.status.syncError }, SOON).toBe(null)
    await expect.poll(async () => { await p.ben.sync(); await p.ada.sync(); return read(p.ada, 'a') }, SOON).toEqual(['before', 'one had it alone'])
    expect(p.ben.status.onlyHere).toBe(0)
  }, 60_000)

  it('back again, the first gets what was written meanwhile', async () => {
    const p = await twice()
    p.one.out = out
    await expect.poll(async () => { await p.ada.sync(); return p.ada.status.syncError }, SOON).toBe(null)
    await p.ada.write('a', 'add', 'meanwhile'); await p.ada.sync()
    p.one.out = null
    p.clock.t += HOST_BACK_MS
    await expect.poll(async () => { await p.ada.sync(); return p.one.calls.includes('compareCopies') }, SOON).toBe(true)
    await p.ada.sync()
    const late = await p.open(p.writer)
    await expect.poll(async () => { await late.sync(); return read(late, 'a') }, SOON).toEqual(['before', 'meanwhile'])
  }, 60_000)
})

it('a host that lost the page is left for one that has it', async () => {
  const p = await twice()
  await p.one.service.deleteLog(signHostRequest({ to: p.one.service.address, action: 'delete_log', logId: p.genesis.logId, body: {}, issuedAtMs: p.now(), signer: p.owner }))
  await expect.poll(async () => { await p.ben.sync(); return p.ben.status.syncError }, SOON).toBe(null)
  expect([read(p.ben, 'a'), read(p.ben, 'b')]).toEqual([['before'], ['secret']])
}, 60_000)

it('with no host there, all are asked and the page stays as it is, until one answers', async () => {
  const p = await twice()
  p.one.out = p.two.out = 'refuses'
  await p.ben.sync()
  expect(p.ben.status.syncError).not.toBe(null)
  expect(read(p.ben, 'a')).toEqual(['before'])
  p.two.out = null
  await expect.poll(async () => { await p.ben.sync(); return p.ben.status.syncError }, SOON).toBe(null)
}, 60_000)

it('while both answer, the second is asked for nothing', async () => {
  const p = await twice()
  await p.ada.write('a', 'add', 'x'); await p.ada.sync(); await p.ben.sync()
  expect(p.two.calls).toEqual([])
}, 60_000)
