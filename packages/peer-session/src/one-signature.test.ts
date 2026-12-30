import { bytesToHex } from '@chronolog/canonical'
import { decodeAnyEntry, signsOf } from '@chronolog/kernel'
import { afterEach, expect, it, vi } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { LogApplicationSession } from './log-application.js'
import { committeePolicy } from './log-anchors.js'
import { decodePeerFactMessage, memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { closePagesAfterEach, meshPage } from './log-peer-mesh-fixture.js'
import { createLogIdentity } from './log-session-identity.js'
import { SessionVotes } from './log-session-votes.js'
import { OwnVotes } from './own-votes.js'

closePagesAfterEach()
afterEach(() => { vi.restoreAllMocks() })

/** The votes that a session holds on `domain`, as others get them. */
const votesOf = (app: LogApplicationSession, domain: string) => app.session.peerVotes(domain, app.session.peerVoteItems(domain).map(({ id }) => id)).map(decodeAnyEntry)
const bare = (votes: ReturnType<typeof votesOf>) => votes.filter(({ seal }) => seal === null).length

/** A page whose owner alone closes, with something new in an open and in a private domain. */
async function page() {
  const passed = { ms: 0 }
  const page = await meshPage(3, { mesh: false, passed, finality: (_, [owner]) => committeePolicy([owner!.publicKeyHex], 'majority', { quietMs: 100, intervalMs: 200 }) }), [owner, writer] = page.apps as [LogApplicationSession, LogApplicationSession]
  // The owner sees neither before both are there: else its own timer may vote on the first alone, which is then signed by itself
  page.gates[0]!.paused = true
  for (const topic of ['feed', 'notes']) await writer.submit({ updates: [{ topic, command: 'add', input: topic }] })
  page.gates[0]!.paused = false
  passed.ms += 5_000
  return { owner, writer, open: (i: number, peers?: boolean) => page.open(i, peers), final: (app: LogApplicationSession) => ['feed', 'secret'].map(domain => app.session.finality(domain).finalThroughMs) }
}

it('gives its votes of one moment on several domains one signature, that everybody goes by', async () => {
  const { owner, writer, open, final } = await page()
  await owner.sync()
  await owner.session.publishVotes()
  await owner.sync()
  const authority = votesOf(owner, AUTHORITY_DOMAIN), others = bare(votesOf(owner, '/')) + bare(votesOf(owner, 'notes'))
  expect(bare(votesOf(owner, '/'))).toBeGreaterThan(0)
  expect(bare(votesOf(owner, 'notes'))).toBeGreaterThan(0)
  expect(bare(authority)).toBe(0)
  expect(authority.flatMap(vote => ('parts' in vote ? signsOf(vote) : [])).length).toBe(others)
  // The service took them, and whoever hears of them now goes by them
  expect(final(owner)).not.toContain(null)
  // The owner may vote once more meanwhile
  await vi.waitFor(async () => { await writer.sync(); expect(final(writer)).toEqual(final(owner)) }, { timeout: 20_000, interval: 50 })
  const later = await open(2, false)
  await vi.waitFor(async () => { await later.sync(); expect(final(later)[0]).toBe(final(owner)[0]) }, { timeout: 20_000, interval: 50 })
}, 60_000)

it('signs later what it had said when it stopped before the signature', async () => {
  // It stops when it comes to the signature. The page closes by itself, so this has to stand before there is anything to close
  const stops = vi.spyOn(SessionVotes.prototype, 'unsigned').mockRejectedValue(new Error('stopped')), signs = vi.spyOn(OwnVotes.prototype, 'show').mockResolvedValue()
  const { owner, writer, open, final } = await page()
  await owner.sync().catch(() => undefined)
  await owner.session.publishVotes().catch(() => undefined)
  // Nobody is offered what only this device could tell
  expect(votesOf(owner, '/')).toEqual([])
  await owner.close()
  stops.mockRestore()
  signs.mockRestore()
  const again = await open(0)
  await again.session.publishVotes()
  await again.sync()
  await writer.sync()
  expect(votesOf(again, '/').length).toBeGreaterThan(0)
  expect(final(writer)).toEqual(final(again))
  expect(final(writer)).not.toContain(null)
}, 60_000)

it('gives the vote that signs another one along over a link, once, whatever the link was asked for', async () => {
  const { owner, writer } = await page()
  await owner.sync()
  await owner.session.publishVotes()
  const sent: { readonly d: string; readonly votes: readonly Uint8Array[] }[] = [], stop = new AbortController(), [mine] = memoryFrameLanePair()
  const link = new PeerFactLink({
    session: owner.session, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, peer: createLogIdentity().id,
    lane: { send: frame => { const message = decodePeerFactMessage(frame); if (message.t === 'votes') sent.push(message); return mine.send(frame) }, frames: signal => mine.frames(signal) },
  })
  link.start()
  const copies = (domain: string) => owner.session.peerVoteItems(domain).map(({ id }) => id)
  for (const domain of ['/', 'notes', '/']) link.pushVotes(domain, copies(domain))
  await link.settled()
  stop.abort()
  const all = sent.flatMap(({ votes }) => votes.map(vote => decodeAnyEntry(vote))), signed = new Set(all.flatMap(vote => ('parts' in vote ? signsOf(vote) : [])).map(bytesToHex))
  expect(sent.map(({ d }) => d).sort()).toEqual(['/', AUTHORITY_DOMAIN, 'notes'])
  expect(signed.size).toBe(bare(all))
  // They are all that somebody needs who holds none of them, and the one that signs may come last
  expect(writer.session.finality().finalCount).toBe(0)
  for (const { d, votes } of [...sent].sort((a, b) => Number(a.d === AUTHORITY_DOMAIN) - Number(b.d === AUTHORITY_DOMAIN))) await writer.session.ingestPeerVotes(d, votes)
  for (const domain of ['/', 'notes']) expect(writer.session.votesOn(domain).length).toBe(owner.session.votesOn(domain).length)
}, 60_000)

it('gets there over links alone', async () => {
  const passed = { ms: 0 }, { apps, gates } = await meshPage(3, { passed, finality: (_, [owner]) => committeePolicy([owner!.publicKeyHex], 'majority', { quietMs: 100, intervalMs: 200 }) }), [owner, writer] = apps as [LogApplicationSession, LogApplicationSession]
  await vi.waitFor(() => { expect(apps.map(app => app.peers.list().length)).toEqual([2, 2, 2]) }, { timeout: 30_000, interval: 100 })
  for (const gate of gates) gate.off = 'but signals'
  for (const topic of ['feed', 'notes']) await writer.submit({ updates: [{ topic, command: 'add', input: topic }] })
  await vi.waitFor(async () => {
    passed.ms += 1_000
    await owner.session.publishVotes()
    for (const domain of ['/', 'notes']) expect(writer.session.finality(domain).finalCount).toBe(1)
  }, { timeout: 30_000, interval: 200 })
  for (const domain of ['/', 'notes']) expect(bare(votesOf(writer, domain))).toBeGreaterThan(0)
}, 60_000)
