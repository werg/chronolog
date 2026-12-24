import { decodeAnyEntry, signsOf } from '@chronolog/kernel'
import { afterEach, expect, it, vi } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { LogApplicationSession } from './log-application.js'
import { committeePolicy } from './log-anchors.js'
import { closePagesAfterEach, meshPage } from './log-peer-mesh-fixture.js'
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
  for (const topic of ['feed', 'notes']) await writer.submit({ updates: [{ topic, command: 'add', input: topic }] })
  passed.ms += 5_000
  return { owner, writer, open: (i: number, peers?: boolean) => page.open(i, peers), final: (app: LogApplicationSession) => ['feed', 'secret'].map(domain => app.session.finality(domain).finalThroughMs) }
}

it('gives its votes of one moment on several domains one signature, that everybody goes by', async () => {
  const { owner, writer, open, final } = await page()
  await owner.sync()
  await owner.session.publishVotes()
  await owner.sync()
  const authority = votesOf(owner, AUTHORITY_DOMAIN), others = bare(votesOf(owner, 'feed')) + bare(votesOf(owner, 'secret'))
  expect(bare(votesOf(owner, 'feed'))).toBeGreaterThan(0)
  expect(bare(votesOf(owner, 'secret'))).toBeGreaterThan(0)
  expect(bare(authority)).toBe(0)
  expect(authority.flatMap(vote => ('parts' in vote ? signsOf(vote) : [])).length).toBe(others)
  // The service took them, and whoever hears of them now goes by them
  await writer.sync()
  expect(final(owner)).not.toContain(null)
  expect(final(writer)).toEqual(final(owner))
  expect(final(await open(2, false))[0]).toBe(final(owner)[0])
}, 60_000)

it('signs later what it had said when it stopped before the signature', async () => {
  const { owner, writer, open, final } = await page()
  // It stops when it comes to the signature
  const stops = vi.spyOn(SessionVotes.prototype, 'unsigned').mockRejectedValue(new Error('stopped')), signs = vi.spyOn(OwnVotes.prototype, 'show').mockResolvedValue()
  await owner.sync().catch(() => undefined)
  await owner.session.publishVotes().catch(() => undefined)
  // Nobody is offered what only this device could tell
  expect(votesOf(owner, 'feed')).toEqual([])
  await owner.close()
  stops.mockRestore()
  signs.mockRestore()
  const again = await open(0)
  await again.session.publishVotes()
  await again.sync()
  await writer.sync()
  expect(votesOf(again, 'feed').length).toBeGreaterThan(0)
  expect(final(writer)).toEqual(final(again))
  expect(final(writer)).not.toContain(null)
}, 60_000)
