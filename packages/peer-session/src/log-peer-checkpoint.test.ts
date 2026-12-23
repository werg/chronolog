import { concatBytes, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { clearMLDSA65Memo } from '@chronolog/protocol/primitives'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { lyingAbout, rowsIn, saidBy } from './checkpoint-state-fixture.js'
import { stateRootOf } from './domain-tree.js'
import type { BlobReference } from './content-bytes.js'
import type { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { decodePeerFactMessage, encodePeerFactMessage, memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { closePagesAfterEach, meshPage, query, type Page } from './log-peer-mesh-fixture.js'
import { NO_LOG_ROWS } from './log-rows.js'
import { baseOf, decodeCheckpointBundle, encodeCheckpointBundle, type LogCheckpointBundle } from './log-session-checkpoint-format.js'
import { createLogIdentity } from './log-session-identity.js'

/**
 * Checkpoints from peers (docs/FINALITY.md): a device that cannot reach the service starts each
 * empty domain from a checkpoint a linked peer offers, checked as one from the service is (the
 * votes' signatures, by who signs roots there, its cut inside the authority's final prefix, the
 * state hashing to the signed root), and folds only the facts after it. A held domain is released
 * once the wait for the service is over, whatever its peers offer.
 */
closePagesAfterEach()

const reduces = () => perfCounters()['vm.reduce'] ?? 0
const counted = (key: string) => perfCounters()[`mldsa65.verify:${key}`] ?? 0

/**
 * A page of an owner (0) and a writer (1) whose service anchors alone. The window is short, but longer
 * than a loaded machine stands still: a write that reaches the service after it is refused as late.
 */
const page2 = () => meshPage(2, { finality: service => notaryPolicy(service.info().voterKeyHex, { slackMs: 10_000, intervalMs: 0 }) })

/** Write `n` entries to `topic` as `app`, uploading as it goes. */
async function write(app: LogApplicationSession, topic: 'feed' | 'notes', n: number, tag: string): Promise<void> {
  for (let i = 0; i < n; i++) {
    await app.write(topic, 'add', topic === 'feed' ? `${tag} ${i}` : { text: `${tag} ${i}` })
    if (i % 5 === 4) await app.sync()
  }
  await app.sync()
}

/** Sync `app` until `count` facts of `domain` are final there. */
async function finalAt(app: LogApplicationSession, domain: string, count: number): Promise<void> {
  await expect.poll(async () => { await app.sync(); return app.session.finality(domain).finalCount }, { timeout: 120_000, interval: 200 }).toBe(count)
}

/** Device 1 again, cold (a new store) and unable to pull anything from the service. */
async function coldJoin(page: Page, checkpoints?: { readonly serviceWaitMs?: number }): Promise<LogApplicationSession> {
  await page.apps[1]!.close()
  page.stores[1] = new MemoryBytesStore()
  page.gates[1]!.paused = true
  page.gates[1]!.refused = 0
  clearMLDSA65Memo()
  resetPerfCounters()
  return page.open(1, true, checkpoints)
}

describe('checkpoints from peers', () => {
  it('a device that cannot reach the service cold-joins from a peer\'s checkpoint and folds only the tail, cold and reopened', async () => {
    const page = await page2()
    const owner = page.apps[0]!
    await write(owner, 'feed', 40, 'before')
    await write(owner, 'notes', 10, 'before')
    await finalAt(owner, 'feed', 40)
    await finalAt(owner, 'secret', 10)
    expect((await owner.publishCheckpoint()).map(c => c.domain).sort()).toEqual(['authority', 'feed', 'secret'])
    await write(owner, 'feed', 5, 'after')
    await write(owner, 'notes', 5, 'after')
    await finalAt(owner, 'feed', 45)
    await finalAt(owner, 'secret', 15)
    const roots = { feed: stateRootOf(owner.session.getEngine('feed')), secret: stateRootOf(owner.session.getEngine('secret')) }

    const joiner = await coldJoin(page)
    // Its boot was refused: whatever it holds came over the link
    expect(page.gates[1]!.refused).toBeGreaterThan(0)
    await vi.waitFor(() => expect(joiner.session.checkpointBaseOf('feed') !== undefined && joiner.session.checkpointBaseOf('secret') !== undefined).toBe(true), { timeout: 30_000, interval: 100 })
    expect([...joiner.checkpointNotes]).toEqual([])
    expect(joiner.session.checkpointBaseOf('feed')?.entryCount).toBe(40)
    expect(joiner.session.checkpointBaseOf('secret')?.entryCount).toBe(10)
    // Released at once from the checkpoint, the tail comes from the peer
    await vi.waitFor(async () => expect([(await query(joiner, 'feed')).length, (await query(joiner, 'notes')).length]).toEqual([45, 15]), { timeout: 30_000, interval: 100 })
    expect(joiner.session.heldForCheckpoint('feed') || joiner.session.heldForCheckpoint('secret')).toBe(false)
    expect(stateRootOf(joiner.session.getEngine('feed'))).toBe(roots.feed)
    expect(stateRootOf(joiner.session.getEngine('secret'))).toBe(roots.secret)
    expect(joiner.peers.list()[0]!.facts.checkpointBytesReceived).toBeGreaterThan(0)
    // The tail's work, not the history's (55 facts from the genesis): the ten tail facts fold
    // provisionally as the link brings them and once more as the votes on them follow (a link
    // carries the two sets apart), the signed roots are checked, and no fact or envelope behind the cuts
    expect(reduces()).toBeGreaterThanOrEqual(10)
    expect(reduces()).toBeLessThanOrEqual(2 * 10 + 3)
    expect(counted('chronolog/enc-fact-outer/v1')).toBeLessThanOrEqual(5)
    expect(counted('chronolog/fact/v1')).toBeLessThanOrEqual(joiner.session.authority!.size + 5 + 5)
    // What it started from, it offers its own peers
    expect((await joiner.session.peerCheckpoint('feed', 1 << 30))?.checkpoint.throughMs).toBe(joiner.session.checkpointBaseOf('feed')!.throughMs)

    // Reopened from its store, still cut off: the checkpoint and the tail come back, nothing is folded again
    await joiner.session.flush()
    await joiner.close()
    resetPerfCounters()
    const again = await page.open(1, false)
    expect(again.session.checkpointBaseOf('feed')?.entryCount).toBe(40)
    expect((await query(again, 'feed')).length).toBe(45)
    expect((await query(again, 'notes')).length).toBe(15)
    expect(stateRootOf(again.session.getEngine('feed'))).toBe(roots.feed)
    expect(stateRootOf(again.session.getEngine('secret'))).toBe(roots.secret)
    expect(reduces()).toBeLessThanOrEqual(10 + 3)
    expect((await again.session.peerCheckpoint('feed', 1 << 30))?.checkpoint.throughMs).toBe(again.session.checkpointBaseOf('feed')!.throughMs)
  }, 240_000)

  it('refuses a peer\'s checkpoint whose state is not the one that was signed, and reads the domain from the genesis once the wait is over', async () => {
    const page = await page2()
    const owner = page.apps[0]!
    await write(owner, 'feed', 20, 'one')
    await finalAt(owner, 'feed', 20)
    await owner.publishCheckpoint('feed')
    const real = (await owner.session.peerCheckpoint('feed', 1 << 30))!
    await write(owner, 'feed', 5, 'two')
    await finalAt(owner, 'feed', 25)
    // A peer offering the owner's genuine root over a bundle of its own making: the same cut and
    // content, one entry of the state changed
    const parts: Uint8Array[] = []
    for (const ref of real.checkpoint.bundle!.refs) parts.push((await owner.content.get(ref as BlobReference))!)
    const { state, first, programs } = decodeCheckpointBundle(concatBytes(...parts)), signed = { base: { state } as LogCheckpointBundle['base'], first, programs }, entries = (await rowsIn(signed)).states.get('feed')
    expect(JSON.stringify(entries)).toContain('"one 3"')
    const forged = encodeCheckpointBundle(await lyingAbout(signed, 'feed', JSON.parse(JSON.stringify(entries).replace('"one 3"', '"one X"'))))
    const ref = await owner.content.put(forged, { visibility: 'public', mediaType: 'application/vnd.chronolog.checkpoint+cbor' })
    const root = (ref as { hash: string }).hash
    const forgedNodes: { hash: string; encoded: Uint8Array; partition: 'public' }[] = []
    for (const hash of await owner.cas.reachableExcept([root], new Set())) forgedNodes.push({ hash, encoded: (await owner.cas.getTransferBody(hash, 'none'))!.body, partition: 'public' })
    owner.session.peerCheckpoint = async domain => domain === 'feed' ? { checkpoint: { ...real.checkpoint, bundle: { roots: [root], refs: [ref] } }, nodes: forgedNodes } : null

    const joiner = await coldJoin(page, { serviceWaitMs: 1_500 })
    await vi.waitFor(() => expect(joiner.checkpointNotes.get('feed')).toBe('CHECKPOINT_STATE_INVALID'), { timeout: 30_000, interval: 100 })
    expect(joiner.session.checkpointBaseOf('feed')).toBeUndefined()
    // No other source answers: past the wait the domain reads from the peer, from the genesis
    await vi.waitFor(async () => expect((await query(joiner, 'feed')).length).toBe(25), { timeout: 30_000, interval: 100 })
    expect(await query(joiner, 'feed')).not.toContain('one X')
    expect(joiner.session.checkpointBaseOf('feed')).toBeUndefined()
    expect(stateRootOf(joiner.session.getEngine('feed'))).toBe(stateRootOf(owner.session.getEngine('feed')))
    expect(reduces()).toBeGreaterThanOrEqual(25)
  }, 240_000)

  it('releases the held domains when the service does not answer, once the wait is over, and reads them from the peer', async () => {
    const page = await page2()
    const owner = page.apps[0]!
    await write(owner, 'feed', 8, 'only')
    await finalAt(owner, 'feed', 8)
    const joiner = await coldJoin(page, { serviceWaitMs: 4_000 })
    const opened = Date.now()
    await vi.waitFor(() => expect(joiner.peers.list().length).toBe(1), { timeout: 30_000, interval: 50 })
    await joiner.peers.settled()
    if (Date.now() - opened < 3_000) {
      // Linked within the wait, and the peer offers no checkpoint: held, nothing taken yet
      expect(joiner.session.heldForCheckpoint('feed')).toBe(true)
      expect(joiner.session.holdsFacts('feed')).toBe(false)
    }
    await vi.waitFor(async () => expect((await query(joiner, 'feed')).length).toBe(8), { timeout: 30_000, interval: 100 })
    expect(joiner.session.heldForCheckpoint('feed')).toBe(false)
    expect(Date.now() - opened).toBeGreaterThanOrEqual(4_000)
    expect(stateRootOf(joiner.session.getEngine('feed'))).toBe(stateRootOf(owner.session.getEngine('feed')))
  }, 240_000)
})

/** A root somebody signs, of a state that nobody has. */
const said = ({ logId }: LogApplicationSession, domain: string) =>
  saidBy(createLogIdentity(), baseOf(logId, domain, { stateRoot: 'ab'.repeat(32), cut: { throughMs: 1, authorityMs: 1 } }, { log: NO_LOG_ROWS, before: [] }))

describe('checkpoints on a link', () => {
  it('a checkpoint node that does not hash to its name, and a checkpoint nobody asked for, are violations', async () => {
    const page = await meshPage(2, { mesh: false })
    const b = page.apps[1]!
    const stop = new AbortController()
    const next = async (lane: ReturnType<typeof memoryFrameLanePair>[1]) => {
      for await (const frame of lane.frames(stop.signal)) return decodePeerFactMessage(frame)
      throw new Error('lane closed')
    }
    const link = (lane: ReturnType<typeof memoryFrameLanePair>[0]) => {
      const violations: string[] = []
      const l = new PeerFactLink({ session: b.session, lane, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => violations.push(e.message) })
      l.start()
      return { link: l, violations }
    }
    const checkpoint = {
      ...await said(b, 'feed'),
      bundle: { roots: ['cd'.repeat(32)], refs: [{ hash: 'cd'.repeat(32) }] },
    }
    {
      const [mine, theirs] = memoryFrameLanePair()
      const client = link(mine)
      const fetched = client.link.fetchCheckpoint('feed')
      expect(await next(theirs)).toEqual({ t: 'ckpt-want', d: 'feed' })
      await theirs.send(encodePeerFactMessage({ t: 'ckpt', d: 'feed', cp: checkpoint, count: 1 }))
      const bytes = new Uint8Array([1, 2, 3, 4])
      await theirs.send(encodePeerFactMessage({ t: 'ckpt-nodes', d: 'feed', nodes: [{ hash: 'ee'.repeat(32), at: 0, total: bytes.byteLength, bytes }] }))
      expect(await fetched).toBeNull()
      await expect.poll(() => client.violations, { timeout: 5_000 }).toEqual(['PEER_FACT_CHECKPOINT_MISMATCH'])
      expect(await b.cas.get('ee'.repeat(32), 'public')).toBeNull()
    }
    {
      const [mine, theirs] = memoryFrameLanePair()
      const client = link(mine)
      await theirs.send(encodePeerFactMessage({ t: 'ckpt', d: 'feed', cp: checkpoint, count: 1 }))
      await expect.poll(() => client.violations, { timeout: 5_000 }).toEqual(['PEER_FACT_CHECKPOINT_UNASKED'])
    }
    {
      // A peer that offers none: unavailable at once
      const [mine, theirs] = memoryFrameLanePair()
      const client = link(mine)
      const fetched = client.link.fetchCheckpoint('feed', { idleMs: 600_000 })
      await next(theirs)
      await theirs.send(encodePeerFactMessage({ t: 'ckpt-none', d: 'feed' }))
      expect(await fetched).toBeNull()
      expect(client.violations).toEqual([])
    }
    stop.abort()
  }, 120_000)

  it('serves a checkpoint only to a peer that may read its domain, with every node its bundle reaches', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    const leaf = await a.cas.put(new TextEncoder().encode('leaf'), [], 'public')
    const root = await a.cas.put(new TextEncoder().encode('root'), [leaf], 'public')
    const offer = async (domain: string) => {
      a.session.notePeerCheckpoint({
        ...await said(a, domain),
        bundle: { roots: [root], refs: [{ hash: root }] },
      })
    }
    await offer('feed')
    await offer('secret')
    const stop = new AbortController()
    const [left, right] = memoryFrameLanePair()
    // The asker may read the public domain only
    const server = new PeerFactLink({ session: a.session, lane: left, peerMayRead: d => d !== 'secret', selfReads: () => true, initiator: false, signal: stop.signal })
    const client = new PeerFactLink({ session: b.session, lane: right, peerMayRead: () => true, selfReads: () => true, initiator: true, signal: stop.signal })
    server.start()
    client.start()
    expect(await client.fetchCheckpoint('secret', { idleMs: 600_000 })).toBeNull()
    expect(server.stats.checkpointBytesSent).toBe(0)
    expect((await client.fetchCheckpoint('feed'))?.bundle?.roots).toEqual([root])
    expect(await b.cas.get(root, 'public')).not.toBeNull()
    expect(await b.cas.get(leaf, 'public')).not.toBeNull()
    expect(client.stats.checkpointBytesReceived).toBe(server.stats.checkpointBytesSent)
    stop.abort()
  }, 120_000)
})
