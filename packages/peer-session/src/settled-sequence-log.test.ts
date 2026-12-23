import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, admitAs, createAuthorityFact } from './datalog-authority.js'
import { certifyDomain, verifyFinalityCertificate } from './finality-certificate.js'
import type { SettlementPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLog, createLogIdentity, encodeCheckpointBundle, LogService, LogSession } from './log-session.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { DomainLogGenesis, DomainOptions } from './log-session-types.js'
import { checkpointStateRoot } from './log-session-checkpoint-format.js'
import { signCheckpointClaim } from './log-signatures.js'
import { anchorBinding, finalityBinding } from './domain-records.js'
import { SEQUENCE_REGISTRY, STANDARD_USES } from './program-registry.js'
import { sequenceBatchDigest, sequencerPolicy, signSequencerCertificate, type SequenceBatch, type SequencePolicy } from './settled-sequence.js'

/**
 * A domain on the `settled-sequence` lane in a log session (docs/SOVEREIGN_DOMAINS.md §2, §3, §7):
 * its sequencer's batches fix the order, whatever the author times say.
 */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
/** The authority domain's window: a batch settles only what the authority is final past, so the lane's own is wider. */
const SLACK = 200
const POLICY = { signers: { roles: ['owner'] }, slackMs: SLACK, intervalMs: 0 } as const satisfies SettlementPolicy
const WINDOW = 1_000
const TIMING = { windowMs: WINDOW, intervalMs: 0 } as const

type Identity = ReturnType<typeof createLogIdentity>
interface Clock { t: number }

function options(genesis: DomainLogGenesis, identity: Identity, clock: Clock, extra: { host?: LogServiceApi; store?: MemoryBytesStore } = {}) {
  return {
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST],
    initialBindings: genesis.domains.map(d => ({ domain: d.domain, topic: d.topics[0]!, programHash: LIST.hash, initialState: [] })),
    now: () => clock.t, ...extra,
  }
}
const open = (...args: Parameters<typeof options>): LogSession => new LogSession(options(...args))
const write = async (s: LogSession, text: string, authorTimeMs?: number, domain = 'notes'): Promise<string> =>
  (await s.authorCommand({ domain, topic: s.peerDomain(domain)!.topics[0]!, command: 'add', input: text, ...(authorTimeMs !== undefined ? { authorTimeMs } : {}) })).factId
const live = (s: LogSession, domain = 'notes'): unknown => s.getEngine(domain).getTopicState(s.peerDomain(domain)!.topics[0]!)
const finalTexts = (s: LogSession, domain = 'notes'): unknown[] => s.finalCommands(domain, { limit: 1000 }).map(c => (c.parts[0] as { input: unknown }).input)

async function gossip(...sessions: LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}
/** Let `ms` pass; the authority's signers and then the sequencers do what is due. */
async function settle(clock: Clock, ms: number, ...sessions: LogSession[]): Promise<void> {
  clock.t += ms
  for (const s of sessions) await s.publishAnchors()
  await gossip(...sessions)
  for (const s of sessions) await s.publishBatches()
  await gossip(...sessions)
}

/** Owner `a`, writer `w` and sequencer `q`, who is a reader of the log and no signer of anything else. */
async function sequencedLog(extra: { domain?: Partial<DomainOptions>; policy?: Partial<SequencePolicy>; store?: MemoryBytesStore } = {}) {
  const clock = { t: 1_000_000 }
  const owner = createLogIdentity(), writer = createLogIdentity(), sequencer = createLogIdentity()
  const domain: DomainOptions = { domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(sequencer.publicKeyHex, TIMING), ...extra.domain }
  const { genesis, facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [domain],
    initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(sequencer.publicKeyHex, 'reader')],
  })
  const a = open(genesis, owner, clock), w = open(genesis, writer, clock), q = open(genesis, sequencer, clock, extra.store !== undefined ? { store: extra.store } : {})
  await a.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
  await gossip(a, w, q)
  clock.t += 10
  return { clock, genesis, facts, owner, writer, sequencer, a, w, q }
}

describe('a domain its sequencer orders', () => {
  it('folds in the certified order with the undecided tail on top, the same on every replica', async () => {
    const { clock, a, w, q } = await sequencedLog()
    const t = clock.t
    const late = await write(w, 'dated first, settled second', t + 1)
    const x = await write(a, 'x', t + 5)
    expect(q.finality('notes')).toMatchObject({ policy: null, finalThroughMs: null, sequence: { height: 0, waiting: { kind: 'certificate' } } })
    // The sequencer holds only x when its first batch is due
    await reconcilePeerSessions(a, q)
    clock.t += SLACK + 10
    await a.publishAnchors()
    await reconcilePeerSessions(a, q)
    await q.publishBatches()
    expect(q.factStatus('notes', x)).toBe('final')
    await gossip(a, w, q)
    for (const s of [a, w, q]) {
      expect(s.factStatus('notes', x)).toBe('final')
      expect(s.factStatus('notes', late)).toBe('provisional')
      expect(live(s)).toEqual(['x', 'dated first, settled second'])
    }
    await settle(clock, SLACK + 10, a, w, q)
    const last = await write(w, 'tail')
    await gossip(a, w, q)
    for (const s of [a, w, q]) {
      expect(finalTexts(s)).toEqual(['x', 'dated first, settled second'])
      expect(live(s)).toEqual(['x', 'dated first, settled second', 'tail'])
      expect(s.factStatus('notes', last)).toBe('provisional')
      expect(s.finality('notes').sequence).toMatchObject({ height: 2, conflicts: [] })
    }
    expect(new Set([a, w, q].map(s => s.finality('notes').sequence!.head)).size).toBe(1)
  }, 120_000)

  it('settles while writes go on, however close together they come', async () => {
    const { clock, a, q } = await sequencedLog()
    // A write every quarter of the authority's window, and never a pause as long as it
    for (let i = 0; i < 20; i++) {
      clock.t += SLACK / 4
      await write(a, String(i))
      await settle(clock, 1, a, q)
    }
    expect(finalTexts(q).length).toBeGreaterThanOrEqual(15)
  }, 120_000)

  it('folds again what an authority fact judged that turns out refused, though a fold was going on meanwhile', async () => {
    let gate: Promise<void> | null = null, open_ = () => {}
    const slow: DomainProgram = { ...LIST, async reduce(state, command, input, ctx) { if (input === 'wait') await gate; return LIST.reduce(state, command, input, ctx) } }
    const { clock, genesis, facts, owner, writer, a, w } = await sequencedLog({ domain: { finality: POLICY } })
    const r = new LogSession({ ...options(genesis, createLogIdentity(), clock), programs: [slow] })
    await gossip(a, w, r)
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, w, r)
    clock.t += 10
    const from = clock.t
    await write(w, 'x', from + 5)
    await gossip(a, w)
    // An owner's device takes the writer's role away, dated back; only `r` hears of it before it is too late
    const revoked = createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: from, assertions: [{ relation: 'revoke_device', principalHex: writer.publicKeyHex }] })
    await r.ingestPeerFacts(AUTHORITY_DOMAIN, [revoked])
    await r.ingestPeerFacts('notes', a.heldFacts('notes')!)
    expect(live(r)).toEqual([])
    gate = new Promise(resolve => { open_ = resolve })
    await write(a, 'wait', from + 8)
    const taken = r.ingestPeerFacts('notes', a.heldFacts('notes')!)
    // The signers closed that time without it: it never counted. The fold that judged by it still runs
    clock.t += SLACK + 10
    await a.publishAnchors()
    clock.t += SLACK + 10
    await a.publishAnchors()
    const heard = r.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    await new Promise(resolve => setTimeout(resolve, 20))
    open_()
    await Promise.all([taken, heard])
    await gossip(a, r)
    const cold = open(genesis, createLogIdentity(), clock)
    await cold.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    await gossip(a, cold)
    expect([live(cold), finalTexts(cold)]).toEqual([['x', 'wait'], ['x', 'wait']])
    expect([live(r), finalTexts(r)]).toEqual([['x', 'wait'], ['x', 'wait']])
    expect((await r.exportCheckpoint('notes'))!.stateRoot).toBe((await cold.exportCheckpoint('notes'))!.stateRoot)
  }, 120_000)

  it('refuses a fact dated before a closed window everywhere, with no new batch, and the others stay', async () => {
    const { clock, a, w, q } = await sequencedLog()
    await write(a, 'x')
    // Dated where asked, so its author does not write it again once it is refused
    const held = await write(w, 'kept offline', clock.t)
    clock.t += 5
    // The window passes without the writer
    for (let i = 0; i < 3; i++) await settle(clock, WINDOW + 10, a, q)
    expect(finalTexts(a)).toEqual(['x'])
    await gossip(a, w, q)
    for (const s of [a, w, q]) {
      expect(s.factStatus('notes', held)).toBe('refused')
      expect(live(s)).toEqual(['x'])
    }
  }, 120_000)

  it('waits for a fact it does not hold instead of deciding without it', async () => {
    const { clock, a, w, q } = await sequencedLog()
    const x = await write(w, 'x')
    await gossip(w, q)
    clock.t += SLACK + 10
    // `a`, the authority's signer, never sees the write
    await a.publishAnchors()
    await q.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    clock.t += SLACK + 10
    await a.publishAnchors()
    await q.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    await q.publishBatches()
    expect(q.factStatus('notes', x)).toBe('final')
    // `a` gets the certificate alone
    await a.ingestCertificates(q.sequenceCertificates('notes'))
    expect(a.finality('notes').sequence).toMatchObject({ height: 0, waiting: { kind: 'facts', missing: [x] } })
    await gossip(a, q)
    expect(a.factStatus('notes', x)).toBe('final')
  }, 120_000)

  it('keeps its order and its signed heights across a reopen, and signs none again', async () => {
    const store = new MemoryBytesStore()
    const { clock, genesis, sequencer, a, w, q } = await sequencedLog({ store })
    await write(w, 'second', clock.t + 1)
    await write(a, 'first', clock.t)
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a, w, q)
    const before = q.finality('notes').sequence!
    expect(before.height).toBeGreaterThan(0)
    await q.flush()
    await q.close()
    const again = await LogSession.open(options(genesis, sequencer, clock, { store }))
    expect(finalTexts(again)).toEqual(['first', 'second'])
    expect(again.finality('notes').sequence).toMatchObject({ height: before.height, head: before.head })
    await write(w, 'third')
    await gossip(a, w, again)
    await settle(clock, SLACK + 10, a, w, again)
    for (const s of [a, w, again]) expect(finalTexts(s)).toEqual(['first', 'second', 'third'])
    expect(a.finality('notes').sequence!.conflicts).toEqual([])
  }, 120_000)

  it('stops at two batches for one height, keeps what was final, and goes on where governance says', async () => {
    const { clock, genesis, sequencer, a, w, q } = await sequencedLog()
    const x = await write(a, 'x')
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a, w, q)
    const good = q.sequenceCertificates('notes')
    const { batch } = good[0]!
    const other: SequenceBatch = { ...batch, ids: [] }
    await w.ingestCertificates([signSequencerCertificate(sequencer, genesis.logId, 'notes', other)])
    await gossip(a, w, q)
    const y = await write(w, 'y')
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a, w, q)
    for (const s of [a, w, q]) {
      expect(s.finality('notes').sequence!.conflicts[0]).toMatchObject({ height: 1, signers: [sequencer.publicKeyHex] })
      expect(s.finality('notes').sequence!.waiting).toEqual({ kind: 'conflict' })
      expect([s.factStatus('notes', x), s.factStatus('notes', y)]).toEqual(['final', 'provisional'])
    }
    // The owner names the settled batch as the one to go on from, under another key
    const next = createLogIdentity()
    const n = open(genesis, next, clock)
    const { height, head } = a.finality('notes').sequence!
    clock.t += 10
    expect(await a.submitAuthority([{ relation: 'domain_finality', domain: 'notes', verifier: finalityBinding(sequencerPolicy(next.publicKeyHex, { ...TIMING, windowMs: 10_000, start: { height, head } })) }])).toMatchObject({ ok: true })
    await gossip(a, w, q, n)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, w, q, n)
    for (const s of [a, w, q, n]) expect([finalTexts(s), s.finality('notes').sequence]).toMatchObject([['x', 'y'], { waiting: { kind: 'certificate' }, policy: { members: [next.publicKeyHex] } }])
  }, 180_000)

  it('starts a device from a checkpoint at a settled height; the heights go on from there', async () => {
    const { clock, genesis, facts, owner, a, w, q } = await sequencedLog()
    await write(w, 'late', clock.t + 1)
    await write(a, 'x', clock.t + 5)
    await gossip(a, w, q)
    for (let i = 0; i < 3; i++) await settle(clock, WINDOW + 10, a, w, q)
    const bundle = (await a.exportCheckpoint('notes'))!
    const { height, head } = a.finality('notes').sequence!
    expect(bundle.header.sequence).toMatchObject({ height, head })
    const claim = signCheckpointClaim(owner, { logId: genesis.logId, domain: 'notes', throughMs: bundle.header.throughMs, stateRoot: bundle.stateRoot })
    const checkpoint = { domain: 'notes', throughMs: bundle.header.throughMs, stateRoot: bundle.stateRoot, claim }
    const fresh = open(genesis, createLogIdentity(), clock)
    await fresh.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    await fresh.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    expect(await fresh.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(bundle) }])).toEqual({ installed: ['notes'], refused: [] })
    expect(live(fresh)).toEqual(['late', 'x'])
    expect(fresh.finality('notes').sequence).toMatchObject({ height, head })
    await write(w, 'after')
    await gossip(a, w, q, fresh)
    await settle(clock, SLACK + 10, a, w, q, fresh)
    for (const s of [a, w, q, fresh]) expect(live(s)).toEqual(['late', 'x', 'after'])
    expect(fresh.finality('notes').sequence!.head).toBe(a.finality('notes').sequence!.head)
    // A header that states no height for a domain on the lane is no checkpoint of it
    const { sequence: _, ...header } = bundle.header
    const bare = { ...bundle, header, stateRoot: checkpointStateRoot(header) }
    const bareClaim = signCheckpointClaim(owner, { logId: genesis.logId, domain: 'notes', throughMs: header.throughMs, stateRoot: bare.stateRoot })
    const other = open(genesis, createLogIdentity(), clock)
    await other.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    await other.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    expect(await other.installCheckpoints([{ checkpoint: { ...checkpoint, stateRoot: bare.stateRoot, claim: bareClaim }, bundle: encodeCheckpointBundle(bare) }]))
      .toEqual({ installed: [], refused: [{ domain: 'notes', reason: 'CHECKPOINT_SEQUENCE_INVALID' }] })
  }, 180_000)

  it('is certified offline: a stranger replays the certificates and gets the settled order', async () => {
    const { clock, genesis, a, w, q } = await sequencedLog()
    const second = await write(w, 'late', clock.t + 1)
    const first = await write(a, 'x', clock.t + 5)
    await gossip(a, q)
    clock.t += SLACK + 10
    await a.publishAnchors()
    await reconcilePeerSessions(a, q)
    await q.publishBatches()
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a, w, q)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const made = await certifyDomain(cas, {
      genesis, domain: 'notes', authorityFacts: a.heldFacts(AUTHORITY_DOMAIN)!, facts: a.heldFacts('notes')!,
      authorityStatements: a.anchorStatements(AUTHORITY_DOMAIN), statements: [], certificates: a.sequenceCertificates('notes'),
    })
    const { height, head } = a.finality('notes').sequence!
    expect(await verifyFinalityCertificate(made.certificate, cas)).toMatchObject({ cut: { lane: 'settled-sequence', height, head }, order: [first, second] })
    await expect(verifyFinalityCertificate({ ...made.certificate, evidence: made.certificate.evidence.slice(0, -1) }, cas)).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:cut-not-reached')
    await expect(verifyFinalityCertificate({ ...made.certificate, cut: { lane: 'settled-sequence', height, head: '0'.repeat(64) } }, cas)).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:cut-not-reached')
  }, 120_000)
})

describe('a sequencer and a service that stores and relays', () => {
  it('brings a fresh device the certificates, and a sequencer that lost its store the heights it used', async () => {
    const clock = { t: 1_700_000_000_000 }
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.t, autoAnchor: false })
    const owner = createLogIdentity(), sequencer = createLogIdentity()
    const genesis = await createLog(service, {
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(sequencer.publicKeyHex, TIMING) }],
    })
    const a = open(genesis, owner, clock, { host: service }), q = open(genesis, sequencer, clock, { host: service })
    const sync = async (...sessions: LogSession[]) => { for (const s of [...sessions, ...sessions]) await s.syncWithHost() }
    await sync(a, q)
    clock.t += 10
    await write(a, 'one', clock.t + 3)
    await write(a, 'two', clock.t + 1)
    await sync(a, q)
    clock.t += SLACK + 10
    await sync(a, q)
    expect(finalTexts(a)).toEqual(['two', 'one'])
    const { height, head } = q.finality('notes').sequence!
    // A new device, and the sequencer's key on a device with nothing stored
    const fresh = open(genesis, createLogIdentity(), clock, { host: service }), again = open(genesis, sequencer, clock, { host: service })
    // Given every fact by a peer, it still signs nothing before it has read the service's certificates
    await again.ingestPeerFacts(AUTHORITY_DOMAIN, a.heldFacts(AUTHORITY_DOMAIN)!)
    await again.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    await again.ingestPeerFacts('notes', a.heldFacts('notes')!)
    expect(again.sequenceHost('notes').propose(again.sequenceHost('notes').chain())).not.toBeNull()
    expect(await again.publishBatches()).toEqual([])
    await sync(fresh, again)
    for (const s of [fresh, again]) {
      expect(finalTexts(s)).toEqual(['two', 'one'])
      expect(s.finality('notes').sequence).toMatchObject({ height, head })
    }
    await write(a, 'three')
    await sync(a, again)
    clock.t += SLACK + 10
    await sync(a, again, fresh)
    for (const s of [a, again, fresh]) {
      expect(finalTexts(s)).toEqual(['two', 'one', 'three'])
      expect(s.finality('notes').sequence!.conflicts).toEqual([])
    }
  }, 180_000)
})

describe('a domain that changes lanes', () => {
  it('goes from authored order to a sequencer and back, each stretch in its own order', async () => {
    const clock = { t: 1_000_000 }
    const owner = createLogIdentity(), writer = createLogIdentity(), sequencer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'] }],
      initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(sequencer.publicKeyHex, 'reader')],
    })
    const a = open(genesis, owner, clock), w = open(genesis, writer, clock), q = open(genesis, sequencer, clock)
    await a.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    await gossip(a, w, q)
    clock.t += 10
    expect(a.finality('notes').sequence).toBeUndefined()
    await write(a, 'authored 2', clock.t + 5)
    await write(w, 'authored 1', clock.t + 1)
    await settle(clock, 20, a, w, q)
    const policy = sequencerPolicy(sequencer.publicKeyHex, { ...TIMING, windowMs: 5_000 })
    // The lane alone names no verifier for it
    expect(await a.submitAuthority([{ relation: 'domain_lane', domain: 'notes', lane: 'settled-sequence' }])).toMatchObject({ ok: false })
    clock.t += 10
    expect(await a.submitAuthority([
      { relation: 'registry_entry', name: 'sequencer', ...SEQUENCE_REGISTRY.get('sequencer')! },
      { relation: 'domain_uses', domain: 'notes', uses: [...STANDARD_USES, 'sequencer'].sort() },
      { relation: 'domain_lane', domain: 'notes', lane: 'settled-sequence' },
      { relation: 'domain_finality', domain: 'notes', verifier: finalityBinding(policy) },
    ])).toMatchObject({ ok: true })
    clock.t += 10
    await write(a, 'sequenced 2', clock.t + 5)
    await write(w, 'sequenced 1', clock.t + 1)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, w, q)
    for (const s of [a, w, q]) {
      expect(finalTexts(s)).toEqual(['authored 1', 'authored 2', 'sequenced 1', 'sequenced 2'])
      expect(s.finality('notes').sequence!.height).toBeGreaterThan(0)
    }
    clock.t += 10
    expect(await a.submitAuthority([
      { relation: 'domain_lane', domain: 'notes', lane: 'authored-order' },
      { relation: 'domain_finality', domain: 'notes', verifier: anchorBinding(POLICY) },
    ])).toMatchObject({ ok: true })
    clock.t += 10
    await write(w, 'authored 3')
    for (let i = 0; i < 4; i++) await settle(clock, SLACK + 10, a, w, q)
    for (const s of [a, w, q]) expect(finalTexts(s)).toEqual(['authored 1', 'authored 2', 'sequenced 1', 'sequenced 2', 'authored 3'])
    // A device that comes now folds the same history
    const fresh = open(genesis, createLogIdentity(), clock)
    await gossip(a, fresh)
    expect(finalTexts(fresh)).toEqual(finalTexts(a))
  }, 180_000)
})

describe('certificates from elsewhere', () => {
  it('takes none of another domain, log or key', async () => {
    const { clock, genesis, sequencer, a, w, q } = await sequencedLog()
    await write(a, 'x')
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a)
    const { sequence } = a.finality('notes')
    const batch: SequenceBatch = { height: 1, prev: sequence!.head, atMs: clock.t, authorityMs: clock.t - SLACK - 10, ids: [] }
    const mine = signSequencerCertificate(sequencer, genesis.logId, 'notes', batch)
    const stranger = signSequencerCertificate(createLogIdentity(), genesis.logId, 'notes', batch)
    expect(await a.ingestCertificates([stranger])).toEqual({ accepted: [], rejected: 0 })
    expect(await a.ingestCertificates([{ ...mine, domain: 'nope' }, { ...mine, logId: '0'.repeat(64) }, { ...mine, proof: new Uint8Array(3) }])).toEqual({ accepted: [], rejected: 2 })
    expect(a.finality('notes').sequence!.height).toBe(0)
    expect(await a.ingestCertificates([mine])).toEqual({ accepted: [sequenceBatchDigest(genesis.logId, 'notes', batch)], rejected: 0 })
  }, 120_000)
})
