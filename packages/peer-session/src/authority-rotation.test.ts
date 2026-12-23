import { expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  admitAs, anchorStatementHash, buildLogGenesis, committeePolicy, createLog, createLogIdentity, LogService, LogSession, notaryPolicy, reconcilePeerSessions,
  signAnchorStatement, encodeCheckpointBundle, signCheckpointClaim, type SettlementPolicy,
} from './index.js'
import { certifyDomain, putFinalityCertificate, verifyFinalityCertificate } from './finality-certificate.js'

/**
 * A `domain_finality` fact for the authority domain itself: the signers it replaces decide it and
 * everything before it, the ones it names everything after (docs/SOVEREIGN_DOMAINS.md §7).
 */
type Identity = ReturnType<typeof createLogIdentity>
const SLACK = 1000, TIMING = { slackMs: SLACK, intervalMs: 0 }
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const people = (n: number) => Array.from({ length: n }, () => createLogIdentity())
const policyOf = (m: readonly Identity[]): SettlementPolicy => m.length === 1 ? notaryPolicy(m[0]!.publicKeyHex, TIMING) : committeePolicy(m.map(k => k.publicKeyHex), 'majority', TIMING)
const rotation = (m: readonly Identity[]) => [{ relation: 'domain_finality' as const, domain: 'authority', verifier: { verifier: 'anchor-quorum', policy: policyOf(m) } }]
const guest = () => admitAs(createLogIdentity().publicKeyHex, 'writer')

async function log(old: readonly Identity[], young: readonly Identity[]) {
  const clock = { t: 1_000_000 }, owner = createLogIdentity()
  const { genesis, facts } = buildLogGenesis({
    creator: owner, createdAtMs: clock.t, finality: policyOf(old), domains: [{ domain: 'd', topics: ['list'], isDefaultDomain: true }],
    initialAuthority: [...old, ...young].flatMap(k => admitAs(k.publicKeyHex, 'writer')),
  })
  const open = (identity: Identity, store?: MemoryBytesStore) => new LogSession({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], now: () => clock.t,
    initialBindings: [{ domain: 'd', topic: 'list', programHash: LIST.hash, initialState: [] }], ...(store !== undefined ? { store } : {}),
  })
  const own = open(owner), olds = old.map(k => open(k)), youngs = young.map(k => open(k))
  await own.ingestPeerFacts('authority', facts)
  /** Everyone syncs through the first and signs what is due, twice. */
  const round = async (sessions: readonly LogSession[], ms = SLACK + 10) => {
    clock.t += ms
    const [hub, ...others] = sessions
    for (let i = 0; i < 2; i++) {
      for (const r of others) await reconcilePeerSessions(hub!, r)
      for (const r of sessions) await r.publishAnchors()
    }
    for (const r of others) await reconcilePeerSessions(hub!, r)
  }
  return { clock, owner, genesis, facts, open, own, olds, youngs, round }
}
const through = (s: LogSession) => s.finality('authority').finalThroughMs!
/** The authority's cut and every decision at or before it. */
const decided = (s: LogSession, ids: readonly string[]) => ids.map(id => s.factStatus('authority', id))

it.each([[1, 1], [1, 4], [4, 4]])("the authority domain's own finality rotates from %i signers to %i: both sides seal their segment, then the new ones alone", async (from, to) => {
  const { clock, own, olds, youngs, round } = await log(people(from), people(to))
  const all = [own, ...olds, ...youngs]
  await round(all)
  const at = clock.t += 5
  expect(await own.submitAuthority(rotation(youngs.map(s => s.identity)))).toMatchObject({ ok: true })
  for (let i = 0; i < 3; i++) await round(all)
  for (const r of all) expect(through(r)).toBeGreaterThanOrEqual(at)
  // The old signers are gone for good
  clock.t += 10
  const later = clock.t
  expect(await own.submitAuthority(guest())).toMatchObject({ ok: true })
  for (let i = 0; i < 3; i++) await round([own, ...youngs])
  for (const r of [own, ...youngs]) expect(through(r)).toBeGreaterThanOrEqual(later)
})

it('a rotation that comes after its window closed is refused everywhere, and the signers it would have replaced carry on', async () => {
  const { clock, owner, own, olds, youngs, open, round } = await log(people(4), people(4))
  const away = open(owner)
  const all = [own, ...olds, ...youngs]
  await round([...all, away])
  clock.t += 5
  const late = await away.submitAuthority(rotation(youngs.map(s => s.identity)))
  expect(late.ok).toBe(true)
  clock.t += 500
  const kept = await own.submitAuthority(guest())
  await round(all)
  await round(all)
  const before = through(own)
  expect(before).toBeGreaterThan(clock.t - 3 * SLACK)
  // Back online: every window it is dated in has closed
  const everyone = [...all, away]
  await round(everyone)
  const ids = [(late as { factId: string }).factId, (kept as { factId: string }).factId]
  for (const r of everyone) expect(decided(r, ids)).toEqual(['refused', 'final'])
  clock.t += 10
  const later = clock.t
  expect(await own.submitAuthority(guest())).toMatchObject({ ok: true })
  for (let i = 0; i < 2; i++) await round([own, ...olds, away])
  for (const r of [own, ...olds, away]) expect(through(r)).toBeGreaterThanOrEqual(later)
  // The ones it named decide nothing
  clock.t += 10
  const alone = clock.t
  expect(await own.submitAuthority(guest())).toMatchObject({ ok: true })
  for (let i = 0; i < 2; i++) await round([own, ...youngs])
  expect(through(own)).toBeLessThan(alone)
})

it('a write dated just after a rotation by someone who had not seen it is decided by the new signers, the same on every replica', async () => {
  const { clock, owner, own, olds, youngs, open, round } = await log(people(4), people(4))
  const other = open(owner)
  const all = [own, ...olds, ...youngs]
  await round([...all, other])
  clock.t += 5
  const turned = await own.submitAuthority(rotation(youngs.map(s => s.identity)))
  clock.t += 5
  const raced = await other.submitAuthority(guest())
  // Two old signers see the write first, everyone else the rotation
  for (const r of olds.slice(0, 2)) await reconcilePeerSessions(other, r)
  for (const r of olds.slice(0, 2)) await r.publishAnchors()
  for (let i = 0; i < 4; i++) await round([...all, other], i === 0 ? 100 : SLACK + 10)
  const ids = [turned, raced].map(r => (r as { factId: string }).factId)
  for (const r of [...all, other]) expect(decided(r, ids)).toEqual(['final', 'final'])
  // Two rotations at once: the later one holds, and the earlier's signers decide what lies between
  const third = people(1), thirds = third.map(k => open(k))
  const everyone = [...all, other, ...thirds]
  await round(everyone)
  clock.t += 5
  const first = await own.submitAuthority(rotation(olds.map(s => s.identity)))
  clock.t += 5
  const second = await other.submitAuthority(rotation(third))
  for (let i = 0; i < 4; i++) await round(everyone, i === 0 ? 100 : SLACK + 10)
  const both = [first, second].map(r => (r as { factId: string }).factId)
  for (const r of everyone) expect(decided(r, both)).toEqual(['final', 'final'])
  clock.t += 10
  const later = clock.t
  expect(await own.submitAuthority(guest())).toMatchObject({ ok: true })
  for (let i = 0; i < 2; i++) await round([own, ...thirds])
  expect(through(own)).toBeGreaterThanOrEqual(later)
})

it('replicas agree whatever order the rotation, later writes and statements reach them in', async () => {
  const { clock, own, olds, youngs, open, round } = await log(people(4), people(4))
  const all = [own, ...olds, ...youngs]
  await round(all)
  clock.t += 5
  const ids: string[] = []
  const keep = async (r: ReturnType<LogSession['submitAuthority']>) => { ids.push((await r as { factId: string }).factId) }
  await keep(own.submitAuthority(guest()))
  clock.t += 5
  await keep(own.submitAuthority(rotation(youngs.map(s => s.identity))))
  clock.t += 5
  await keep(own.submitAuthority(guest()))
  for (let i = 0; i < 3; i++) await round(all)
  const facts = own.heldFacts('authority')!, statements = own.anchorStatements('authority')
  const turned = facts.filter(f => f.authorTime === clock.t - 3 * (SLACK + 10) - 5)
  expect(turned).toHaveLength(1)
  for (const order of ['facts first', 'statements first', 'rotation last', 'one by one'] as const) {
    const s = open(createLogIdentity())
    if (order === 'facts first') { await s.ingestPeerFacts('authority', facts); await s.ingestAnchors(statements) }
    if (order === 'statements first') { await s.ingestAnchors(statements); await s.ingestPeerFacts('authority', facts) }
    if (order === 'rotation last') { await s.ingestPeerFacts('authority', facts.filter(f => !turned.includes(f))); await s.ingestAnchors(statements); await s.ingestPeerFacts('authority', turned) }
    if (order === 'one by one') {
      for (const f of [...facts].reverse()) await s.ingestPeerFacts('authority', [f])
      for (const a of statements) await s.ingestAnchors([a])
    }
    expect([order, decided(s, ids), through(s)]).toEqual([order, ['final', 'final', 'final'], through(own)])
  }
})

it('through a service that only stores and relays: the replaced signers\' closing statements reach everyone', async () => {
  const clock = { t: 1_000_000 }, owner = createLogIdentity(), old = people(4), young = people(4)
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.t, autoAnchor: false })
  const genesis = await createLog(service, {
    creator: owner, createdAtMs: clock.t, finality: policyOf(old), domains: [{ domain: 'd', topics: ['list'], isDefaultDomain: true }],
    initialAuthority: [...old, ...young].flatMap(k => admitAs(k.publicKeyHex, 'writer')),
  })
  const open = (identity: Identity) => new LogSession({ logId: genesis.logId, genesis, identity, domains: genesis.domains, host: service, now: () => clock.t })
  const own = open(owner), olds = old.map(open), youngs = young.map(open)
  const round = async (sessions: readonly LogSession[]) => {
    clock.t += SLACK + 10
    for (let i = 0; i < 3; i++) for (const s of sessions) { await s.syncWithHost(); await s.publishAnchors(); await s.syncWithHost() }
  }
  const all = [own, ...olds, ...youngs]
  await round(all)
  const at = clock.t += 5
  expect(await own.submitAuthority(rotation(young))).toMatchObject({ ok: true })
  for (let i = 0; i < 2; i++) await round(all)
  for (const r of all) expect(through(r)).toBeGreaterThanOrEqual(at)
  const later = clock.t += 10
  expect(await own.submitAuthority(guest())).toMatchObject({ ok: true })
  for (let i = 0; i < 2; i++) await round([own, ...youngs])
  expect(through(own)).toBeGreaterThanOrEqual(later)
})

it('a service that is the notary closes its segment and hands over; one named by the rotation starts by itself', async () => {
  const clock = { t: 1_700_000_000_000 }, owner = createLogIdentity()
  for (const starts of [true, false]) {
    const notary = createLogIdentity(), device = createLogIdentity()
    const service = new LogService({ identity: notary, store: new MemoryBytesStore(), now: () => clock.t, autoAnchor: false })
    const from = starts ? notary : device, to = starts ? device : notary
    const genesis = await createLog(service, {
      creator: owner, createdAtMs: clock.t, finality: policyOf([from]), domains: [{ domain: 'd', topics: ['list'], isDefaultDomain: true }],
      initialAuthority: admitAs(device.publicKeyHex, 'writer'),
    })
    const [own, signer] = [owner, device].map(identity => new LogSession({ logId: genesis.logId, genesis, identity, domains: genesis.domains, host: service, now: () => clock.t }))
    const round = async () => {
      clock.t += SLACK + 10
      for (let i = 0; i < 3; i++) {
        await signer!.syncWithHost(); await signer!.publishAnchors(); await signer!.syncWithHost()
        await service.anchor()
        await own!.syncWithHost()
      }
    }
    await own!.syncWithHost()
    await round()
    clock.t += 5
    expect(await own!.submitAuthority(rotation([to]))).toMatchObject({ ok: true })
    for (let i = 0; i < 3; i++) await round()
    const later = clock.t += 5
    expect(await own!.submitAuthority(guest())).toMatchObject({ ok: true })
    for (let i = 0; i < 2; i++) await round()
    expect([starts, through(own!) >= later]).toEqual([starts, true])
  }
})

it('a device that starts from a checkpoint past the rotation follows the new signers, with nothing held of the old', async () => {
  const { clock, own, olds, youngs, open, round } = await log(people(1), people(1))
  const young = youngs.map(s => s.identity)
  await round([own, ...olds, ...youngs])
  clock.t += 5
  // The application domain changes signers at the same time: its first segment is as gone as the authority's
  expect(await own.submitAuthority([...rotation(young), { relation: 'domain_finality', domain: 'd', verifier: { verifier: 'anchor-quorum', policy: policyOf(young) } }])).toMatchObject({ ok: true })
  for (let i = 0; i < 3; i++) await round([own, ...olds, ...youngs])
  await own.authorCommand({ domain: 'd', topic: 'list', command: 'add', input: 'x' })
  for (let i = 0; i < 2; i++) await round([own, ...youngs])
  const candidates = []
  for (const domain of ['authority', 'd']) {
    const bundle = (await own.exportCheckpoint(domain))!
    const claim = signCheckpointClaim(own.identity, { picture: null, logId: own.logId, domain, throughMs: bundle.header.throughMs, stateRoot: bundle.stateRoot })
    const bytes = encodeCheckpointBundle(bundle)
    candidates.push({ checkpoint: { claim, stateRoot: bundle.stateRoot, throughMs: bundle.header.throughMs, bundle: { roots: [], bytes: bytes.byteLength } } as never, bundle: bytes })
  }
  const joiner = open(createLogIdentity())
  expect(await joiner.installCheckpoints(candidates)).toEqual({ installed: ['authority', 'd'], refused: [] })
  expect(joiner.heldFacts('authority')).toHaveLength(0)
  const cut = through(joiner)
  expect(cut).toBe(through(own))
  const later = clock.t += 10
  const written = await own.submitAuthority(guest()) as { factId: string }
  const { factId } = await own.authorCommand({ domain: 'd', topic: 'list', command: 'add', input: 'y' })
  for (let i = 0; i < 2; i++) {
    await round([own, ...youngs])
    // Only what lies past the checkpoint is sent to it: nothing the old signer signed
    for (const domain of ['authority', 'd']) {
      await joiner.ingestPeerFacts(domain, own.heldFacts(domain)!.filter(f => f.authorTime! > cut))
      await joiner.ingestAnchors(own.anchorStatements(domain).filter(s => youngs.some(y => y.identity.publicKeyHex === s.signer)))
    }
  }
  expect(through(joiner)).toBeGreaterThanOrEqual(later)
  expect([joiner.factStatus('authority', written.factId), joiner.factStatus('d', factId)]).toEqual(['final', 'final'])
})

it('an offline certificate follows the rotation from the genesis alone; the replaced signers certify nothing past it, unless a quorum of them hides it', async () => {
  const { clock, genesis, own, olds, youngs, round } = await log(people(4), people(4))
  const all = [own, ...olds, ...youngs], young = youngs.map(s => s.identity)
  await round(all)
  const before = own.heldFacts('authority')!
  const at = clock.t += 5
  expect(await own.submitAuthority([...rotation(young), { relation: 'domain_finality', domain: 'd', verifier: { verifier: 'anchor-quorum', policy: policyOf(young) } }])).toMatchObject({ ok: true })
  for (let i = 0; i < 3; i++) await round(all)
  clock.t += 5
  await own.submitAuthority(guest())
  const { factId } = await own.authorCommand({ domain: 'd', topic: 'list', command: 'add', input: 'x' })
  for (let i = 0; i < 2; i++) await round([own, ...youngs])
  const held = {
    genesis, authorityFacts: own.heldFacts('authority')!, facts: own.heldFacts('d')!,
    authorityStatements: own.anchorStatements('authority'), statements: own.anchorStatements('d'),
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const authority = await certifyDomain(cas, { ...held, domain: 'authority' })
  expect(authority.certificate.segments.map(s => s.from)).toEqual([null, at + 1])
  expect((await verifyFinalityCertificate(authority.certificate, cas)).cut).toEqual({ lane: 'authored-order', finalThroughMs: through(own) })
  const d = await certifyDomain(cas, { ...held, domain: 'd' })
  expect(d.accepted.has(factId)).toBe(true)
  expect(d.certificate.segments).toHaveLength(2)
  expect((await verifyFinalityCertificate(d.certificate, cas)).cut).toEqual({ lane: 'authored-order', finalThroughMs: own.finality('d').finalThroughMs })
  // Left out of the segments, or its signers changed
  for (const segments of [authority.certificate.segments.slice(0, 1), [authority.certificate.segments[0]!, { ...authority.certificate.segments[1]!, binding: authority.certificate.segments[0]!.binding }]]) {
    const forged = { ...authority.certificate, segments }
    await putFinalityCertificate(cas, forged)
    await expect(verifyFinalityCertificate(forged, cas)).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:binding')
  }

  // The old signers alone, sealing on and on over what they hold: nothing past the rotation is final by them
  const olders = olds.map(s => s.identity)
  const extended = held.authorityStatements.filter(s => olders.some(o => o.publicKeyHex === s.signer))
  for (const o of olders) {
    const tip = extended.filter(s => s.signer === o.publicKeyHex).sort((a, b) => a.seq - b.seq).at(-1)!
    extended.push(signAnchorStatement(o, { logId: genesis.logId, domain: 'authority', seq: tip.seq + 1, prev: anchorStatementHash(tip), atMs: clock.t + 100_000, covers: [] }))
  }
  const stale = await certifyDomain(cas, { ...held, domain: 'authority', authorityStatements: extended })
  expect(stale.certificate.cut).toEqual({ lane: 'authored-order', finalThroughMs: at })

  // A second chain of statements that never lists the rotation: a reader with the genesis alone cannot tell
  const chain = olders.map(o => signAnchorStatement(o, {
    logId: genesis.logId, domain: 'authority', seq: 0, prev: null, atMs: clock.t + 100_000, covers: [],
  }))
  const listed = held.authorityStatements.filter(s => s.atMs < at && olders.some(o => o.publicKeyHex === s.signer))
  const hidden = await certifyDomain(cas, {
    ...held, domain: 'authority', authorityFacts: before,
    authorityStatements: [...listed, ...olders.map((o, i) => {
      const tip = listed.filter(s => s.signer === o.publicKeyHex).sort((a, b) => a.seq - b.seq).at(-1)
      return tip === undefined ? chain[i]! : signAnchorStatement(o, { logId: genesis.logId, domain: 'authority', seq: tip.seq + 1, prev: anchorStatementHash(tip), atMs: clock.t + 100_000, covers: [] })
    })],
  })
  expect(hidden.certificate.segments).toHaveLength(1)
  expect((hidden.certificate.cut as { finalThroughMs: number }).finalThroughMs).toBeGreaterThan(at)
})

it('an offline certificate refuses a late rotation as the replicas do', async () => {
  const { clock, owner, genesis, own, olds, youngs, open, round } = await log(people(4), people(4))
  const away = open(owner), all = [own, ...olds, ...youngs]
  await round([...all, away])
  clock.t += 5
  const late = await away.submitAuthority(rotation(youngs.map(s => s.identity))) as { factId: string }
  clock.t += 500
  await own.submitAuthority(guest())
  for (let i = 0; i < 2; i++) await round(all)
  for (let i = 0; i < 2; i++) await round([...all, away])
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const made = await certifyDomain(cas, {
    genesis, domain: 'authority', authorityFacts: own.heldFacts('authority')!, facts: [], authorityStatements: own.anchorStatements('authority'), statements: [],
  })
  expect(made.accepted.has(late.factId)).toBe(false)
  expect(made.certificate.segments).toHaveLength(1)
  expect(made.certificate.cut).toEqual({ lane: 'authored-order', finalThroughMs: through(own) })
  await verifyFinalityCertificate(made.certificate, cas)
})

it('a log whose replaced signer was away waits at the rotation, and goes on when it comes back days later', async () => {
  const { clock, owner, own, olds, youngs, open, round } = await log(people(1), people(1))
  const all = [own, ...olds, ...youngs]
  await round(all)
  const at = clock.t += 5
  const turned = await own.submitAuthority(rotation(youngs.map(s => s.identity))) as { factId: string }
  await own.submitAuthority(guest())
  // The new signer signs for days, the old one nothing
  for (const s of [...olds, ...youngs]) await reconcilePeerSessions(own, s)
  const stopped = through(own)
  expect(stopped).toBeLessThan(at)
  for (let i = 0; i < 3; i++) await round([own, ...youngs], 86_400_000)
  expect(through(own)).toBe(stopped)
  const facts = own.heldFacts('authority')!, statements = own.anchorStatements('authority')
  const again = [owner, ...olds.map(s => s.identity), ...youngs.map(s => s.identity)].map(k => open(k))
  for (const s of again) { await s.ingestPeerFacts('authority', facts); await s.ingestAnchors(statements) }
  for (let i = 0; i < 2; i++) await round(again)
  for (const s of again) expect([through(s) > at, s.factStatus('authority', turned.factId)]).toEqual([true, 'final'])
})

it('a late rotation through a service that is the notary is refused by every device, and the service goes on signing', async () => {
  const clock = { t: 1_700_000_000_000 }, owner = createLogIdentity(), notary = createLogIdentity(), young = createLogIdentity()
  const service = new LogService({ identity: notary, store: new MemoryBytesStore(), now: () => clock.t, autoAnchor: false })
  const genesis = await createLog(service, {
    creator: owner, createdAtMs: clock.t, finality: policyOf([notary]), domains: [{ domain: 'd', topics: ['list'], isDefaultDomain: true }],
    initialAuthority: admitAs(young.publicKeyHex, 'writer'),
  })
  const open = (identity: Identity) => new LogSession({ logId: genesis.logId, genesis, identity, domains: genesis.domains, host: service, now: () => clock.t })
  const own = open(owner), named = open(young), away = open(owner)
  const round = async (...sessions: readonly LogSession[]) => {
    clock.t += SLACK + 10
    for (let i = 0; i < 3; i++) {
      for (const s of sessions) { await s.syncWithHost(); await s.publishAnchors(); await s.syncWithHost() }
      await service.anchor()
    }
    for (const s of sessions) await s.syncWithHost()
  }
  await round(own, named, away)
  const at = clock.t += 5
  clock.t += 500
  await own.submitAuthority(guest())
  for (let i = 0; i < 2; i++) await round(own, named)
  expect(through(own)).toBeGreaterThan(at)
  // Dated behind the cut, and taken by the service, which does not judge lateness
  const late = await away.submitAuthority(rotation([young]), { authorTimeMs: at }) as { factId: string }
  for (let i = 0; i < 2; i++) await round(own, named, away)
  const later = clock.t += 5
  const next = await own.submitAuthority(guest()) as { factId: string }
  for (let i = 0; i < 2; i++) await round(own)
  const fresh = open(createLogIdentity())
  for (const s of [own, named, away, fresh]) {
    await s.syncWithHost()
    expect([decided(s, [late.factId, next.factId]), through(s) >= later]).toEqual([['refused', 'final'], true])
  }
})

it('a device that starts from a checkpoint refuses a late rotation, dated before the checkpoint or after it', async () => {
  const { clock, own, olds, youngs, open, round } = await log(people(4), people(4))
  const all = [own, ...olds, ...youngs], young = youngs.map(s => s.identity)
  const away = [open(own.identity), open(own.identity)]
  await round([...all, ...away])
  // Two rotations written offline, one before the checkpoint's cut and one after it
  clock.t += 5
  const before = await away[0]!.submitAuthority(rotation(young)) as { factId: string }
  clock.t += 500
  await own.submitAuthority(guest())
  for (let i = 0; i < 2; i++) await round(all)
  const bundle = (await own.exportCheckpoint('authority'))!, bytes = encodeCheckpointBundle(bundle), cut = bundle.header.throughMs
  const claim = signCheckpointClaim(own.identity, { picture: null, logId: own.logId, domain: 'authority', throughMs: cut, stateRoot: bundle.stateRoot })
  clock.t += 5
  const after = await away[1]!.submitAuthority(rotation(young)) as { factId: string }
  clock.t += 500
  await own.submitAuthority(guest())
  for (let i = 0; i < 2; i++) await round(all)
  const joiner = open(createLogIdentity())
  const checkpoint = { claim, stateRoot: bundle.stateRoot, throughMs: cut, bundle: { roots: [], bytes: bytes.byteLength } } as never
  expect(await joiner.installCheckpoints([{ checkpoint, bundle: bytes }])).toEqual({ installed: ['authority'], refused: [] })
  await joiner.ingestPeerFacts('authority', own.heldFacts('authority')!.filter(f => f.authorTime! > cut))
  await joiner.ingestAnchors(own.anchorStatements('authority'))
  const reached = through(own)
  expect(through(joiner)).toBe(reached)
  // Both reach it now, and everyone else
  for (const s of away) for (const r of [joiner, own]) await reconcilePeerSessions(s, r)
  expect(joiner.factStatus('authority', before.factId)).not.toBe('final')
  expect(joiner.factStatus('authority', after.factId)).toBe('refused')
  const later = clock.t += 10
  const next = await own.submitAuthority(guest()) as { factId: string }
  // The named ones sign as they like: it is the old signers that decide
  for (let i = 0; i < 2; i++) await round([own, ...olds, joiner])
  expect([through(joiner) >= later, joiner.factStatus('authority', next.factId), joiner.factStatus('authority', after.factId)]).toEqual([true, 'final', 'refused'])
  expect(through(joiner)).toBe(through(own))
})

it('two of three close the authority: each of two losses is replaced, and those replaced, a sleeping replica and an old checkpoint change nothing', async () => {
  const { clock, owner, own, olds: [orderer, second, safe], youngs: [third, fourth], open, round } = await log(people(3), people(2)) as { olds: [LogSession, LogSession, LogSession]; youngs: [LogSession, LogSession] } & Awaited<ReturnType<typeof log>>
  const asleep = open(owner), all = [own, orderer, second, safe, third, fourth, asleep]
  await round(all)
  /** The next change of the authority, final under `sessions`. */
  const settled = async (sessions: readonly LogSession[], facts: Parameters<LogSession['submitAuthority']>[0]) => {
    clock.t += 10
    const at = clock.t, written = await own.submitAuthority(facts) as { ok: boolean; factId: string }
    expect(written.ok).toBe(true)
    for (let i = 0; i < 3; i++) await round(sessions)
    for (const s of sessions) expect(through(s)).toBeGreaterThanOrEqual(at)
    return written.factId
  }
  // The key in the safe is not needed in daily running
  const ids = [await settled([own, orderer, second], guest())]
  const bundle = (await own.exportCheckpoint('authority'))!, bytes = encodeCheckpointBundle(bundle)
  const { throughMs } = bundle.header

  // The orderer is lost, and its key goes on signing for a thief; then the second machine is lost, too
  ids.push(await settled([own, second, safe, third], rotation([third, second, safe].map(s => s.identity))))
  ids.push(await settled([own, second, third], guest()))
  ids.push(await settled([own, safe, third, fourth], rotation([third, fourth, safe].map(s => s.identity))))
  ids.push(await settled([own, third, fourth], guest()))
  const cut = through(own)

  // Both lost keys sign on: together they were a quorum once
  clock.t += 10
  const theirs = await second.submitAuthority(guest()) as { ok: boolean; factId?: string }
  for (let i = 0; i < 3; i++) await round([orderer, second])
  await reconcilePeerSessions(own, second)
  expect(through(own)).toBe(cut)
  expect(decided(own, ids)).toEqual(ids.map(() => 'final'))
  if (theirs.factId !== undefined) expect(own.factStatus('authority', theirs.factId)).not.toBe('final')

  // It meets the lost keys first, then the others
  await reconcilePeerSessions(asleep, second)
  await reconcilePeerSessions(asleep, own)
  // One that starts from before both changes follows them
  const joiner = open(createLogIdentity())
  const claim = signCheckpointClaim(owner, { picture: null, logId: own.logId, domain: 'authority', throughMs, stateRoot: bundle.stateRoot })
  expect(await joiner.installCheckpoints([{ checkpoint: { claim, stateRoot: bundle.stateRoot, throughMs, bundle: { roots: [], bytes: bytes.byteLength } } as never, bundle: bytes }])).toEqual({ installed: ['authority'], refused: [] })
  await joiner.ingestPeerFacts('authority', own.heldFacts('authority')!.filter(f => f.authorTime! > throughMs))
  await joiner.ingestAnchors(own.anchorStatements('authority'))
  for (const s of [asleep, joiner]) {
    expect(through(s)).toBe(cut)
    expect(decided(s, ids.slice(1))).toEqual(ids.slice(1).map(() => 'final'))
  }
  // And all go on together
  await settled([own, third, fourth, asleep, joiner], guest())
})
