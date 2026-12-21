import { utf8 } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { attestationMessage, PAGE_REPLAY_CAS_REF, QuickJsSandbox } from '@chronolog/materializer'
import { signMLDSA65Sync } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, computeCasHash, decodeCasNode, encodeCasNode, parseCasRef } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'
import { PAGE_OUTBOX_TOPIC, pageConsentProjection } from './log-observations.js'
import { attestersAt, authoredOrder, createPageObservation, decodePageObservationPacket, encodePageObservationPacket, verifyPageObservation, type PageObservationPacket, type PageAttestedCertificate, type PageReplayCertificate, type PageSequenceReplayCertificate } from './page-observation.js'

const SECRET = 'ab'.repeat(32)
const POLL = `export default {
  reduce(state, tx) {
    const v = tx.payload
    if (v === null || typeof v !== 'object' || typeof v.choice !== 'string') return { ok: false, code: 'poll:invalid' }
    const votes = { ...((state && state.votes) || {}) }
    votes[tx.author.slice(0, 16)] = v.choice
    return { ok: true, state: { votes } }
  },
  query(state, input) {
    const tally = {}
    for (const c of Object.values((state && state.votes) || {})) tally[c] = (tally[c] || 0) + 1
    return input && input.kind === 'tally' ? tally : state
  },
}`
const TALLY = { kind: 'query', topic: 'votes', input: { kind: 'tally' } } as const

const opened: { close(): Promise<void> }[] = []
afterEach(async () => { for (const s of opened.splice(0).reverse()) await s.close().catch(() => undefined) })

/** A page whose `poll` domain (public, or private under SECRET) runs POLL on `votes`, plus a public `outbox` domain. */
async function page(service: LogService, options: { readonly private?: boolean } = {}) {
  const owner = createLogIdentity(), voter = createLogIdentity()
  const key = generateEpochKey()
  const label = options.private === true ? SECRET : 'public'
  const genesis = await createLog(service, {
    creator: owner,
    domains: [
      { domain: 'outbox', isDefaultDomain: true, topics: [] },
      { domain: 'poll', privacy: { content: options.private === true ? { group: label } : 'public' }, isDefaultDomain: false, topics: ['votes'] },
    ],
    // Its members are the owner and a writer: both hold the private group
    ...(options.private === true ? { initialGroups: [groupEpoch(SECRET, key)] } : {}),
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  if (options.private === true) setup.setGroupKey(SECRET, 1, key)
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(POLL), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'poll', topic: 'votes', module, initialState: {} })).ok).toBe(true)
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: voter.publicKeyHex, role: 'writer' })
  const open = async (identity: typeof owner, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: service, store, syncIntervalMs: 0 })
    if (options.private === true) app.session.setGroupKey(SECRET, 1, key)
    await app.sync()
    opened.push(app)
    return app
  }
  const ownerStore = new MemoryBytesStore()
  return { genesis, ownerIdentity: owner, voterIdentity: voter, ownerStore, open, owner: await open(owner, ownerStore), voter: await open(voter) }
}

async function vote(app: LogApplicationSession, choice: string) {
  const op = await app.submit({ updates: [{ topic: 'votes', command: 'vote', input: { choice } }] })
  expect((await op.materialized()).outcome).toBe('accepted')
  await app.sync()
}

const replaceNode = (packet: PageObservationPacket, hash: string, bytes: Uint8Array): PageObservationPacket =>
  ({ ...packet, nodes: packet.nodes.map(n => n.hash === hash ? { hash, bytes } : n) })

describe('verified observations between page logs', () => {
  it('shares a verified result from a public page, rejects tampering and coverage mismatches, and orders knowledge', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service)
    const target = await page(service)
    await vote(source.owner, 'yes')
    await vote(source.voter, 'no')
    await vote(source.owner, 'no')
    await source.owner.sync()

    await source.owner.observations.defineExport({ name: 'tally', domain: 'poll', projection: TALLY })
    // Without the source's signed consent a receiver refuses the result
    const unconsented = await source.owner.observations.share('tally')
    expect(unconsented.certificate.consent).toBeUndefined()
    await expect(target.owner.observations.receive(unconsented)).rejects.toThrow('PAGE_OBSERVATION_NOT_CONSENTED')
    await source.owner.outbox.install('outbox')
    // Consent names recipients: another page's consent does not cover this one
    await source.owner.observations.consent('tally', ['ab'.repeat(32)])
    await expect(target.owner.observations.receive(await source.owner.observations.share('tally'))).rejects.toThrow('PAGE_OBSERVATION_NOT_CONSENTED')
    // Only an administrator declares consent (the outbox program checks it on the log)
    await source.voter.sync()
    await source.voter.observations.defineExport({ name: 'tally', domain: 'poll', projection: TALLY })
    await expect(source.voter.observations.consent('tally', '*')).rejects.toThrow(/PAGE_OUTBOX_REJECTED:.*administrator_only/u)
    expect(await source.owner.observations.consent('tally', '*')).toMatchObject({ name: 'tally', to: '*' })
    const packet = await source.owner.observations.share('tally')
    expect(packet.certificate).toMatchObject({ format: 'chronolog-page-observation/v1', source: source.genesis.logId, result: { present: true, value: { no: 2 } } })
    expect(packet.certificate.consent).toMatch(/^cas:sha256-/u)

    // An outsider: nothing but the packet (through its text form), no session, no service
    const outsider = await verifyPageObservation(decodePageObservationPacket(encodePageObservationPacket(packet)))
    expect(outsider).toMatchObject({ source: source.genesis.logId, domain: 'poll', evidence: 'replay', result: { present: true, value: { no: 2 } }, consent: { name: 'tally', to: '*' } })
    // A consent replay for another export, or a forged consent value, is refused
    const otherConsent = await source.owner.observations.prepare({ domain: 'outbox', projection: pageConsentProjection('other') })
    const forged = await createPageObservation({ genesis: source.genesis, domain: 'poll', projection: TALLY, authority: source.owner.session.heldFacts('authority')!,
      facts: source.owner.session.heldFacts('poll')!, programCas: source.owner.cas, sandbox: new QuickJsSandbox(), consent: otherConsent })
    await expect(verifyPageObservation(forged)).rejects.toThrow(/PAGE_OBSERVATION_CONSENT_(WITHDRAWN|MISMATCH)/u)
    // Coverage: every authority fact and every vote, accepted or not
    expect(outsider.coverage.count).toBe(packet.certificate.coverage && 'count' in packet.certificate.coverage ? packet.certificate.coverage.count : -1)
    expect(outsider.coverage.ids.length).toBeGreaterThanOrEqual(3 + 2)

    // The receiving page keeps it as evidence of the source, under a connection naming what it expects
    await target.owner.observations.connect({ name: 'poll', source: source.genesis.logId, domain: 'poll', projection: TALLY })
    expect((await target.owner.observations.get('poll')).status).toBe('pending')
    await target.owner.observations.receive(packet)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'verified', result: { present: true, value: { no: 2 } }, evidence: 'replay' })

    // Tampering: a changed result, a changed count, a changed fact byte, a swapped genesis
    const certificate = packet.certificate as PageReplayCertificate
    await expect(verifyPageObservation({ ...packet, certificate: { ...certificate, result: { present: true, value: { yes: 2 } } } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    await expect(verifyPageObservation({ ...packet, certificate: { ...certificate, coverage: { ...certificate.coverage, count: certificate.coverage.count - 1 } } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    const factNode = packet.nodes.find(n => n.bytes.byteLength > 5000)!
    const flipped = factNode.bytes.slice()
    flipped[flipped.length - 10]! ^= 1
    await expect(verifyPageObservation(replaceNode(packet, factNode.hash, flipped))).rejects.toThrow(/CAS_NODE_HASH_MISMATCH/u)
    const other = target.genesis
    const otherGenesis = encodeCasNode(encodeKernelCbor(other), [])
    const swapped = { ...packet, nodes: [...packet.nodes, { hash: computeCasHash(encodeKernelCbor(other), []), bytes: otherGenesis }],
      certificate: { ...certificate, page: { ...certificate.page, genesisRef: `cas:sha256-${computeCasHash(encodeKernelCbor(other), [])}` } } }
    await expect(verifyPageObservation(swapped)).rejects.toThrow('PAGE_OBSERVATION_SOURCE_MISMATCH')
    expect((decodeKernelCbor(encodeKernelCbor(source.genesis)) as { logId: string }).logId).toBe(source.genesis.logId)

    // A certificate over fewer facts: verified, but behind what the target knows, and its result
    // can't be passed off as the full set's
    const authority = source.owner.session.heldFacts('authority')!, facts = source.owner.session.heldFacts('poll')!
    const consent = await source.owner.observations.prepare({ domain: 'outbox', projection: pageConsentProjection('tally') })
    const older = await createPageObservation({ genesis: source.genesis, domain: 'poll', projection: TALLY, authority, facts: facts.slice(0, -1),
      programCas: source.owner.cas, sandbox: new QuickJsSandbox(), consent })
    expect(older.certificate.result.value).not.toEqual({ no: 2 })
    const olderCertificate = older.certificate as typeof certificate
    await expect(verifyPageObservation({ ...older, certificate: { ...olderCertificate, result: certificate.result } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    await target.owner.observations.receive(older)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'verified', result: { value: { no: 2 } } })
    // A device that only has the older certificate sees it as verified; once it learns the newer one, the older is behind
    const fresh = await page(service)
    await fresh.owner.observations.connect({ name: 'poll', source: source.genesis.logId, domain: 'poll', projection: TALLY })
    await fresh.owner.observations.receive(older)
    expect((await fresh.owner.observations.get('poll')).result?.value).toEqual(older.certificate.result.value)
    await fresh.owner.observations.receive(packet)
    expect(await fresh.owner.observations.get('poll')).toMatchObject({ status: 'verified', result: { value: { no: 2 } } })
    // A connection expecting another projection or domain ignores it
    await fresh.owner.observations.connect({ name: 'raw', source: source.genesis.logId, domain: 'poll', projection: { kind: 'json-path', topic: 'votes', path: [] } })
    expect((await fresh.owner.observations.get('raw')).status).toBe('pending')
  }, 180_000)

  it('delivers through the source log\'s outbox and follows it incrementally, peer to peer over page logs', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service)
    const target = await page(service)
    await vote(source.voter, 'yes')
    await source.owner.outbox.install('outbox')
    await source.owner.observations.defineExport({ name: 'tally', domain: 'poll', projection: TALLY })
    await expect(source.owner.outbox.send('tally', target.genesis.logId)).rejects.toThrow('PAGE_OUTBOX_NOT_CONSENTED')
    await source.owner.observations.consent('tally', [target.genesis.logId])
    const sent = await source.owner.outbox.send('tally', target.genesis.logId)
    expect((await source.owner.outbox.deliveries(target.genesis.logId)).map(d => d.certificate)).toEqual([sent.certificate])

    await target.owner.observations.connect({ name: 'poll', source: source.genesis.logId, domain: 'poll', projection: TALLY })
    // The follower reads the source log (any reader can) and verifies locally; nothing comes from the service but bytes
    const follower = await target.owner.observations.follow({ genesis: source.genesis, host: service })
    expect(follower.rejected.size).toBe(0)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'verified', result: { value: { yes: 1 } } })

    await vote(source.owner, 'yes')
    await source.owner.outbox.send('tally', target.genesis.logId)
    expect(await follower.poll()).toBe(1)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'verified', result: { value: { yes: 2 } } })
    await follower.stop()
    expect(target.owner.session.domainOfTopic(PAGE_OUTBOX_TOPIC)).toBeUndefined()

    // Evidence survives a restart and is verified again from the stored packets
    await target.owner.close()
    const reopened = await target.open(target.ownerIdentity, target.ownerStore)
    expect((await reopened.observations.evidence()).length).toBe(2)
    expect(await reopened.observations.get('poll')).toMatchObject({ status: 'verified', result: { value: { yes: 2 } } })
  }, 180_000)

  it('takes a delivery whose content could not be read on a later poll, and keeps a taken one taken', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service)
    const target = await page(service)
    await vote(source.voter, 'yes')
    await source.owner.outbox.install('outbox')
    await source.owner.observations.defineExport({ name: 'tally', domain: 'poll', projection: TALLY })
    await source.owner.observations.consent('tally', [target.genesis.logId])
    await target.owner.observations.connect({ name: 'poll', source: source.genesis.logId, domain: 'poll', projection: TALLY })
    // The follower's store cannot produce the packet's root while `unreadable` names it (its source host down)
    class FlakyCas extends ContentAddressedStore {
      unreadable: string | null = null
      override async get(...args: Parameters<ContentAddressedStore['get']>): ReturnType<ContentAddressedStore['get']> {
        return args[0] === this.unreadable ? null : super.get(...args)
      }
    }
    const store = new MemoryBytesStore()
    const cas = new FlakyCas({ store })
    const follower = await target.owner.observations.follow({ genesis: source.genesis, host: service, store, cas })
    const sent = await source.owner.outbox.send('tally', target.genesis.logId)
    cas.unreadable = parseCasRef(sent.certificate)
    expect(await follower.poll()).toBe(0)
    expect(follower.rejected.has(sent.certificate)).toBe(true)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'pending' })
    // Readable again: the next poll takes it (before the fix it stayed seen, and was lost)
    cas.unreadable = null
    expect(await follower.poll()).toBe(1)
    expect(follower.rejected.has(sent.certificate)).toBe(false)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'verified', result: { value: { yes: 1 } } })
    // A delivery taken is not taken again
    expect(await follower.poll()).toBe(0)
    await follower.stop()
  }, 180_000)

  it('follows a source with a key-group domain by reading its public domains only, as any visitor can', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service, { private: true })
    const target = await page(service)
    await vote(source.voter, 'blue')
    await source.owner.outbox.install('outbox')
    // The follower's reader is no member of the source: the service refuses it the private `poll` domain
    const pulled: string[] = []
    const host = new Proxy(service, { get(target, key) {
      const value = Reflect.get(target, key, target)
      if (key !== 'pullAfter' || typeof value !== 'function') return typeof value === 'function' ? value.bind(target) : value
      return (logId: string, domain: string, ...rest: unknown[]) => { pulled.push(domain); return value.call(target, logId, domain, ...rest) }
    } })
    const follower = await target.owner.observations.follow({ genesis: source.genesis, host })
    expect(await follower.poll()).toBe(0)
    expect(follower.rejected.size).toBe(0)
    expect(pulled).toContain('outbox')
    expect(pulled).not.toContain('poll')
    await follower.stop()
  }, 180_000)

  it('shares from a private domain by disclosing its inner facts to the recipient only', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service, { private: true })
    const target = await page(service)
    await vote(source.owner, 'red')
    await vote(source.voter, 'blue')
    await vote(source.voter, 'red')
    await source.owner.observations.defineExport({ name: 'tally', domain: 'poll', projection: TALLY })
    await source.owner.outbox.install('outbox')
    await source.owner.observations.consent('tally', [target.genesis.logId])
    // A replay is its only evidence, and it discloses the inner facts: made only when the owner asks
    await expect(source.owner.observations.share('tally')).rejects.toThrow('PAGE_OBSERVATION_REPLAY_UNASKED')
    const packet = await source.owner.observations.share('tally', { evidence: 'replay' })
    expect(packet.certificate.result.value).toEqual({ red: 2 })
    await target.owner.observations.connect({ name: 'poll', source: source.genesis.logId, domain: 'poll', projection: TALLY })
    await target.owner.observations.receive(packet)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'verified', result: { value: { red: 2 } } })
    // The outbox would publish the inner facts as public content: refused
    await expect(source.owner.outbox.send('tally', target.genesis.logId)).rejects.toThrow('PAGE_OUTBOX_PRIVATE_REPLAY')
  }, 180_000)
})

describe('a session reads a key-group domain only as a reader of the log', () => {
  it('a visitor never asks for the group domain; once admitted, it reads it', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service, { private: true })
    await vote(source.voter, 'blue')
    const pulled: string[] = []
    const host = new Proxy(service, { get(target, key) {
      const value = Reflect.get(target, key, target)
      if (key !== 'pullAfter' || typeof value !== 'function') return typeof value === 'function' ? value.bind(target) : value
      return (logId: string, domain: string, ...rest: unknown[]) => { pulled.push(domain); return value.call(target, logId, domain, ...rest) }
    } })
    const visitor = createLogIdentity()
    const session = new LogSession({ logId: source.genesis.logId, identity: visitor, host, domains: source.genesis.domains,
      modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox: new QuickJsSandbox() } })
    await session.bootFromHost()
    const synced = await session.syncWithHost()
    expect(pulled).toContain('outbox')
    expect(pulled).not.toContain('poll')
    expect(synced.rejected.filter(r => r.code === 'PULL_UNAUTHORIZED')).toEqual([])
    // Admitted as a writer (a reader of the log), the next sync reads the group's domain
    await admitPrincipal(service, source.genesis.logId, { admitter: source.ownerIdentity, principalHex: visitor.publicKeyHex, role: 'writer' })
    pulled.length = 0
    expect((await session.syncWithHost()).rejected).toEqual([])
    expect(pulled).toContain('poll')
    await session.flush()
  }, 180_000)
})

/** Each voter's last ballot, tallied: the verified-poll program, over the signed facts themselves. */
const LAST_BALLOTS = {
  profile: { kind: 'signed-updates' },
  filter: { op: 'and', args: [
    { op: 'eq', left: { op: 'field', path: ['topic'] }, right: { op: 'literal', value: 'votes' } },
    { op: 'eq', left: { op: 'field', path: ['command'] }, right: { op: 'literal', value: 'vote' } },
  ] },
  distinct: { op: 'field', path: ['author'] },
  output: { kind: 'tally', key: { op: 'field', path: ['input', 'choice'] } },
} as const
const SEQUENCE = { kind: 'page-sequence', program: LAST_BALLOTS } as const

describe('page-sequence programs verified by replay (Tier R)', () => {
  it('replays a public poll\'s program from its signed facts, delivers it through the outbox, and rejects a changed statement', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service)
    const target = await page(service)
    await vote(source.owner, 'yes')
    await vote(source.voter, 'no')
    await vote(source.voter, 'yes')
    await source.owner.observations.defineExport({ name: 'tally', domain: 'poll', projection: SEQUENCE })
    // No proof attached and a public domain: the packet is a replay of the domain's signed facts
    const packet = await source.owner.observations.share('tally')
    const certificate = packet.certificate as PageSequenceReplayCertificate
    expect(certificate).toMatchObject({ page: { profile: 'page-sequence-replay/v1', domain: 'poll', programRef: PAGE_REPLAY_CAS_REF }, result: { present: true, value: { yes: 2 } } })
    const verdict = await verifyPageObservation(decodePageObservationPacket(encodePageObservationPacket(packet)), { source: source.genesis.logId })
    expect(verdict).toMatchObject({ evidence: 'replay', domain: 'poll', result: { present: true, value: { yes: 2 } } })
    expect(verdict.coverage.count).toBe(3)

    const verify = (c: PageSequenceReplayCertificate) => verifyPageObservation({ certificate: c, nodes: packet.nodes })
    await expect(verify({ ...certificate, result: { present: true, value: { yes: 3 } } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    await expect(verify({ ...certificate, coverage: { ...certificate.coverage, count: 2 } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    // Every ballot, not each voter's last, is another statement
    const { distinct: _distinct, ...everyBallot } = LAST_BALLOTS
    await expect(verify({ ...certificate, projection: { kind: 'page-sequence', program: everyBallot } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    // Only the pinned replay module evaluates it
    await expect(verify({ ...certificate, page: { ...certificate.page, programRef: `cas:sha256-${'0'.repeat(64)}` } })).rejects.toThrow('PAGE_OBSERVATION_INVALID')
    // A fact dropped from the manifest: the facts no longer match the certificate
    const manifest = packet.nodes.find(n => `cas:sha256-${n.hash}` === certificate.page.factsRef)!
    const m = JSON.parse(new TextDecoder().decode(decodeCasNode(manifest.bytes).bytes)) as { facts: string[] }
    const shorter = { ...m, facts: m.facts.slice(1) }
    const node = encodeCasNode(utf8(JSON.stringify(shorter)), [...new Set(shorter.facts)].sort())
    const hash = computeCasHash(utf8(JSON.stringify(shorter)), [...new Set(shorter.facts)].sort())
    await expect(verifyPageObservation({ certificate: { ...certificate, page: { ...certificate.page, factsRef: `cas:sha256-${hash}` } }, nodes: [...packet.nodes, { hash, bytes: node }] }))
      .rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')

    await source.owner.outbox.install('outbox')
    await source.owner.observations.consent('tally', [target.genesis.logId])
    const sent = await source.owner.outbox.send('tally', target.genesis.logId)
    await target.owner.observations.connect({ name: 'poll', source: source.genesis.logId, domain: 'poll', projection: SEQUENCE })
    const follower = await target.owner.observations.follow({ genesis: source.genesis, host: service })
    expect(follower.rejected.size).toBe(0)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'verified', evidence: 'replay', certificate: sent.certificate, result: { value: { yes: 2 } } })
    await follower.stop()
  }, 180_000)

  it('replays a private domain\'s program only when asked, and never publishes it through the outbox', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service, { private: true })
    const target = await page(service)
    await vote(source.owner, 'yes')
    await vote(source.voter, 'no')
    await source.owner.observations.defineExport({ name: 'tally', domain: 'poll', projection: SEQUENCE })
    await expect(source.owner.observations.share('tally')).rejects.toThrow('PAGE_OBSERVATION_PROOF_UNAVAILABLE')
    const packet = await source.owner.observations.share('tally', { evidence: 'replay' })
    expect(await verifyPageObservation(packet)).toMatchObject({ evidence: 'replay', result: { value: { yes: 1, no: 1 } } })
    await source.owner.outbox.install('outbox')
    await source.owner.observations.consent('tally', [target.genesis.logId])
    await expect(source.owner.outbox.send('tally', target.genesis.logId, { evidence: 'replay' })).rejects.toThrow('PAGE_OUTBOX_PRIVATE_REPLAY')
  }, 180_000)
})

describe('proved exports (evidence: proof)', () => {
  for (const isPrivate of [false, true]) {
    it(`a proved export of a ${isPrivate ? 'private' : 'public'} domain is never replayed, even when asked and before a proof is attached; ${isPrivate ? 'nor is the private domain it covers' : 'its domain\'s other exports still replay'}`, async () => {
      const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const source = await page(service, { private: isPrivate })
      await vote(source.owner, 'yes')
      await vote(source.voter, 'no')
      const observations = source.owner.observations
      await expect(observations.defineExport({ name: 'raw', domain: 'poll', projection: TALLY, evidence: 'proof' })).rejects.toThrow('PAGE_OBSERVATION_EVIDENCE_INVALID')
      // Before the declaration, the owner may replay the domain when it asks (`prepare`, `share`)
      expect((await observations.prepare({ domain: 'poll', projection: TALLY })).certificate.result.value).toEqual({ yes: 1, no: 1 })
      await observations.defineExport({ name: 'open-tally', domain: 'poll', projection: SEQUENCE })
      expect((await observations.share('open-tally', { evidence: 'replay' })).certificate.result.value).toEqual({ yes: 1, no: 1 })
      expect(await observations.defineExport({ name: 'tally', domain: 'poll', projection: SEQUENCE, evidence: 'proof' })).toMatchObject({ evidence: 'proof' })
      expect((await observations.exports()).find(e => e.name === 'tally')).toMatchObject({ evidence: 'proof' })
      // Refused by name before a fact is read: no replay ever starts
      const read = vi.spyOn(source.owner.session, 'heldFacts')
      for (const options of [{ evidence: 'replay' }, { evidence: 'replay', final: true }] as const) {
        await expect(observations.share('tally', options)).rejects.toThrow('PAGE_OBSERVATION_REPLAY_REFUSED')
      }
      // Unasked, it looks for its proof, even on a public domain where an export without one replays
      await expect(observations.share('tally')).rejects.toThrow('PAGE_OBSERVATION_PROOF_UNAVAILABLE')
      if (isPrivate) await expect(observations.prepare({ domain: 'poll', projection: TALLY })).rejects.toThrow('PAGE_OBSERVATION_REPLAY_REFUSED')
      expect(read).not.toHaveBeenCalled()
      read.mockRestore()
      // A public domain's facts are anyone's to read: its other exports and replays go on
      if (!isPrivate) expect((await observations.share('open-tally')).certificate.result.value).toEqual({ yes: 1, no: 1 })
    }, 180_000)
  }
})

describe('page-sequence results attested by members (Tier A)', () => {
  it('a secret poll\'s tally, attested by the quorum its log declares, verifies without a ballot and reaches the receiver', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service, { private: true })
    const target = await page(service)
    await vote(source.owner, 'yes')
    await vote(source.voter, 'no')
    await source.voter.sync()
    await source.owner.sync()
    await source.owner.observations.defineExport({ name: 'tally', domain: 'poll', projection: SEQUENCE })
    await source.voter.observations.defineExport({ name: 'tally', domain: 'poll', projection: SEQUENCE })
    await source.owner.outbox.install('outbox')
    // Without a declared quorum there is nothing to attest against
    await source.owner.observations.consent('tally', [target.genesis.logId])
    await expect(source.owner.observations.share('tally', { evidence: 'attested' }).then(p => verifyPageObservation(p))).rejects.toThrow('PAGE_OBSERVATION_ATTESTATION_UNDECLARED')
    await source.owner.observations.consent('tally', [target.genesis.logId], { quorum: 2 })
    const digest = await source.owner.observations.attest('tally')
    // Attesting the same statement again writes nothing
    const outbox = source.owner.session.domainOfTopic('chronolog.outbox')!
    const written = source.owner.session.heldFacts(outbox)!.length
    expect(await source.owner.observations.attest('tally')).toBe(digest)
    expect(source.owner.session.heldFacts(outbox)!.length).toBe(written)
    // One attestation of two: not delivered
    await expect(source.owner.observations.share('tally', { evidence: 'attested' }).then(p => verifyPageObservation(p))).rejects.toThrow('ATTEST_QUORUM_REFUSED:quorum_not_met')
    await expect(source.owner.outbox.send('tally', target.genesis.logId, { evidence: 'attested' })).rejects.toThrow('ATTEST_QUORUM_REFUSED:quorum_not_met')
    await source.voter.sync()
    expect(await source.voter.observations.attest('tally')).toBe(digest)
    await source.owner.sync()
    const packet = await source.owner.observations.share('tally', { evidence: 'attested' })
    const verdict = await verifyPageObservation(decodePageObservationPacket(encodePageObservationPacket(packet)))
    expect(verdict).toMatchObject({ evidence: 'attested', result: { present: true, value: { yes: 1, no: 1 } }, consent: { quorum: 2 } })
    expect(verdict.coverage.count).toBe(2)
    // No ballot travels: the packet holds no fact of the poll domain
    const ballots = source.owner.session.heldFacts('poll')!.map(f => encodeKernelCbor(f.signature).subarray(0, 64))
    expect(packet.nodes.some(n => ballots.some(b => Buffer.from(n.bytes).includes(Buffer.from(b))))).toBe(false)

    const certificate = packet.certificate as PageAttestedCertificate
    const verify = (c: PageAttestedCertificate) => verifyPageObservation({ certificate: c, nodes: packet.nodes })
    await expect(verify({ ...certificate, result: { present: true, value: { yes: 2 } } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    // A signer who may not read the domain does not count, even with a valid signature
    const stranger = createLogIdentity()
    const content = (ref: string) => decodeCasNode(packet.nodes.find(n => `cas:sha256-${n.hash}` === ref)!.bytes).bytes
    const statement = content(certificate.page.statementRef)
    const attestations = decodeKernelCbor(content(certificate.page.attestationsRef)) as { key: Uint8Array; signature: Uint8Array }[]
    const forged = encodeKernelCbor([attestations[0]!, { key: stranger.publicKey, signature: signMLDSA65Sync(stranger.signingSeed, attestationMessage(statement)) }])
    const forgedHash = computeCasHash(forged, [])
    await expect(verifyPageObservation({ certificate: { ...certificate, page: { ...certificate.page, attestationsRef: `cas:sha256-${forgedHash}` } },
      nodes: [...packet.nodes, { hash: forgedHash, bytes: encodeCasNode(forged, []) }] })).rejects.toThrow('ATTEST_QUORUM_REFUSED:ineligible_signer')

    const sent = await source.owner.outbox.send('tally', target.genesis.logId, { evidence: 'attested' })
    await target.owner.observations.connect({ name: 'poll', source: source.genesis.logId, domain: 'poll', projection: SEQUENCE })
    const follower = await target.owner.observations.follow({ genesis: source.genesis, host: service })
    expect(follower.rejected.size).toBe(0)
    expect(await target.owner.observations.get('poll')).toMatchObject({ status: 'verified', evidence: 'attested', certificate: sent.certificate, result: { value: { yes: 1, no: 1 } } })
    await follower.stop()
  }, 240_000)
})

describe('an attestation that cannot count does not keep the members\' from being delivered (Tier A)', () => {
  // Keys are 3904 hex characters: compare and print their first 16
  const tag = (hex: string) => hex.slice(0, 16)
  const hexOf = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex')
  const certificateOf = (packet: PageObservationPacket) => packet.certificate as PageAttestedCertificate
  const content = (packet: PageObservationPacket, ref: string) => decodeCasNode(packet.nodes.find(n => `cas:sha256-${n.hash}` === ref)!.bytes).bytes
  const statementOf = (packet: PageObservationPacket) => content(packet, certificateOf(packet).page.statementRef)
  const signersOf = (packet: PageObservationPacket) =>
    (decodeKernelCbor(content(packet, certificateOf(packet).page.attestationsRef)) as { key: Uint8Array }[]).map(a => tag(hexOf(a.key)))

  /**
   * A secret poll of two members (the owner and a voter) whose log declares `quorum`, a key that may
   * write the outbox but is no member (it reads nothing of the poll), and a third member who may
   * attest (`rogue`) and will post a signature that does not verify. Both sort before the two
   * members, so a certificate that took its signers in order would take them first.
   */
  async function pollWithOutsider(quorum: number) {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const source = await page(service, { private: true })
    await vote(source.owner, 'yes')
    await vote(source.voter, 'no')
    await source.voter.sync()
    await source.owner.sync()
    for (const app of [source.owner, source.voter]) await app.observations.defineExport({ name: 'tally', domain: 'poll', projection: SEQUENCE })
    await source.owner.outbox.install('outbox')
    await source.owner.observations.consent('tally', '*', { quorum })
    const members = [source.ownerIdentity.publicKeyHex, source.voterIdentity.publicKeyHex].sort()
    let outsider = createLogIdentity()
    while (outsider.publicKeyHex >= members[0]!) outsider = createLogIdentity()
    // A member of the page that may write but not read: the outbox takes its signature, the poll's key group is not its
    await source.owner.defineRole('poster', { label: 'Poster', caps: ['write'] })
    await source.owner.admitMember({ principalHex: outsider.publicKeyHex, role: 'poster' })
    const stranger = await LogApplicationSession.open({ genesis: source.genesis, identity: outsider, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    opened.push(stranger)
    await stranger.sync()
    let rogue = createLogIdentity()
    while (rogue.publicKeyHex >= members[0]!) rogue = createLogIdentity()
    await source.owner.admitMember({ principalHex: rogue.publicKeyHex, role: 'writer' })
    const rogueApp = await LogApplicationSession.open({ genesis: source.genesis, identity: rogue, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    opened.push(rogueApp)
    await rogueApp.sync()
    const attest = async (app: LogApplicationSession) => {
      await app.sync()
      const digest = await app.observations.attest('tally')
      await source.owner.sync()
      return digest
    }
    /** What any writer of the outbox can do once the statement is public: post a signature for it. */
    const post = async (app: LogApplicationSession, digest: string, signature: Uint8Array) => {
      const op = await app.submit({ updates: [{ topic: PAGE_OUTBOX_TOPIC, command: 'attest', input: { name: 'tally', statement: digest, signature: Buffer.from(signature).toString('base64') } }] })
      expect((await op.materialized()).outcome).toBe('accepted')
      await app.sync()
      await source.owner.sync()
    }
    const outsiderAttests = async (statement: Uint8Array, digest: string) => {
      const signature = signMLDSA65Sync(outsider.signingSeed, attestationMessage(statement))
      await post(stranger, digest, signature)
      return signature
    }
    /** A member's post that is well formed and does not verify: a signature of another statement. */
    const rogueAttests = async (digest: string) => {
      const signature = signMLDSA65Sync(rogue.signingSeed, attestationMessage(utf8('another statement')))
      await post(rogueApp, digest, signature)
      return signature
    }
    return { source, members, outsider, rogue, attest, outsiderAttests, rogueAttests }
  }

  it('k members and one non-member attest: the certificate lists the members only, verified attested', async () => {
    const { source, members, outsider, attest, outsiderAttests } = await pollWithOutsider(2)
    const digest = await attest(source.owner)
    // The statement is public in any packet: the outsider signs it, then the second member attests
    await outsiderAttests(statementOf(await source.owner.observations.share('tally', { evidence: 'attested' })), digest)
    expect(await attest(source.voter)).toBe(digest)
    // The outbox holds all three signatures, the outsider's first
    const posted = await source.owner.query<{ key: string }[]>(PAGE_OUTBOX_TOPIC, { attestations: 'tally', statement: digest })
    expect(posted.map(a => tag(a.key))).toEqual([outsider.publicKeyHex, ...members].map(tag))

    const packet = await source.owner.observations.share('tally', { evidence: 'attested' })
    expect(signersOf(packet)).toEqual(members.map(tag))
    const verdict = await verifyPageObservation(decodePageObservationPacket(encodePageObservationPacket(packet)))
    expect(verdict).toMatchObject({ evidence: 'attested', result: { present: true, value: { yes: 1, no: 1 } }, consent: { quorum: 2 } })
    // It is delivered, not refused for the outsider's signature
    expect(await source.owner.outbox.send('tally', '*', { evidence: 'attested' })).toMatchObject({ certificate: expect.stringMatching(/^cas:sha256-/u) })

    // No more signers than the log's quorum asks are carried
    await source.owner.observations.consent('tally', '*', { quorum: 1 })
    const one = await source.owner.observations.share('tally', { evidence: 'attested' })
    expect(signersOf(one)).toEqual([tag(members[0]!)])
    expect(await verifyPageObservation(one)).toMatchObject({ evidence: 'attested', consent: { quorum: 1 } })
  }, 240_000)

  it('k-1 members and one non-member attest: the quorum is not met, and the outsider is not the reason', async () => {
    const { source, outsider, attest, outsiderAttests } = await pollWithOutsider(2)
    const digest = await attest(source.owner)
    await outsiderAttests(statementOf(await source.owner.observations.share('tally', { evidence: 'attested' })), digest)
    const posted = await source.owner.query<{ key: string }[]>(PAGE_OUTBOX_TOPIC, { attestations: 'tally', statement: digest })
    expect(posted.map(a => tag(a.key))).toEqual([outsider.publicKeyHex, source.ownerIdentity.publicKeyHex].sort().map(tag))

    const packet = await source.owner.observations.share('tally', { evidence: 'attested' })
    expect(signersOf(packet)).toEqual([tag(source.ownerIdentity.publicKeyHex)])
    await expect(verifyPageObservation(packet)).rejects.toThrow('ATTEST_QUORUM_REFUSED:quorum_not_met')
    await expect(source.owner.outbox.send('tally', '*', { evidence: 'attested' })).rejects.toThrow('ATTEST_QUORUM_REFUSED:quorum_not_met')
    // The second member completes the quorum: the outsider's signature changes nothing
    await attest(source.voter)
    expect(await verifyPageObservation(await source.owner.observations.share('tally', { evidence: 'attested' }))).toMatchObject({ evidence: 'attested', consent: { quorum: 2 } })
  }, 240_000)

  it('a hand-built certificate that includes the non-member is still refused, though k members attested', async () => {
    const { source, members, outsider, attest, outsiderAttests } = await pollWithOutsider(2)
    const digest = await attest(source.owner)
    const outsiderSignature = await outsiderAttests(statementOf(await source.owner.observations.share('tally', { evidence: 'attested' })), digest)
    await attest(source.voter)
    // The members' own signatures, as the outbox holds them
    const posted = await source.owner.query<{ key: string; signature: string }[]>(PAGE_OUTBOX_TOPIC, { attestations: 'tally', statement: digest })
    const signed = posted.filter(a => members.includes(a.key)).map(a => ({ key: Buffer.from(a.key, 'hex'), signature: Buffer.from(a.signature, 'base64') }))
    expect(signed).toHaveLength(2)

    // A certificate around them, whose attestations are replaced by a hand-built set
    const base = await source.owner.observations.share('tally', { evidence: 'attested' })
    const certificate = certificateOf(base)
    const withAttestations = (attestations: { key: Uint8Array; signature: Uint8Array }[]): PageObservationPacket => {
      const bytes = encodeKernelCbor(attestations)
      const hash = computeCasHash(bytes, [])
      return { certificate: { ...certificate, page: { ...certificate.page, attestationsRef: `cas:sha256-${hash}` } }, nodes: [...base.nodes, { hash, bytes: encodeCasNode(bytes, []) }] }
    }
    // The members alone are enough; the same set with the outsider's signature added is refused whole
    expect(await verifyPageObservation(withAttestations(signed))).toMatchObject({ evidence: 'attested', consent: { quorum: 2 } })
    await expect(verifyPageObservation(withAttestations([...signed, { key: outsider.publicKey, signature: outsiderSignature }]))).rejects.toThrow('ATTEST_QUORUM_REFUSED:ineligible_signer')
    await expect(verifyPageObservation(withAttestations([{ key: outsider.publicKey, signature: outsiderSignature }, ...signed]))).rejects.toThrow('ATTEST_QUORUM_REFUSED:ineligible_signer')
  }, 240_000)

  it('the member who may post a bad signature is among those who may attest, and the outsider is not', async () => {
    const { source, members, outsider, rogue } = await pollWithOutsider(2)
    const attesters = attestersAt(source.genesis, authoredOrder(source.owner.session.heldFacts('authority')!), 'poll', Number.MAX_SAFE_INTEGER)
    expect(attesters.map(tag)).toEqual([...members, rogue.publicKeyHex].sort().map(tag))
    expect(attesters).not.toContain(outsider.publicKeyHex)
  }, 240_000)

  it('k members and one member with an invalid signature attest: the certificate lists the valid ones only, verified attested', async () => {
    const { source, members, rogue, attest, rogueAttests } = await pollWithOutsider(2)
    const digest = await attest(source.owner)
    await rogueAttests(digest)
    expect(await attest(source.voter)).toBe(digest)
    // The outbox holds all three signatures, the bad one first
    const posted = await source.owner.query<{ key: string }[]>(PAGE_OUTBOX_TOPIC, { attestations: 'tally', statement: digest })
    expect(posted.map(a => tag(a.key))).toEqual([rogue.publicKeyHex, ...members].map(tag))

    const packet = await source.owner.observations.share('tally', { evidence: 'attested' })
    expect(signersOf(packet)).toEqual(members.map(tag))
    expect(await verifyPageObservation(decodePageObservationPacket(encodePageObservationPacket(packet)))).toMatchObject({ evidence: 'attested', result: { present: true, value: { yes: 1, no: 1 } }, consent: { quorum: 2 } })
    expect(await source.owner.outbox.send('tally', '*', { evidence: 'attested' })).toMatchObject({ certificate: expect.stringMatching(/^cas:sha256-/u) })
  }, 240_000)

  it('k-1 members and one member with an invalid signature attest: the quorum is not met, and the bad signature is not the reason', async () => {
    const { source, rogue, attest, rogueAttests } = await pollWithOutsider(2)
    const digest = await attest(source.owner)
    await rogueAttests(digest)
    const posted = await source.owner.query<{ key: string }[]>(PAGE_OUTBOX_TOPIC, { attestations: 'tally', statement: digest })
    expect(posted.map(a => tag(a.key))).toEqual([rogue.publicKeyHex, source.ownerIdentity.publicKeyHex].map(tag))

    const packet = await source.owner.observations.share('tally', { evidence: 'attested' })
    expect(signersOf(packet)).toEqual([tag(source.ownerIdentity.publicKeyHex)])
    await expect(verifyPageObservation(packet)).rejects.toThrow('ATTEST_QUORUM_REFUSED:quorum_not_met')
    await expect(source.owner.outbox.send('tally', '*', { evidence: 'attested' })).rejects.toThrow('ATTEST_QUORUM_REFUSED:quorum_not_met')
    // The second member completes the quorum: the bad signature changes nothing
    await attest(source.voter)
    expect(await verifyPageObservation(await source.owner.observations.share('tally', { evidence: 'attested' }))).toMatchObject({ evidence: 'attested', consent: { quorum: 2 } })
  }, 240_000)

  it('a hand-built certificate that includes the invalid signature is still refused, though k members attested', async () => {
    const { source, members, rogue, attest, rogueAttests } = await pollWithOutsider(2)
    const digest = await attest(source.owner)
    const badSignature = await rogueAttests(digest)
    await attest(source.voter)
    const posted = await source.owner.query<{ key: string; signature: string }[]>(PAGE_OUTBOX_TOPIC, { attestations: 'tally', statement: digest })
    const signed = posted.filter(a => members.includes(a.key)).map(a => ({ key: Buffer.from(a.key, 'hex'), signature: Buffer.from(a.signature, 'base64') }))
    expect(signed).toHaveLength(2)

    const base = await source.owner.observations.share('tally', { evidence: 'attested' })
    const certificate = certificateOf(base)
    const withAttestations = (attestations: { key: Uint8Array; signature: Uint8Array }[]): PageObservationPacket => {
      const bytes = encodeKernelCbor(attestations)
      const hash = computeCasHash(bytes, [])
      return { certificate: { ...certificate, page: { ...certificate.page, attestationsRef: `cas:sha256-${hash}` } }, nodes: [...base.nodes, { hash, bytes: encodeCasNode(bytes, []) }] }
    }
    // The bad signature is an eligible member's, so only its signature is at fault
    const bad = { key: Buffer.from(rogue.publicKeyHex, 'hex'), signature: Buffer.from(badSignature) }
    expect(await verifyPageObservation(withAttestations(signed))).toMatchObject({ evidence: 'attested', consent: { quorum: 2 } })
    await expect(verifyPageObservation(withAttestations([bad, ...signed]))).rejects.toThrow('ATTEST_QUORUM_REFUSED:invalid_signature')
    await expect(verifyPageObservation(withAttestations([...signed, bad]))).rejects.toThrow('ATTEST_QUORUM_REFUSED:invalid_signature')
  }, 240_000)
})
