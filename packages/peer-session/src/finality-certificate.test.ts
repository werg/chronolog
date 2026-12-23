import { putReleaseObservationCertificate, RELEASE_OBSERVATION_FORMAT, verifyReleaseObservation } from './release-observation.js'
import { describe, expect, it } from 'vitest'
import { bytesToHex, principalOf, sha256Sync, utf8 } from '@chronolog/canonical'
import { computeFactId, encodeKernelCbor, type DomainProgram, type SignedFact } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import {
  anchorQuorumBinding, certifyDomain, decodeFinalityCertificate, encodeFinalityCertificate, putDecidedSet, putFinalityCertificate, readFinalityCertificate,
  verifyFinalityCertificate, type FinalityCertificate,
} from './finality-certificate.js'
import { resolveSettlement, sharedPolicy, type SettlementPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import type { DomainLogGenesis, DomainOptions } from './log-session-types.js'
import { admitAs } from './datalog-authority.js'
import { createPageSequenceReplayObservation, verifyPageObservation } from './page-observation.js'

/**
 * The offline finality certificate against the runtime: a log with no service whose owner and admin
 * sign anchors; certificates made from one replica's held facts and statements must decide what the
 * replicas decided, verify from their CAS closure alone, and fail on any change.
 */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const DOMAIN: DomainOptions = { domain: 'notes', isDefaultDomain: true, topics: ['list'] }
const SLACK = 1_000
const POLICY = { signers: { roles: ['owner', 'admin'] }, slackMs: SLACK, intervalMs: 0 } as const satisfies SettlementPolicy

function open(genesis: DomainLogGenesis, identity: ReturnType<typeof createLogIdentity>, clock: { t: number }): LogSession {
  return new LogSession({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST],
    initialBindings: genesis.domains.map(d => ({ domain: d.domain, topic: d.topics[0]!, programHash: LIST.hash, initialState: [] })),
    now: () => clock.t,
  })
}
async function gossip(...sessions: LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}
async function settle(clock: { t: number }, ms: number, ...sessions: LogSession[]): Promise<void> {
  clock.t += ms
  for (const s of sessions) await s.publishAnchors()
  await gossip(...sessions)
}

async function finalLog(finality: SettlementPolicy = POLICY) {
  const clock = { t: 10_000 }
  const owner = createLogIdentity(), admin = createLogIdentity(), writer = createLogIdentity()
  const { genesis, facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality, domains: [DOMAIN],
    initialAuthority: [
      ...admitAs(admin.publicKeyHex, 'admin'),
      ...admitAs(writer.publicKeyHex, 'writer'),
    ],
  })
  const a = open(genesis, owner, clock), b = open(genesis, admin, clock), c = open(genesis, writer, clock)
  await a.ingestPeerFacts('authority', facts)
  await gossip(a, b, c)
  clock.t += 10
  const written: string[] = []
  for (const [s, text, dt] of [[a, 'a1', 5], [c, 'c1', 1], [b, 'b1', 3]] as const) written.push((await s.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: text, authorTimeMs: clock.t + dt })).factId)
  await gossip(a, b, c)
  await settle(clock, 0, a, b, c)
  await settle(clock, SLACK + 10, a, b, c)
  for (const id of written) expect(c.factStatus('notes', id)).toBe('final')
  return { genesis, replica: c, written }
}

/** The `notes` certificate (and the authority domain's, which it names), made from the replica's own facts and statements. */
async function certify(genesis: DomainLogGenesis, replica: LogSession, cas: ContentAddressedStore) {
  const notes = await certifyDomain(cas, {
    genesis, domain: 'notes', authorityFacts: replica.heldFacts(AUTHORITY_DOMAIN)!, facts: replica.heldFacts('notes')!,
    authorityStatements: replica.anchorStatements(AUTHORITY_DOMAIN), statements: replica.anchorStatements('notes'),
  })
  return { notes }
}
const COUNT = { profile: { kind: 'signed-updates' }, filter: { op: 'eq', left: { op: 'field', path: ['command'] }, right: { op: 'literal', value: 'add' } }, output: { kind: 'count' } } as const

/** A store holding only a certificate's closure: what an outsider receives. */
async function closure(cas: ContentAddressedStore, ref: string): Promise<ContentAddressedStore> {
  const out = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const nodes = await cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public', maxNodes: 100_000, maxBytes: 64 * 1024 * 1024 })
  await out.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
  return out
}

describe('finality certificates (chronolog-finality-certificate/v2)', () => {
  it('checks a release against the stored finality chain before reading its observation', async () => {
    const { genesis, replica } = await finalLog()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { notes } = await certify(genesis, replica, cas)
    const missing = 'cas:sha256-' + '0'.repeat(64)
    const check = async (domain: string) => {
      const { certificateRef } = await putReleaseObservationCertificate(cas, {
        format: RELEASE_OBSERVATION_FORMAT, sourceLogId: genesis.logId, domain,
        viewName: 'channel/production', viewRoot: '1'.repeat(64), cutTimeMs: replica.finality('notes').finalThroughMs!,
        profile: 'release-replay/v1', finalityCertRef: notes.ref, observationCertRef: missing,
        projectionProgramRef: notes.certificate.genesis, authorityCutThroughMs: replica.finality(AUTHORITY_DOMAIN).finalThroughMs!,
        domainCutThroughMs: replica.finality('notes').finalThroughMs!, coverageCount: notes.accepted.size,
        acceptedFactsRoot: notes.certificate.decided.accepted,
      })
      return verifyReleaseObservation(cas, certificateRef)
    }
    expect(await check('other')).toMatchObject({ valid: false, reason: 'finality certificate source/domain mismatch' })
    expect(await check('notes')).toMatchObject({ valid: false, reason: 'observation certificate missing from CAS' })
  })

  it('decides what the replicas decided, and verifies from its closure alone', async () => {
    const { genesis, replica, written } = await finalLog()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { notes } = await certify(genesis, replica, cas)
    expect(notes.certificate.cut).toEqual({ lane: 'authored-order', finalThroughMs: replica.finality('notes').finalThroughMs })
    const outsider = await closure(cas, notes.ref)
    const verdict = await verifyFinalityCertificate(await readFinalityCertificate(outsider, notes.ref), outsider)
    expect([...verdict.decided.accepted].sort()).toEqual([...written].sort())
    expect(verdict.decided.refused).toEqual([])
    expect(decodeFinalityCertificate(encodeFinalityCertificate(notes.certificate))).toEqual(notes.certificate)
  }, 120_000)

  it('fails a changed decision, cut, evidence list, signer context or encoding', async () => {
    const { genesis, replica, written } = await finalLog()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { notes } = await certify(genesis, replica, cas)
    const c = notes.certificate
    const verify = async (changed: FinalityCertificate) => verifyFinalityCertificate(changed, await closure(cas, await putFinalityCertificate(cas, changed)))
    // One accepted fact left out of the decided set
    const fewer = await putDecidedSet(cas, written.slice(1))
    await expect(verify({ ...c, decided: { ...c.decided, accepted: fewer, count: { ...c.decided.count, accepted: written.length - 1 } } })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:decided-mismatch')
    // A cut past what the evidence reaches
    await expect(verify({ ...c, cut: { lane: 'authored-order', finalThroughMs: c.cut.lane === 'authored-order' ? c.cut.finalThroughMs + 10_000 : 0 } })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:cut')
    // Without the closing statements nothing is decided
    await expect(verify({ ...c, evidence: c.evidence.slice(0, 1) })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:decided-mismatch')
    // An authority fact left out of the signer context
    await expect(verify({ ...c, segments: [{ ...c.segments[0]!, authority: c.segments[0]!.authority.slice(1) }] })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:segment-authority')
    // Another binding than the genesis states
    await expect(verify({ ...c, segments: [{ ...c.segments[0]!, binding: { verifier: 'anchor-quorum', policy: { quorum: 'any' } } }] })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:binding')
    // An extra field, or an application domain without its authority certificate
    expect(() => decodeFinalityCertificate(encodeKernelCbor({ ...c, extra: 1 }))).toThrow('FINALITY_CERTIFICATE_INVALID:shape')
    expect(() => decodeFinalityCertificate(encodeKernelCbor({ ...c, authority: null }))).toThrow('FINALITY_CERTIFICATE_INVALID:authority')
  }, 120_000)

  it('binds the equivocators its policy tolerates: a binding made under another bound is refused', async () => {
    // Same roles, quorum and timing; only the declared equivocating weight differs (W = 2, q = 2,
    // so e = 1 raises the refusal quorum W - q + 1 + e from 1 to 2)
    for (const [stated, other] of [[0, 1], [1, 0]] as const) {
      const { genesis, replica } = await finalLog({ ...POLICY, equivocators: stated })
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const { notes } = await certify(genesis, replica, cas)
      const c = notes.certificate
      const verify = async (changed: FinalityCertificate) => verifyFinalityCertificate(changed, await closure(cas, await putFinalityCertificate(cas, changed)))
      expect(c.segments[0]!.binding).toMatchObject({ verifier: 'anchor-quorum', policy: { equivocators: stated } })
      expect((await verify(c)).cut).toEqual(c.cut)
      const binding = anchorQuorumBinding(resolveSettlement({ ...POLICY, equivocators: other })!)
      await expect(verify({ ...c, segments: [{ ...c.segments[0]!, binding }] })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:binding')
    }
  }, 120_000)

  it('binds what a role holder weighs, and decides by it', async () => {
    const service = createLogIdentity().publicKeyHex, policy = sharedPolicy(service, { slackMs: SLACK, intervalMs: 0 })
    const { genesis, replica, written } = await finalLog(policy)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { notes: { certificate: c } } = await certify(genesis, replica, cas)
    const verify = async (changed: FinalityCertificate) => verifyFinalityCertificate(changed, await closure(cas, await putFinalityCertificate(cas, changed)))
    expect(c.segments[0]!.binding).toMatchObject({ policy: { roles: ['owner', 'admin'], roleWeight: 2, keys: [principalOf(service)] } })
    expect([...(await verify(c)).decided.accepted].sort()).toEqual([...written].sort())
    const binding = anchorQuorumBinding(resolveSettlement({ slackMs: SLACK, intervalMs: 0, signers: { roles: ['owner', 'admin'], keys: [service] } })!)
    await expect(verify({ ...c, segments: [{ ...c.segments[0]!, binding }] })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:binding')
  }, 120_000)

  it('makes a page-sequence replay complete through the cut, and refuses one that covers more or less than the accepted facts', async () => {
    const { genesis, replica, written } = await finalLog()
    // A write after the cut: held, not yet decided
    const late = (await replica.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: 'late' })).factId
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { notes } = await certify(genesis, replica, cas)
    const held = replica.heldFacts('notes')!
    const replay = (facts: readonly SignedFact[]) => createPageSequenceReplayObservation({ genesis, domain: 'notes', program: COUNT, facts, finality: { certificate: notes.ref, cas } })
    const accepted = held.filter(f => written.includes(computeFactId(f)))
    const verdict = await verifyPageObservation(await replay(accepted))
    expect(verdict).toMatchObject({ evidence: 'replay', result: { value: 3 }, finality: { certificate: notes.ref, cut: notes.certificate.cut.lane === 'authored-order' ? notes.certificate.cut.finalThroughMs : -1 } })
    expect(held.some(f => computeFactId(f) === late)).toBe(true)
    await expect(verifyPageObservation(await replay(held))).rejects.toThrow('PAGE_OBSERVATION_INCOMPLETE')
    await expect(verifyPageObservation(await replay(accepted.slice(1)))).rejects.toThrow('PAGE_OBSERVATION_INCOMPLETE')
    // Without the certificate the same facts verify, with nothing said about completeness
    expect(await verifyPageObservation(await createPageSequenceReplayObservation({ genesis, domain: 'notes', program: COUNT, facts: held }))).toMatchObject({ result: { value: 4 }, finality: null })
  }, 120_000)
})
