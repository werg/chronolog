import { readFile } from 'node:fs/promises'
import { base64ToBytes, hexToBytes } from '@chronolog/canonical'
import { decodeKernelCbor } from '@chronolog/kernel'
import { SEQUENCE_VERIFIER_CAS_REF, type PageSequenceProgram, type PageSequenceProofBundle } from '@chronolog/materializer'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { domainOptionsOf } from './domain-records.js'
import {
  createPageProofObservation, decodePageObservationPacket, encodePageObservationPacket, verifyPageObservation,
  type PageProofCertificate,
} from './page-observation.js'

/**
 * Page-fact proofs end to end, from the checked-in receipts (no proving here): a real page's private
 * ballots (tools/page-sequence-fixture.ts), proven by the pinned page guests
 * (tools/regenerate-page-proof.mjs). The expected tally is the page's own reducer fold.
 */
const fixtures = new URL('../../../proofs/sequence/page/fixtures/', import.meta.url)
const verifierWasm = () => readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))
const text = async (name: string) => readFile(new URL(name, fixtures), 'utf8')
const bytes = async (name: string) => new Uint8Array(await readFile(new URL(name, fixtures)))

interface Source { readonly genesis: DomainLogGenesis; readonly logId: string; readonly domain: string; readonly label: string; readonly seeds: { readonly service: string; readonly owner: string }; readonly program: PageSequenceProgram }
async function fixture() {
  const raw = JSON.parse(await text('page-source.json')) as Omit<Source, 'genesis'> & { genesis: string }
  const source: Source = { ...raw, genesis: decodeKernelCbor(base64ToBytes(raw.genesis)) as DomainLogGenesis }
  const bundle: PageSequenceProofBundle = {
    projection: { receipt: await bytes('page-tally.receipt'), journal: await bytes('page-tally.journal') },
    authentication: [{ receipt: await bytes('page-authenticate.receipt'), journal: await bytes('page-authenticate.journal') }],
  }
  const expected = JSON.parse(await text('page-tally.expected.json')) as Record<string, number>
  const witness = JSON.parse(await text('page-tally.json')) as { batches: { facts: { payload: number[] }[] }[] }
  return { source, bundle, expected, payloads: witness.batches[0]!.facts.map(f => Uint8Array.from(f.payload)) }
}

const contains = (haystack: Uint8Array, needle: Uint8Array): boolean => {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer
    return true
  }
  return false
}

const opened: { close(): Promise<void> }[] = []
afterEach(async () => { for (const s of opened.splice(0).reverse()) await s.close().catch(() => undefined) })

describe('page-fact proofs', () => {
  it('lets an outsider verify a secret tally from the packet and the pinned verifier alone, never seeing a ballot', async () => {
    const { source, bundle, expected, payloads } = await fixture()
    const packet = await createPageProofObservation({ genesis: source.genesis, domain: source.domain, program: source.program, bundle })
    const certificate = packet.certificate as PageProofCertificate
    expect(certificate).toMatchObject({ source: source.logId, page: { profile: 'page-proof/v1', domain: 'ballots' }, proof: { profile: 'risc0-page/v1' }, result: { present: true, value: expected } })
    // Neither a fact nor the verifier travels: only the genesis, receipts and journals
    expect(packet.nodes.some(n => payloads.some(p => contains(n.bytes, p.subarray(0, 256))))).toBe(false)
    expect(packet.nodes.some(n => `cas:sha256-${n.hash}` === SEQUENCE_VERIFIER_CAS_REF)).toBe(false)
    const verdict = await verifyPageObservation(decodePageObservationPacket(encodePageObservationPacket(packet)), { verifierWasm: await verifierWasm(), source: source.logId })
    expect(verdict).toMatchObject({ source: source.logId, domain: 'ballots', evidence: 'page-proof', result: { present: true, value: expected }, consent: null })
    expect(verdict.coverage.count).toBe(payloads.length)
    // No verifier, other bytes, or a recipient check without consent: no verdict
    await expect(verifyPageObservation(packet)).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_REQUIRED')
    await expect(verifyPageObservation(packet, { verifierWasm: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]) })).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_MISMATCH')
    await expect(verifyPageObservation(packet, { verifierWasm: await verifierWasm(), recipient: 'ab'.repeat(32) })).rejects.toThrow('PAGE_OBSERVATION_NOT_CONSENTED')
  }, 120_000)

  it('rejects a changed result, program, domain, source or receipt', async () => {
    const { source, bundle, expected } = await fixture()
    const wasm = await verifierWasm()
    const packet = await createPageProofObservation({ genesis: source.genesis, domain: source.domain, program: source.program, bundle })
    const certificate = packet.certificate as PageProofCertificate
    const verify = (c: PageProofCertificate, nodes = packet.nodes) => verifyPageObservation({ certificate: c, nodes }, { verifierWasm: wasm })
    await expect(verify({ ...certificate, result: { present: true, value: { ...expected, yes: (expected.yes ?? 0) + 1 } } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    await expect(verify({ ...certificate, coverage: { ...certificate.coverage, count: certificate.coverage.count + 1 } })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    // Another program (every ballot, not each voter's last) is not what the receipts prove
    const { distinct: _distinct, ...everyBallot } = source.program
    await expect(verify({ ...certificate, projection: { kind: 'page-sequence', program: everyBallot } })).rejects.toThrow('PAGE_SEQUENCE_STATEMENT_MISMATCH')
    // The public domain has another label than the ballots' key group
    await expect(verify({ ...certificate, page: { ...certificate.page, domain: 'app' } })).rejects.toThrow('PAGE_SEQUENCE_STATEMENT_MISMATCH')
    // An authentication receipt in the projection's place, or a projection without its authentication
    const authReceipt = certificate.proof.authentication[0]!
    if ('commitment' in authReceipt) throw new Error('the fixture authenticates its batch by receipt, not by signature rows')
    await expect(verify({ ...certificate, proof: { ...certificate.proof, projection: authReceipt } })).rejects.toThrow()
    await expect(createPageProofObservation({ genesis: source.genesis, domain: source.domain, program: source.program, bundle: { ...bundle, authentication: [bundle.projection] } })
      .then(p => verifyPageObservation(p, { verifierWasm: wasm }))).rejects.toThrow()
    // The proof names its source: another page's genesis is not it
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const other = await createLog(service, { creator: createLogIdentity(), domains: source.genesis.domains.map(domainOptionsOf) })
    await expect(createPageProofObservation({ genesis: other, domain: source.domain, program: source.program, bundle })).rejects.toThrow('PAGE_OBSERVATION_SOURCE_MISMATCH')
  }, 120_000)

  it('attaches an owner-run proof to a page export, delivers it through the outbox with on-log consent, and the receiver verifies it', async () => {
    const { source, bundle, expected } = await fixture()
    const wasm = await verifierWasm()
    // Reopen the fixture's page (its test-only keys): same genesis, same log id, a fresh service store
    const service = new LogService({ identity: createLogIdentity({ signingSeed: hexToBytes(source.seeds.service) }), store: new MemoryBytesStore() })
    await service.openLog({ genesis: source.genesis, facts: [] })
    const ownerIdentity = createLogIdentity({ signingSeed: hexToBytes(source.seeds.owner) })
    const open = async (genesis: DomainLogGenesis, identity = createLogIdentity()) => {
      const app = await LogApplicationSession.open({ genesis, identity, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      opened.push(app)
      return app
    }
    const owner = await open(source.genesis, ownerIdentity)
    expect(owner.logId).toBe(source.logId)
    const receiverIdentity = createLogIdentity()
    const receiver = await open(await createLog(service, { creator: receiverIdentity }), receiverIdentity)
    const strangerIdentity = createLogIdentity()
    const stranger = await open(await createLog(service, { creator: strangerIdentity }), strangerIdentity)

    await owner.observations.defineExport({ name: 'secret-tally', domain: source.domain, projection: { kind: 'page-sequence', program: source.program }, evidence: 'proof' })
    await expect(owner.observations.share('secret-tally')).rejects.toThrow('PAGE_OBSERVATION_PROOF_UNAVAILABLE')
    // A proof of another program is refused for this export
    await owner.observations.defineExport({ name: 'every-ballot', domain: source.domain, projection: { kind: 'page-sequence', program: { ...source.program, distinct: { op: 'field', path: ['id'] } } } })
    await expect(owner.observations.attachProof('every-ballot', { bundle, verifierWasm: wasm })).rejects.toThrow('PAGE_OBSERVATION_STATEMENT_MISMATCH')
    const attached = await owner.observations.attachProof('secret-tally', { bundle, verifierWasm: wasm })
    expect(attached).toMatchObject({ evidence: 'page-proof', result: { value: expected } })
    // A proved export with its proof attached: shared with the proof, never by replay
    await expect(owner.observations.share('secret-tally', { evidence: 'replay' })).rejects.toThrow('PAGE_OBSERVATION_REPLAY_REFUSED')

    // Delivery needs the outbox and the source's signed consent naming the receiver
    await owner.outbox.install('app')
    await expect(owner.outbox.send('secret-tally', receiver.logId)).rejects.toThrow('PAGE_OUTBOX_NOT_CONSENTED')
    await owner.observations.consent('secret-tally', [receiver.logId])
    const sent = await owner.outbox.send('secret-tally', receiver.logId)

    await receiver.observations.useVerifier(wasm)
    await receiver.observations.connect({ name: 'tally', source: source.logId, domain: source.domain, projection: { kind: 'page-sequence', program: source.program } })
    const follower = await receiver.observations.follow({ genesis: source.genesis, host: service })
    expect(follower.rejected.size).toBe(0)
    expect(await receiver.observations.get('tally')).toMatchObject({
      status: 'verified', evidence: 'page-proof', certificate: sent.certificate, result: { present: true, value: expected },
      consent: { name: 'secret-tally', to: [receiver.logId] },
    })
    await follower.stop()

    // The same packet, handed to a page the source did not name, is refused there
    const packet = await owner.observations.share('secret-tally')
    await stranger.observations.useVerifier(wasm)
    await expect(stranger.observations.receive(packet)).rejects.toThrow('PAGE_OBSERVATION_NOT_CONSENTED')
    // An outsider still verifies it and sees whom it was consented to
    expect(await verifyPageObservation(packet, { verifierWasm: wasm })).toMatchObject({ consent: { to: [receiver.logId] }, result: { value: expected } })
    // Withdrawn consent: the outbox refuses new deliveries and new packets carry no consent
    await owner.observations.withdrawConsent('secret-tally')
    await expect(owner.outbox.send('secret-tally', receiver.logId)).rejects.toThrow('PAGE_OUTBOX_NOT_CONSENTED')
    expect((await owner.observations.share('secret-tally')).certificate.consent).toBeUndefined()
  }, 240_000)
})
