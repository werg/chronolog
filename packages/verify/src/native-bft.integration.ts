import { join, resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import type { DecisionCertificate } from '@chronolog/protocol'
import { ContentAddressedStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { NativeBftReplica, nativeBftProtocol, type NativeBftAttestation } from '../../materializer/src/native-bft.js'
import { nativeProtocolFixture } from '../../../test/native-protocol-fixture.js'
import { suspendCheckpointAcceptance } from '../../../test/native-checkpoint-fault.js'

const cleanups: (() => Promise<void>)[] = []
afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })
const certificate = (shares: readonly NativeBftAttestation[]): DecisionCertificate => ({ format: 'chronolog-decision-certificate/v1', statement: shares[0]!.statement, signatures: shares.map(share => share.signature) })
async function fixture() {
  return nativeProtocolFixture({ members: 4, profile: 'tendermint-bft', binary: resolve('protocols/target/debug/chronolog-bft'), protocol: nativeBftProtocol,
    open: options => NativeBftReplica.open(options), cleanup: cleanup => cleanups.push(cleanup) })
}

describe('real native Malachite, execution before voting, and authenticated height recovery', () => {
  it('decides with one withholding replica, suspends missing candidate votes, certifies/adopts, and recovers compacted ancestry', async () => {
    const f = await fixture(), firstFact = await f.fact(1)
    for (const replica of f.replicas) await replica.start()
    const leader = f.replicas[0]!, prepared = await f.prepare([firstFact])
    let proposed: { proposal: string; revision: string }
    try { proposed = await leader.propose(prepared.exportProposal()) } finally { prepared.dispose() }
    await f.copy(proposed!.proposal, 0, 1); await f.copy(proposed!.proposal, 0, 2)
    await f.pump()
    expect((await f.replicas[3]!.poll()).pending?.kind).toBe('missing')
    expect(await f.replicas[3]!.attestations()).toEqual([])
    const shares = (await Promise.all(f.replicas.slice(0, 3).map(replica => replica.attestations()))).map(values => values[0]!)
    expect(shares).toHaveLength(3)
    for (const share of shares) expect(share.statement).toEqual(shares[0]!.statement)
    for (const replica of f.replicas.slice(0, 3)) {
      expect((await replica.poll()).decision?.revision).toBe(proposed!.revision)
      expect((await replica.poll()).executedHeight).toBe(1)
      expect(await replica.frontier.read()).toBeNull()
    }
    await expect(leader.advance()).rejects.toThrow('NATIVE_BFT_ACCEPTED_DECISION_REQUIRED')
    expect(await leader.acceptCertificate(certificate(shares.slice(0, 2)), null)).toEqual({ kind: 'invalid', reason: 'insufficient-quorum' })
    expect(await leader.acceptCertificate(certificate([shares[0]!, shares[0]!, shares[1]!]), null)).toEqual({ kind: 'invalid', reason: 'signer-or-phase' })
    const proof = certificate(shares)
    for (const replica of f.replicas.slice(0, 3)) expect((await replica.acceptCertificate(proof, null)).kind).toBe('advanced')
    expect((await f.replicas[3]!.acceptCertificate(proof, null)).kind).toBe('missing')
    await f.copy(proposed!.proposal, 0, 3)
    await f.replicas[3]!.poll(); await f.pump()
    expect((await f.replicas[3]!.poll()).executedHeight).toBe(1)
    expect((await f.replicas[3]!.acceptCertificate(proof, null)).kind).toBe('advanced')
    for (const replica of f.replicas) {
      expect((await replica.query('values')).value).toEqual([1])
      expect((await replica.advance()).height).toBe(2)
    }
    // Height two uses the next actual proposer and preserves the immutable original request.
    const second = await f.prepare([firstFact, await f.fact(2)])
    let next: { proposal: string; revision: string }
    try { next = await f.replicas[1]!.propose(second.exportProposal()) } finally { second.dispose() }
    for (const index of [0, 2, 3]) await f.copy(next!.proposal, 1, index)
    await f.pump()
    const nextShares = (await Promise.all(f.replicas.slice(0, 3).map(replica => replica.attestations()))).map(values => values.find(value => value.position === 2)!)
    expect(nextShares[0]!.statement.predecessor).toBe(proposed!.revision)
    const nextProof = certificate(nextShares)
    for (const replica of f.replicas) {
      const head = (await replica.frontier.read())!
      expect((await replica.acceptCertificate(nextProof, head.acceptance)).kind).toBe('advanced')
      expect((await replica.query('values')).value).toEqual([1, 2])
      expect((await replica.advance()).height).toBe(3)
    }
    // Native recovery reauthenticates original anchor envelopes and reexecutes its exact value.
    // The predecessor is now an archived accepted revision, outside the active signing state.
    const previous = f.replicas[2]!, status = await previous.poll(), head = await previous.frontier.read(), signed = await previous.attestations()
    previous.close(); await f.stores[2]!.close()
    f.stores[2] = await NativeBytesStore.open(join(f.directory, 'replica-2.sqlite'))
    f.cas[2] = new ContentAddressedStore({ store: f.stores[2], scope: f.configuration.logId })
    f.replicas[2] = await NativeBftReplica.open({ ...f.options(2, status.lease.fence), owner: 'recovered-bft-node-2' })
    expect((await f.replicas[2].poll()).height).toBe(3)
    expect(await f.replicas[2].frontier.read()).toEqual(head)
    expect(await f.replicas[2].attestations()).toEqual(signed)
    expect((await f.replicas[2].query('values')).value).toEqual([1, 2])
  })

  it('rejects forged envelopes and stale timers and retains a missing original message across restart', async () => {
    const f = await fixture()
    for (const replica of f.replicas) await replica.start()
    const prepared = await f.prepare([await f.fact(1)])
    let proposed: { proposal: string; revision: string }
    try { proposed = await f.replicas[0]!.propose(prepared.exportProposal()) } finally { prepared.dispose() }
    const wire = (await f.replicas[0]!.outbound()).find(value => value.message.recipient === f.configuration.members[1])!
    await expect(f.replicas[1]!.receive({ ...wire, message: { ...wire.message, body: wire.message.body.slice(0, -2) + '00' } })).rejects.toThrow('NATIVE_BFT_MESSAGE_AUTHENTICATION')
    expect((await f.replicas[1]!.receive(wire))).toMatchObject({ pending: { kind: 'missing' } })
    const old = f.replicas[1]!, status = await old.poll()
    old.close()
    f.replicas[1] = await NativeBftReplica.open({ ...f.options(1, status.lease.fence), owner: 'retry-missing-node-1' })
    expect((await f.replicas[1].poll()).pending?.kind).toBe('missing')
    expect(await f.replicas[1].attestations()).toEqual([])
    await f.copy(proposed!.proposal, 0, 1)
    expect((await f.replicas[1].poll()).pending).toBeNull()
    expect((await f.replicas[1].outbound()).length).toBeGreaterThan(0)
    expect(await f.replicas[1].timeout({ height: 999, round: 0, kind: 'propose' })).toMatchObject({ kind: 'invalid' })
    expect((await f.replicas[1].poll()).height).toBe(1)
  })
  it('imports a later authenticated checkpoint across missing heights and recovers original foreign-recipient signatures', async () => {
    const f = await fixture(), online = [0, 1, 2], facts = [await f.fact(1), await f.fact(2)]
    for (const replica of f.replicas) await replica.start()
    let latest!: { proposal: string; revision: string }
    for (let height = 1; height <= 2; height++) {
      const proposer = height - 1, candidate = await f.prepare(facts.slice(0, height))
      try { latest = await f.replicas[proposer]!.propose(candidate.exportProposal()) } finally { candidate.dispose() }
      for (const index of online) if (index !== proposer) await f.copy(latest.proposal, proposer, index)
      await f.pump(online)
      const shares = (await Promise.all(online.map(index => f.replicas[index]!.attestations()))).map(values => values.find(value => value.position === height)!)
      expect(shares.every(value => value !== undefined)).toBe(true)
      const proof = certificate(shares)
      for (const index of online) {
        const replica = f.replicas[index]!, head = await replica.frontier.read()
        expect((await replica.acceptCertificate(proof, head?.acceptance ?? null)).kind).toBe('advanced')
        expect((await replica.advance()).height).toBe(height + 1)
      }
    }
    const exported = await f.replicas[0]!.checkpoint()
    if (exported.kind !== 'checkpoint') throw new Error(JSON.stringify(exported))
    expect(exported.checkpoint.anchor.height).toBe(2)
    const delayed = f.replicas[3]!
    expect((await delayed.installCheckpoint(exported.checkpoint))).toMatchObject({ kind: 'missing' })
    expect(await delayed.frontier.read()).toBeNull()
    expect((await delayed.poll()).height).toBe(1)
    await f.copy(latest.proposal, 1, 3)
    const forged = structuredClone(exported.checkpoint)
    const signatures = forged.checkpoint.certificate.signatures
    const bad = { ...forged, checkpoint: { ...forged.checkpoint, certificate: { ...forged.checkpoint.certificate, signatures: [signatures[0]!, signatures[0]!, signatures[1]!] } } }
    expect(await delayed.installCheckpoint(bad)).toMatchObject({ kind: 'invalid' })
    expect(await delayed.frontier.read()).toBeNull()
    const acceptanceFault = suspendCheckpointAcceptance(f.stores[3]!, f.cas[3]!, latest.proposal)
    expect(await delayed.installCheckpoint(exported.checkpoint)).toMatchObject({ kind: 'missing' })
    expect(acceptanceFault.persisted()).toBe(true)
    expect(await delayed.frontier.read()).toBeNull()
    expect((await delayed.poll()).pending?.kind).toBe('missing')
    expect(await delayed.outbound()).toEqual([])
    expect(await delayed.timeout({ height: 1, round: 0, kind: 'propose' })).toMatchObject({ pending: { kind: 'missing' } })
    acceptanceFault.resume()
    expect(await delayed.poll()).toMatchObject({ height: 3, executedHeight: 2, pending: null })
    const accepted = (await delayed.frontier.read())!, status = await delayed.poll()
    expect(accepted.adoption.kind).toBe('checkpoint')
    expect(accepted.id).toBe(latest.revision)
    expect((await delayed.query('values')).value).toEqual([1, 2])
    expect(await delayed.attestations()).toEqual([])
    delayed.close(); await f.stores[3]!.close()
    f.stores[3] = await NativeBytesStore.open(join(f.directory, 'replica-3.sqlite'))
    f.cas[3] = new ContentAddressedStore({ store: f.stores[3], scope: f.configuration.logId })
    f.replicas[3] = await NativeBftReplica.open({ ...f.options(3, status.lease.fence), owner: 'checkpoint-recovered-node-3' })
    expect((await f.replicas[3].poll()).height).toBe(3)
    expect(await f.replicas[3].frontier.read()).toEqual(accepted)
    expect((await f.replicas[3].query('values')).value).toEqual([1, 2])
    expect(await f.replicas[3].installCheckpoint(exported.checkpoint)).toMatchObject({ height: 3, executedHeight: 2 })
    expect(await f.replicas[3].frontier.read()).toEqual(accepted)
  })

})
