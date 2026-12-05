import { join, resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { topicRevisionId, type DecisionCertificate } from '@chronolog/protocol'
import { ContentAddressedStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { NativeRaftReplica, nativeRaftProtocol } from '../../materializer/src/native-raft.js'
import { ref } from '../../../test/interpretation-fixtures.js'
import { nativeProtocolFixture } from '../../../test/native-protocol-fixture.js'
import { suspendCheckpointAcceptance } from '../../../test/native-checkpoint-fault.js'

const binary = resolve('protocols/target/debug/chronolog-raft')
const cleanups: (() => Promise<void>)[] = []
afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })

async function fixture() {
  return nativeProtocolFixture({ members: 3, profile: 'raft-cft', binary, protocol: nativeRaftProtocol,
    open: options => NativeRaftReplica.open(options), cleanup: cleanup => cleanups.push(cleanup) })
}

function certificate(attestations: readonly Awaited<ReturnType<NativeRaftReplica['attestations']>>[number][]): DecisionCertificate {
  return { format: 'chronolog-decision-certificate/v1', statement: attestations[0]!.statement, signatures: attestations.map(value => value.signature) }
}

describe('real native Raft, common interpretation, durable accepted authority', () => {
  it('elects and replicates with actual cores, suspends missing input, certifies execution, adopts atomically, and recovers physical state', async () => {
    const f = await fixture(), [leader, follower, delayed] = f.replicas
    await leader!.campaign(); await f.pump()
    expect((await leader!.poll()).leader).toBe(true)
    const fact = await f.fact(1), prepared = await f.prepare([fact])
    let proposed: { proposal: string; revision: string }
    try { proposed = await leader!.propose(prepared.exportProposal()); expect(proposed.revision).toBe(topicRevisionId(prepared.revision)) }
    finally { prepared.dispose() }
    expect(await leader!.attestations()).toEqual([])
    expect(await leader!.frontier.read()).toBeNull()
    await expect(leader!.query('values')).rejects.toThrow('PROTOCOL_ACCEPTED_STATE_MISSING')
    await f.copy(proposed!.proposal, 0, 1)
    await f.pump()
    const evidence = [...await leader!.attestations(), ...await follower!.attestations()]
    expect(evidence).toHaveLength(2)
    expect(evidence[0]!.statement).toEqual(evidence[1]!.statement)
    const pending = await delayed!.poll()
    expect(pending.committed).toBeGreaterThanOrEqual(evidence[0]!.position)
    expect(pending.executed).toBeLessThan(evidence[0]!.position)
    expect(pending.pending?.kind).toBe('missing')
    expect(await delayed!.attestations()).toEqual([])
    const proof = certificate(evidence)
    expect((await leader!.acceptCertificate(proof, null)).kind).toBe('advanced')
    expect((await follower!.acceptCertificate(proof, null)).kind).toBe('advanced')
    expect((await delayed!.acceptCertificate(proof, null)).kind).toBe('missing')
    expect(await delayed!.frontier.read()).toBeNull()
    await f.copy(proposed!.proposal, 0, 2)
    expect((await delayed!.poll()).pending).toBeNull()
    expect((await delayed!.acceptCertificate(proof, null)).kind).toBe('advanced')
    for (const replica of f.replicas) expect((await replica.query('values')).value).toEqual([1])
    const before = (await follower!.frontier.read())!, signed = await follower!.attestations(), fence = (await follower!.poll()).lease.fence
    follower!.close(); await f.stores[1]!.close()
    f.stores[1] = await NativeBytesStore.open(join(f.directory, 'replica-1.sqlite'))
    f.cas[1] = new ContentAddressedStore({ store: f.stores[1], scope: f.configuration.logId })
    f.replicas[1] = await NativeRaftReplica.open({ ...f.options(1, fence), owner: 'restarted-node-1' })
    expect(await f.replicas[1].frontier.read()).toEqual(before)
    expect(await f.replicas[1].attestations()).toEqual(signed)
    expect((await f.replicas[1].query('values')).value).toEqual([1])
    // A real changed candidate follows the prior agreement; the original request is replayed once.
    const next = await f.prepare([fact, await f.fact(2)])
    let second: { proposal: string; revision: string }
    try { second = await leader!.propose(next.exportProposal()) } finally { next.dispose() }
    await f.copy(second!.proposal, 0, 1); await f.copy(second!.proposal, 0, 2); await f.pump()
    const secondProof = certificate([...(await leader!.attestations()).slice(-1), ...(await f.replicas[1].attestations()).slice(-1)])
    expect(secondProof.statement.predecessor).toBe(proposed!.revision)
    for (const replica of f.replicas) {
      const previous = (await replica.frontier.read())!
      expect((await replica.acceptCertificate(secondProof, previous.acceptance)).kind).toBe('advanced')
      expect((await replica.query('values')).value).toEqual([1, 2])
    }
  })

  it('fences a live superseded owner and rejects forged transport and duplicate-signer certificates', async () => {
    const f = await fixture(), leader = f.replicas[0]!
    await leader.campaign()
    const wire = (await leader.outbound())[0]!
    expect(wire).toBeDefined()
    await expect(f.replicas[1]!.receive({ ...wire, message: { ...wire.message, epoch: ref(900) } })).rejects.toThrow('NATIVE_RAFT_MESSAGE_AUTHENTICATION')
    await f.pump()
    const candidate = await f.prepare([await f.fact(1)])
    let proposed: { proposal: string; revision: string }
    try { proposed = await leader.propose(candidate.exportProposal()) } finally { candidate.dispose() }
    await f.copy(proposed!.proposal, 0, 1); await f.copy(proposed!.proposal, 0, 2); await f.pump()
    const attestation = (await leader.attestations())[0]!
    expect(await leader.acceptCertificate(certificate([attestation, attestation]), null)).toEqual({ kind: 'invalid', reason: 'signer-or-phase' })
    const fence = (await leader.poll()).lease.fence
    const replacement = await NativeRaftReplica.open({ ...f.options(0, fence), owner: 'replacement-node-0' })
    cleanups.push(async () => replacement.close())
    await expect(leader.outbound()).rejects.toThrow('PROTOCOL_FENCED')
    await expect(leader.tick(10)).rejects.toThrow('PROTOCOL_FENCED')
    expect(await replacement.attestations()).toEqual([attestation])
    await expect(NativeRaftReplica.open({ ...f.options(0, fence), owner: 'stale-replacement' })).rejects.toThrow('PROTOCOL_FENCED')
  })
  it('catches an offline replica up through a certified native snapshot, suspends private bytes, and cold-recovers authority', async () => {
    const f = await fixture(), leader = f.replicas[0]!, online = [0, 1]
    await leader.campaign(); await f.pump()
    const facts = [await f.fact(1), await f.fact(2)]
    let latest!: { proposal: string; revision: string }, lastProof!: DecisionCertificate
    for (let count = 1; count <= 2; count++) {
      const candidate = await f.prepare(facts.slice(0, count))
      try { latest = await leader.propose(candidate.exportProposal()) } finally { candidate.dispose() }
      await f.copy(latest.proposal, 0, 1); await f.pump(online)
      lastProof = certificate([...(await leader.attestations()).slice(-1), ...(await f.replicas[1]!.attestations()).slice(-1)])
      for (const index of online) {
        const replica = f.replicas[index]!, head = await replica.frontier.read()
        expect((await replica.acceptCertificate(lastProof, head?.acceptance ?? null)).kind).toBe('advanced')
      }
    }
    // The test transport accepted then lost partitioned packets; Raft must repair by protocol state.
    for (const replica of f.replicas.slice(0, 2)) for (const wire of await replica.outbound()) if (wire.message.recipient === f.configuration.members[2]) await replica.acknowledge(wire.message.sequence)
    const checkpoint = await leader.checkpoint()
    expect(checkpoint.kind).toBe('checkpoint')
    if (checkpoint.kind !== 'checkpoint') throw new Error(JSON.stringify(checkpoint))
    expect(checkpoint.snapshot.length).toBeGreaterThan(0)
    expect(checkpoint.checkpoint.certificate.statement.position).toBe(lastProof.statement.position)
    for (let step = 0; step < 3; step++) { await leader.tick(10); await f.pump() }
    const delayed = f.replicas[2]!, suspended = await delayed.poll()
    expect(suspended.pending?.kind).toBe('missing')
    expect(suspended.executed).toBeLessThan(lastProof.statement.position)
    expect(await delayed.frontier.read()).toBeNull()
    expect(await delayed.attestations()).toEqual([])
    // Only the latest complete cut is transferred. No intermediate proposal/certificate chain is required.
    await f.copy(latest.proposal, 0, 2)
    const acceptanceFault = suspendCheckpointAcceptance(f.stores[2]!, f.cas[2]!, latest.proposal)
    expect((await delayed.poll()).pending?.kind).toBe('missing')
    expect(acceptanceFault.persisted()).toBe(true)
    expect(await delayed.frontier.read()).toBeNull()
    expect((await delayed.campaign()).pending?.kind).toBe('missing')
    expect(await delayed.outbound()).toEqual([])
    await leader.tick(10)
    const queued = (await leader.outbound()).find(wire => wire.message.recipient === f.configuration.members[2])!
    expect(queued).toBeDefined()
    expect(await delayed.receive(queued)).toMatchObject({ kind: 'deferred', reason: 'checkpoint-pending' })
    acceptanceFault.resume()
    const caughtUp = await delayed.poll()
    expect(caughtUp.pending).toBeNull()
    expect(caughtUp.executed).toBe(lastProof.statement.position)
    const accepted = (await delayed.frontier.read())!
    expect(accepted.adoption.kind).toBe('checkpoint')
    expect(accepted.id).toBe(latest.revision)
    expect((await delayed.query('values')).value).toEqual([1, 2])
    expect(await delayed.attestations()).toEqual([]) // Installing proof does not fabricate a local vote.
    delayed.close(); await f.stores[2]!.close()
    f.stores[2] = await NativeBytesStore.open(join(f.directory, 'replica-2.sqlite'))
    f.cas[2] = new ContentAddressedStore({ store: f.stores[2], scope: f.configuration.logId })
    f.replicas[2] = await NativeRaftReplica.open({ ...f.options(2, caughtUp.lease.fence), owner: 'snapshot-recovered-node-2' })
    expect(await f.replicas[2].frontier.read()).toEqual(accepted)
    expect((await f.replicas[2].query('values')).value).toEqual([1, 2])
    expect((await f.replicas[2].poll()).executed).toBe(lastProof.statement.position)
  })

})
