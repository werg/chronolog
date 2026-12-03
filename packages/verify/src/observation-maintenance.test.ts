import { afterEach, expect, it, vi } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateXWingKeyPair } from '@chronolog/crypto'
import type { AdmissionEvidence } from '@chronolog/authority'
import { generateSigningKeyPair, genesisLogId, signOperationCore, verifySignedOperation, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { createObservationCertificate } from '../../materializer/src/observations.js'
import { putObservationDisclosure } from '../../materializer/src/observation-disclosure.js'
import { observationContextKey, observationEvidenceRefs, VerifiedObservationContext } from '../../materializer/src/observation-context.js'
import { observationVerificationBudget } from '../../materializer/src/observation-limits.js'
import { SessionObservations } from '../../peer-session/src/observations.js'
import type { SessionFacts } from '../../peer-session/src/session-model.js'

afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers() })

function deferred() {
  let resolve!: () => void
  const promise = new Promise<void>(r => { resolve = r })
  return { promise, resolve }
}

async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const administrator = await generateSigningKeyPair(), otherDevice = await generateSigningKeyPair()
  const publicKey = bytesToHex(administrator.publicKeyBytes)
  const wrapKey = bytesToHex(generateXWingKeyPair(new Uint8Array(32).fill(91)).publicKey)
  const logId = '12'.repeat(32)
  const first = { kind: 'query' as const, topic: 'devices', input: { kind: 'device', target: logId, publicKey, wrapKey } }
  const second = { ...first, input: { ...first.input, publicKey: bytesToHex(otherDevice.publicKeyBytes) } }
  const base = await createDeviceRegistryGenesis({ cas, administrator: publicKey, salt: new Uint8Array(16).fill(92) })
  // An ordinary source genesis binds full-replay consent for these queries,
  // matching Home's disclosure path rather than the predicate-only ZK profile.
  const genesis = { ...base, initialTopics: { ...base.initialTopics, $exports: {
    first: { enabled: true, projection: first, recipients: [logId], disclosure: 'full-replay' },
    second: { enabled: true, projection: second, recipients: [logId], disclosure: 'full-replay' },
  } } }
  const source = bytesToHex(genesisLogId(genesis))
  const changes = [
    { action: 'add', projection: first },
    { action: 'add', projection: second },
    { action: 'remove', projection: second },
  ] as const
  const signed = await Promise.all(changes.map(({ action, projection }, index) => {
    const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: administrator.publicKeyBytes,
      authorTimestampMs: BigInt(index + 1), operationId: `device-${index}`, nonce: new Uint8Array(16).fill(index), visibility: 'public',
      updates: [{ topic: 'devices', input: { action, target: logId, publicKey: projection.input.publicKey, ...(action === 'add' ? { wrapKey } : {}) } }] }
    return signOperationCore(core, administrator.privateKey)
  }))
  const inputs = await Promise.all(signed.map(verifySignedOperation))
  const history = new Map(inputs.map((input, index) => [bytesToHex(input.opId), signed[index]!]))
  const certificate = async (count: number, projection: typeof first, exportName: string) => {
    const replay = await createReplayCheckpoint({ genesis, cas, inputs: inputs.slice(0, count), signedOperation: async id => history.get(id) ?? null })
    const computation = await createObservationCertificate(replay.derivation, projection, { cas })
    const policy = await createObservationCertificate(replay.derivation, { kind: 'json-path', topic: '$exports', path: [exportName] }, { cas })
    return putObservationDisclosure(cas, computation, policy, logId, exportName)
  }
  const firstOld = await certificate(1, first, 'first'), secondCurrent = await certificate(2, second, 'second'), secondRemoved = await certificate(3, second, 'second')
  const options = { cas, fuelBudget: observationVerificationBudget(genesis.limits.maxFuel), maxMemoryBytes: genesis.limits.maxMemoryBytes }
  const evidence: AdmissionEvidence[] = []
  let context = await VerifiedObservationContext.verify([], options)
  // Match ApplicationSession: persist facts, strictly rebuild the observation
  // context, then notify maintenance at the end of materialization.
  const materialize = async () => {
    context = await VerifiedObservationContext.verify(observationEvidenceRefs(evidence, logId), options)
    service.maintain(context)
  }
  const mergeFacts = async (facts: SessionFacts) => { evidence.push(...facts.evidence); await materialize() }
  const unused = async (): Promise<never> => { throw new Error('Unexpected authoring during observation maintenance') }
  const service = new SessionObservations({ logId, genesis, cas, evidence: () => evidence,
    sandboxOptions: () => ({}), publicOperations: async () => [], signedOperation: async () => null, requiredCoverage: () => [], flush: async () => {},
    session: { submit: unused, updateReducers: unused, query: unused, topic: () => null,
      recordKeyExposures: unused, admitMember: unused, rotateEpoch: unused, mergeFacts },
  })
  const receive = async (...refs: string[]) => {
    for (const ref of refs) evidence.push({ kind: 'observation', payload: { logId, certificate: ref }, data: null })
    await materialize()
  }
  return { service, receive, firstOld, secondCurrent, secondRemoved, logId, coverage: inputs.map(input => bytesToHex(input.opId)).sort(),
    first: () => context.values[observationContextKey(source, first)],
    second: () => context.values[observationContextKey(source, second)],
  }
}

it.each([false, true])('retains a newer verified context arriving during maintenance (close before release: %s)', async close => {
  const f = await fixture(), held = deferred(), release = deferred(), returned = deferred()
  const original = f.service.reconcile.bind(f.service)
  const running: Array<Promise<{ readonly reconciled: number; readonly pending: number }>> = []
  const reconcile = vi.spyOn(f.service, 'reconcile').mockImplementation(() => {
    const first = running.length === 0
    const work = (async () => {
      const result = await original()
      if (first) {
        // The real pass has completed its union and materialization, but its
        // caller still owns the busy flag until this promise returns.
        held.resolve()
        await release.promise
        returned.resolve()
      }
      return result
    })()
    running.push(work)
    return work
  })
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  try {
    await f.receive(f.firstOld, f.secondCurrent)
    expect(f.first()).toMatchObject({ status: 'reconciling', result: null })
    vi.advanceTimersByTime(0)
    await held.promise
    expect(f.first()).toMatchObject({ status: 'verified', result: { present: true, value: true } })
    expect(reconcile).toHaveBeenCalledTimes(1)

    // B's genuine signed removal advances source coverage. A is still allowed,
    // but its prior proof cannot establish that until a further union runs.
    await f.receive(f.secondRemoved)
    expect(f.first()).toMatchObject({ status: 'reconciling', required: f.coverage, result: null })
    expect(f.second()).toMatchObject({ status: 'verified', result: { present: true, value: false } })
    if (close) f.service.close()
    release.resolve()
    await returned.promise
    await Promise.resolve()
    await vi.runOnlyPendingTimersAsync()
    await Promise.all(running)

    if (close) {
      expect(reconcile).toHaveBeenCalledTimes(1)
      expect(f.first()).toMatchObject({ status: 'reconciling', result: null })
    } else {
      // No explicit reconcile, new fact, or materialization is supplied after
      // release: the queued newer context must cause its own follow-up work.
      expect(f.first()).toMatchObject({ status: 'verified', required: f.coverage, result: { present: true, value: true },
        disclosures: [{ target: f.logId, exportName: 'first', permitted: true, disclosure: 'full-replay' }] })
      expect(f.second()).toMatchObject({ status: 'verified', result: { present: true, value: false } })
      expect(reconcile).toHaveBeenCalledTimes(2)
    }
    expect(vi.getTimerCount()).toBe(0)
  } finally {
    f.service.close()
    release.resolve()
    await Promise.allSettled(running)
  }
})

it('does not spin on an unchanged verified context after reconciliation throws', async () => {
  const f = await fixture()
  const reconcile = vi.spyOn(f.service, 'reconcile').mockRejectedValue(new Error('Transient reconciliation failure'))
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  try {
    // The trigger is still a strictly verified, genuinely insufficient context;
    // only the execution failure of its scheduled reconciliation is injected.
    await f.receive(f.firstOld, f.secondCurrent)
    expect(f.first()).toMatchObject({ status: 'reconciling', result: null })
    await vi.runOnlyPendingTimersAsync()
    expect(reconcile).toHaveBeenCalledTimes(1)
    expect(vi.getTimerCount()).toBe(0)
  } finally { f.service.close() }
})
