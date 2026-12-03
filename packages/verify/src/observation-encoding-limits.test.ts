import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, DEFAULT_RUNTIME_MANIFEST, encodeLogGenesis, type JsonValue, type LogGenesis } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createObservationCertificate, putObservationCertificate, readObservationCertificate, type ReplayObservationCertificate } from '../../materializer/src/observations.js'
import { observationDisclosureId, type ObservationDisclosure } from '../../materializer/src/observation-disclosure.js'
import { verifyPublicObservation } from '../../materializer/src/observation-verifier.js'
import { createReplayCheckpoint, REPLAY_RUNTIME } from '../../materializer/src/replay-derivation.js'

const MAX_BYTES = 65_536
const budgets = { fuelBudget: 8_000_000, maxMemoryBytes: 16 * 1024 * 1024 }
const projection = { kind: 'json-path' as const, topic: 'registry', path: [] }

function certificate(value: string): ReplayObservationCertificate {
  return {
    format: 'chronolog-observation/v1', source: '11'.repeat(32),
    replay: { drvRef: casRef('22'.repeat(32)), outputRef: casRef('33'.repeat(32)), runtime: REPLAY_RUNTIME },
    projection, coverage: [], result: { present: true, value },
  }
}

describe('public observation JSON byte limits', () => {
  it.each(['direct certificate', 'public dispatch'])('rejects oversized invalid JSON before parsing at %s', async entrypoint => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // UTF-8 bytes exceed the limit even though the decoded character count does
    // not. Parsing would throw SyntaxError; this must fail at the byte boundary.
    const bytes = utf8('é'.repeat(MAX_BYTES / 2) + '{')
    expect(bytes.byteLength).toBe(MAX_BYTES + 1)
    const ref = casRef(await cas.put(bytes, [], 'public'))
    const result = entrypoint === 'direct certificate'
      ? readObservationCertificate(cas, ref)
      : verifyPublicObservation({ cas, ref, ...budgets })
    await expect(result).rejects.toThrow(/^OBSERVATION_BYTES_LIMIT$/u)
  })

  it.each(['computationRef', 'policyRef'] as const)('bounds a disclosure child before parsing its %s', async field => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const oversized = casRef(await cas.put(utf8('{'.repeat(MAX_BYTES + 1)), [], 'public'))
    // Only the other child's encoding is needed: the oversized child must be
    // rejected before either replay can be treated as authenticated evidence.
    const normal = await putObservationCertificate(cas, certificate('small'))
    const disclosure: ObservationDisclosure = {
      format: 'chronolog-disclosure/v1', target: '44'.repeat(32), exportName: 'registry',
      computationRef: normal, policyRef: normal, [field]: oversized,
    }
    const ref = casRef(await cas.put(utf8(canonicalJson(disclosure as unknown as JsonValue)),
      [parseCasRef(disclosure.computationRef), parseCasRef(disclosure.policyRef)], 'public'))
    expect(ref).toBe(observationDisclosureId(disclosure))
    await expect(verifyPublicObservation({ cas, ref, ...budgets })).rejects.toThrow(/^OBSERVATION_BYTES_LIMIT$/u)
  })

  it.each([MAX_BYTES - 1, MAX_BYTES])('still independently verifies a canonical %i-byte certificate', async size => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const emptyLength = utf8(canonicalJson(certificate('') as unknown as JsonValue)).byteLength
    const value = 'x'.repeat(size - emptyLength)
    const genesis: LogGenesis = {
      version: 1, privateLog: false, salt: new Uint8Array(16).fill(81),
      limits: { maxFuel: 500_000, maxMemoryBytes: budgets.maxMemoryBytes, maxTopicStateBytes: 262_144, maxUpdatesPerOp: 1 },
      initialTopics: {
        $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: {}, topics: {} },
        registry: value, unrelated: 'y'.repeat(4096),
      },
    }
    // The limit belongs to certificate/disclosure JSON, not the genesis or
    // other replay dependency encodings, which have their own bounds.
    expect(encodeLogGenesis(genesis).byteLength).toBeGreaterThan(MAX_BYTES)
    const replay = await createReplayCheckpoint({ genesis, cas, inputs: [], signedOperation: async () => null })
    const actual = await createObservationCertificate(replay.derivation, projection, { cas })
    const ref = await putObservationCertificate(cas, actual)
    expect((await cas.get(parseCasRef(ref), 'public'))!.bytes.byteLength).toBe(size)
    expect(await readObservationCertificate(cas, ref)).toEqual(actual)
    expect(await verifyPublicObservation({ cas, ref, ...budgets })).toMatchObject({
      status: 'observation-verified', certificate: actual,
    })
  })
})
