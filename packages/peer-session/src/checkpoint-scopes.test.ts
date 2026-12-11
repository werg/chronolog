import { afterEach, expect, it } from 'vitest'
import { createSigningIdentity, type AdmissionCheckpointPayload } from '@chronolog/authority'
import { parseCasRef } from '@chronolog/records'
import { readCoverageIds } from '@chronolog/materializer'
import { sessionFixture } from './test-fixture.js'

const closes: Array<() => Promise<void>> = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close() })

it('public control checkpoints neither reveal, finalize nor exclude private history', async () => {
  const identity = await createSigningIdentity()
  const fixture = await sessionFixture({ identities: [identity], admissionPolicy: { kind: 'signed-frontier', signer: identity.publicKey } })
  const session = await fixture.open(0)
  closes.push(() => session.close())
  const secret = await session.command('say', 'private-before-checkpoint', { authorTimestampMs: 1n })
  await secret.materialized()
  const control = await session.submit({
    visibility: 'public', authorTimestampMs: 3n,
    updates: [{ topic: '$admission', input: { action: 'setPasses', passes: null } }],
  })
  expect((await control.materialized()).outcome).toBe('accepted')
  const { evidence, snapshot } = await session.admission.createCheckpoint({ throughMs: 10n })
  const payload = evidence.payload as AdmissionCheckpointPayload
  expect(await readCoverageIds(session.cas, payload.coverageRef, 'public')).toEqual([control.id])
  // Coverage is public CAS the blind host can read; it names only public control ops.
  expect(await session.cas.get(parseCasRef(payload.coverageRef), 'public')).not.toBeNull()
  expect((await control.inspect()).finalized).toBe(true)
  expect((await secret.inspect()).finalized).toBe(false)
  expect(snapshot.topics.messages).toBeUndefined()

  // A late private fact at a closed public timestamp remains eligible in its own partition.
  const late = await session.command('say', 'private-arrived-after-checkpoint', { authorTimestampMs: 2n })
  expect((await late.materialized()).outcome).toBe('accepted')
  expect(session.admission.status().excludedOpIds.has(late.id)).toBe(false)
  expect(session.readEvents({ topics: ['message'] }).events.map(event => event.payload)).toEqual(['private-before-checkpoint', 'private-arrived-after-checkpoint'])
  expect(session.readEvents({ view: 'final' }).events.some(event => event.topic === 'message')).toBe(false)

  // The full checkpoint remains usable, but its exact history and state are private CAS values.
  const full = await session.checkpoint()
  expect(full.cache.stateRoot).toBe(session.revision().stateRoot)
  expect(full.cache.historyDigest).toBe(session.revision().historyDigest)
  expect(await session.cas.get(parseCasRef(full.derivation.drvRef), 'public')).toBeNull()
  expect(await session.cas.get(parseCasRef(full.historyRef), 'public')).toBeNull()
  const publicFacts = await session.exportPublicControlFacts()
  const publicText = publicFacts.casNodes.map(node => new TextDecoder().decode(node.bytes)).join('')
  expect(publicText).not.toContain('private-before-checkpoint')
  expect(publicText).not.toContain(secret.id)
  expect(publicText).not.toContain(late.id)

  // Installing only that public control state must never silently erase private application state.
  const before = session.revision()
  await expect(session.admission.bootstrapFromCheckpoint(evidence, snapshot)).rejects.toThrow('CHECKPOINT_CONTROL_SCOPE_ONLY')
  expect(session.admission.status().pinnedFrontier).toBeNull()
  expect(session.revision()).toEqual(before)
})
