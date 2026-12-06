import { afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity, type AdmissionEvidence } from '@chronolog/authority'
import { decodeOperationCore, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { signKeyExposure } from '../../materializer/src/key-exposure.js'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
} from '@chronolog/peer-session'
import { controlCan, openBlindHostControl } from '@chronolog/peer-session/kernel'
import { createWrapKeyPair, importWrapPrivateKey } from '../../peer-session/src/wrap-keys.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => {
  for (const close of closes.splice(0).reverse()) await close().catch(() => undefined)
})

const toKernelInput = (raw: Uint8Array) => {
  const signed = decodeSignedOperation(raw)
  return {
    opId: operationIdDigest(signed.coreBytes),
    core: decodeOperationCore(signed.coreBytes),
    verified: true as const,
  }
}

async function makeActor() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return {
    identity,
    wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) },
  }
}

const ROLES = ['reader', 'writer', 'administrator', 'publisher'] as const

describe('blind-host control 3-way differential chaos (controlCan === blindHost.canAct === replica $admission.can)', () => {
  it('maintains exact 3-way parity across openAdmission with vouching, blocking, moderators, and expiring explicit members under shuffled arrivals & restore', async () => {
    const admin = await makeActor()
    const actors = await Promise.all(Array.from({ length: 4 }, () => makeActor()))
    const allKeys = [admin.identity.publicKey, ...actors.map(a => a.identity.publicKey)]

    await fc.assert(
      fc.asyncProperty(
        fc.boolean(),
        fc.boolean(),
        fc.array(
          fc.oneof(
            fc.record({
              kind: fc.constant('admit' as const),
              who: fc.integer({ min: 0, max: 3 }),
              writer: fc.boolean(),
              publisher: fc.boolean(),
              expiresAtMs: fc.constantFrom(undefined, 2_000, 5_000),
            }),
            fc.record({ kind: fc.constant('vouch' as const), who: fc.integer({ min: 0, max: 3 }) }),
            fc.record({ kind: fc.constant('block' as const), who: fc.integer({ min: 0, max: 3 }) }),
            fc.record({ kind: fc.constant('unblock' as const), who: fc.integer({ min: 0, max: 3 }) }),
            fc.record({ kind: fc.constant('mod' as const), who: fc.integer({ min: 0, max: 3 }), enabled: fc.boolean() }),
          ),
          { minLength: 4, maxLength: 10 },
        ),
        fc.integer({ min: 1, max: 0x7fffffff }),
        async (openRead, requireVouch, ops, seed) => {
          const created = await createLogGenesis({
            creator: { publicKey: admin.identity.publicKey, reader: true, writer: true, administrator: true },
            privateLog: false,
            topics: {
              $admission: {
                module: 'chronolog/admission',
                export: 'openAdmission',
                initialState: {
                  admins: [admin.identity.publicKey],
                  moderators: [],
                  members: {},
                  openRead,
                  openWrite: true,
                  ...(requireVouch ? { antiSpam: { requireVouch: true } } : {}),
                },
              },
              notes: { module: 'chronolog/reducer' },
            },
          })
          const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: admin.identity })
          const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
          const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
          let restored: Awaited<ReturnType<typeof openBlindHostControl>> | undefined
          try {
            let ts = 100n
            for (const op of ops) {
              ts += 10n
              const target = actors[op.who]!
              if (op.kind === 'admit') {
                await (await session.submit({
                  updates: [{
                    topic: '$admission',
                    input: {
                      action: 'admitMember',
                      publicKey: target.identity.publicKey,
                      reader: true,
                      writer: op.writer,
                      publisher: op.publisher,
                      ...(op.expiresAtMs === undefined ? {} : { expiresAtMs: op.expiresAtMs }),
                    },
                  }],
                  authorTimestampMs: ts,
                })).materialized()
              } else if (op.kind === 'vouch') {
                await (await session.submit({
                  updates: [{ topic: '$admission', input: { action: 'vouchAuthor', publicKey: target.identity.publicKey } }],
                  authorTimestampMs: ts,
                })).materialized()
              } else if (op.kind === 'block') {
                await (await session.submit({
                  updates: [{ topic: '$admission', input: { action: 'blockAuthor', publicKey: target.identity.publicKey } }],
                  authorTimestampMs: ts,
                })).materialized()
              } else if (op.kind === 'unblock') {
                await (await session.submit({
                  updates: [{ topic: '$admission', input: { action: 'unblockAuthor', publicKey: target.identity.publicKey } }],
                  authorTimestampMs: ts,
                })).materialized()
              } else {
                await (await session.submit({
                  updates: [{ topic: '$admission', input: { action: 'setModerator', publicKey: target.identity.publicKey, enabled: op.enabled } }],
                  authorTimestampMs: ts,
                })).materialized()
              }
            }

            // Deliver public ops in shuffled chunks to blind host, retract last, re-apply, then exportState & restore.
            const exported = (await session.exportPublicControlFacts()).publicOps.map(toKernelInput)
            const shuffled = exported.slice()
            let rng = seed >>> 0
            for (let i = shuffled.length - 1; i > 0; i--) {
              rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0
              const j = rng % (i + 1)
              ;[shuffled[i], shuffled[j]] = [shuffled[j]!, shuffled[i]!]
            }
            for (let i = 0; i < shuffled.length; i += 2) {
              await host.apply({ publicOps: shuffled.slice(i, i + 2) })
            }
            if (shuffled.length > 0) {
              const lastOp = shuffled[shuffled.length - 1]!
              const lastId = Buffer.from(lastOp.opId).toString('hex')
              await host.retract([lastId])
              await host.apply({ publicOps: [lastOp] })
            }

            const savedState = await host.exportState()
            restored = await openBlindHostControl({
              genesis: created.genesis,
              publicCasNodes: created.casNodes,
              restore: { state: savedState, publicOps: exported },
            })
            expect(restored.restored?.resumed).toBe(true)

            const roster = (await restored.summary()).roster
            const instants = [1_999, 2_000, 2_001, 5_000, 5_001]
            for (const actor of allKeys) {
              for (const role of ROLES) {
                for (const atMs of instants) {
                  const programCan = (await session.query('$admission', { kind: 'can', capability: role, actor, atMs })).value === true
                  const hostCanAct = await restored.canAct({ actor, capability: role, atMs })
                  const fastControlCan = controlCan(roster, role, actor, atMs)
                  expect(hostCanAct, `canAct mismatch role=${role} atMs=${atMs}`).toBe(programCan)
                  expect(fastControlCan, `controlCan mismatch role=${role} atMs=${atMs}`).toBe(programCan)
                }
              }
            }
          } finally {
            restored?.dispose()
            host.dispose()
            await session.close()
            await device.close()
          }
        },
      ),
      { numRuns: 8, seed: 0xB11AD001 },
    )
  })

  it('maintains exact 3-way parity across attestedAdmission and multisigAdmission with expiring members and removals', async () => {
    const admin = await makeActor()
    const peers = await Promise.all(Array.from({ length: 3 }, () => makeActor()))
    const allKeys = [admin.identity.publicKey, ...peers.map(p => p.identity.publicKey)]

    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom('attested' as const, 'multisig' as const),
        fc.array(
          fc.record({
            who: fc.integer({ min: 0, max: 2 }),
            action: fc.constantFrom('admit' as const, 'remove' as const),
            writer: fc.boolean(),
            publisher: fc.boolean(),
            expiresAtMs: fc.constantFrom(undefined, 3_000, 6_000),
          }),
          { minLength: 4, maxLength: 8 },
        ),
        async (mode, steps) => {
          const created = await createLogGenesis({
            creator: {
              publicKey: admin.identity.publicKey,
              wrapKey: admin.wrap.publicKey,
              reader: true,
              writer: true,
              administrator: true,
            },
            privateLog: true,
            topics: mode === 'multisig'
              ? {
                $admission: {
                  module: 'chronolog/admission',
                  export: 'multisigAdmission',
                  initialState: { threshold: 1, signers: [admin.identity.publicKey], members: {}, proposals: {} },
                },
                notes: { module: 'chronolog/reducer' },
              }
              : { notes: { module: 'chronolog/reducer' } },
          })
          const device = await openApplicationDevice({
            store: new MemoryBytesStore(),
            create: true,
            managedSigner: admin.identity,
            managedWrapKey: admin.wrap,
          })
          const session = await createApplicationSession({
            device,
            genesis: created.genesisBytes,
            casNodes: created.casNodes,
            epochKeys: new Map([[0, created.epoch0Key!]]),
          })
          const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
          try {
            let ts = 100n
            let seq = 0
            for (const step of steps) {
              ts += 20n
              const target = peers[step.who]!
              if (mode === 'attested') {
                if (step.action === 'admit') {
                  await (await session.admitMember({
                    publicKey: target.identity.publicKey,
                    wrapKey: target.wrap.publicKey,
                    writer: step.writer,
                    publisher: step.publisher,
                    ...(step.expiresAtMs === undefined ? {} : { expiresAtMs: step.expiresAtMs }),
                    authorTimestampMs: ts,
                  })).materialized()
                } else {
                  await session.removeMember(target.identity.publicKey, { authorTimestampMs: ts }).catch(() => undefined)
                }
              } else {
                const pid = `p-${seq++}`
                if (step.action === 'admit') {
                  await (await session.submit({
                    updates: [{
                      topic: '$admission',
                      input: {
                        action: 'propose',
                        id: pid,
                        kind: 'setMember',
                        member: {
                          publicKey: target.identity.publicKey,
                          wrapKey: target.wrap.publicKey,
                          reader: true,
                          writer: step.writer,
                          administrator: false,
                          publisher: step.publisher,
                          ...(step.expiresAtMs === undefined ? {} : { expiresAtMs: step.expiresAtMs }),
                        },
                      },
                    }],
                    authorTimestampMs: ts,
                  })).materialized()
                } else {
                  await (await session.submit({
                    updates: [{
                      topic: '$admission',
                      input: { action: 'propose', id: pid, kind: 'removeMember', publicKey: target.identity.publicKey },
                    }],
                    authorTimestampMs: ts,
                  })).materialized()
                }
              }
            }

            const exported = (await session.exportPublicControlFacts()).publicOps.map(toKernelInput)
            await host.apply({ publicOps: exported.slice().reverse() })
            const roster = (await host.summary()).roster
            for (const actor of allKeys) {
              for (const role of ROLES) {
                for (const atMs of [2_999, 3_000, 3_001, 6_000, 6_001]) {
                  const programCan = (await session.query('$admission', { kind: 'can', capability: role, actor, atMs })).value === true
                  expect(await host.canAct({ actor, capability: role, atMs })).toBe(programCan)
                  expect(controlCan(roster, role, actor, atMs)).toBe(programCan)
                }
              }
            }
          } finally {
            host.dispose()
            await session.close()
            await device.close()
          }
        },
      ),
      { numRuns: 6, seed: 0xB11AD002 },
    )
  })

  it('resumes BlindHostControl restore cache cleanly without redundant replay when key_exposure evidence is present', async () => {
    const admin = await makeActor()
    const created = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      topics: { notes: { module: 'chronolog/reducer' } },
    })
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: admin.identity })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    let restored: Awaited<ReturnType<typeof openBlindHostControl>> | undefined
    try {
      await (await session.submit({ updates: [{ topic: 'notes', input: { k: 'v' } }], authorTimestampMs: 100n })).materialized()
      const exposure = signKeyExposure(created.logId, 'default', new Uint8Array(32).fill(7), {
        publicKey: admin.identity.publicKey,
        wrapKey: admin.wrap.publicKey,
      }) as unknown as AdmissionEvidence
      const publicOps = (await session.exportPublicControlFacts()).publicOps.map(toKernelInput)
      await host.apply({ publicOps, evidence: [exposure] })
      const saved = await host.exportState()

      restored = await openBlindHostControl({
        genesis: created.genesis,
        publicCasNodes: created.casNodes,
        restore: { state: saved, publicOps, evidence: [exposure] },
      })
      expect(restored.restored?.resumed).toBe(true)
      expect(restored.restored?.replayed).toBe(0)
      expect(restored.fingerprint).toBe(host.fingerprint)
    } finally {
      restored?.dispose()
      host.dispose()
      await session.close()
      await device.close()
    }
  })
})
