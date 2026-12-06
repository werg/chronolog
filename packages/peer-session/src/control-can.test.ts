/**
 * A blind host's capability checks (`controlCan`) agree with `$admission`'s own `can`: the
 * roster lists what the program grants, and the host adds only time (member expiry).
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeOperationCore, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { controlCan, openBlindHostControl } from './blind-host.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const input = (raw: Uint8Array) => {
  const signed = decodeSignedOperation(raw)
  return { opId: operationIdDigest(signed.coreBytes), core: decodeOperationCore(signed.coreBytes), verified: true as const }
}
async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

describe('controlCan', () => {
  it('expires a member at its expiresAtMs, blocks nothing else, and matches the program', async () => {
    const a = await member(), temp = await member(), reader = await member(), stranger = await member()
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
      topics: { notes: { module: 'chronolog/reducer' } },
    })
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: a.identity, managedWrapKey: a.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]),
    })
    closes.push(() => session.close())
    const expiresAtMs = 5_000_000
    await (await session.admitMember({ publicKey: temp.identity.publicKey, wrapKey: temp.wrap.publicKey, writer: true, publisher: true, expiresAtMs, authorTimestampMs: 1_000n })).materialized()
    await (await session.admitMember({ publicKey: reader.identity.publicKey, wrapKey: reader.wrap.publicKey, writer: false, authorTimestampMs: 1_010n })).materialized()

    const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    closes.push(async () => host.dispose())
    await host.apply({ publicOps: (await session.exportPublicControlFacts()).publicOps.map(input) })
    const roster = (await host.summary()).roster
    expect(roster.expiresAtMs).toEqual({ [temp.identity.publicKey]: expiresAtMs })

    const t = temp.identity.publicKey
    for (const role of ['reader', 'writer', 'publisher'] as const) {
      expect(controlCan(roster, role, t, expiresAtMs)).toBe(true)
      expect(controlCan(roster, role, t, expiresAtMs + 1)).toBe(false)
    }
    expect(controlCan(roster, 'administrator', t, 0)).toBe(false)
    expect(controlCan(roster, 'reader', reader.identity.publicKey, Number.MAX_SAFE_INTEGER)).toBe(true)
    expect(controlCan(roster, 'writer', reader.identity.publicKey, 0)).toBe(false)
    expect(controlCan(roster, 'administrator', a.identity.publicKey, Number.MAX_SAFE_INTEGER)).toBe(true)
    expect(controlCan(roster, 'reader', stranger.identity.publicKey, 0)).toBe(false)

    // The program's own answer at the same instants.
    const can = async (capability: string, actor: string, atMs: number) =>
      (await session.query('$admission', { kind: 'can', capability, actor, atMs })).value
    expect(await can('writer', t, expiresAtMs)).toBe(true)
    expect(await can('writer', t, expiresAtMs + 1)).toBe(false)
  })

  it('expires multisig members (not signers) on-log and on the host', async () => {
    const a = await member(), temp = await member()
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
      topics: { $admission: { module: 'chronolog/admission', export: 'multisigAdmission',
        initialState: { threshold: 1, signers: [a.identity.publicKey], members: {}, proposals: {} } } },
    })
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: a.identity, managedWrapKey: a.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]),
    })
    closes.push(() => session.close())
    const expiresAtMs = 5_000_000
    await (await session.submit({ updates: [{ topic: '$admission', input: { action: 'propose', id: 'add', kind: 'setMember',
      member: { publicKey: temp.identity.publicKey, wrapKey: temp.wrap.publicKey, reader: true, writer: true, administrator: false, publisher: false, expiresAtMs } } }],
      authorTimestampMs: 1_000n })).materialized()
    const can = async (capability: string, actor: string, atMs: number) =>
      (await session.query('$admission', { kind: 'can', capability, actor, atMs })).value
    expect(await can('writer', temp.identity.publicKey, expiresAtMs)).toBe(true)
    expect(await can('writer', temp.identity.publicKey, expiresAtMs + 1)).toBe(false)
    expect(await can('administrator', a.identity.publicKey, Number.MAX_SAFE_INTEGER)).toBe(true)
    const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    closes.push(async () => host.dispose())
    await host.apply({ publicOps: (await session.exportPublicControlFacts()).publicOps.map(input) })
    const roster = (await host.summary()).roster
    expect(controlCan(roster, 'writer', temp.identity.publicKey, expiresAtMs + 1)).toBe(false)
    expect(controlCan(roster, 'administrator', a.identity.publicKey, Number.MAX_SAFE_INTEGER)).toBe(true)
  })

  it('matches openAdmission moderators and antiSpam.requireVouch on-log and on the host', async () => {
    const admin = await member(), mod = await member(), vouched = await member(), stranger = await member()
    const created = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      topics: {
        $admission: {
          module: 'chronolog/admission',
          export: 'openAdmission',
          initialState: {
            admins: [admin.identity.publicKey],
            moderators: [mod.identity.publicKey],
            members: {},
            openRead: false,
            openWrite: true,
            antiSpam: { requireVouch: true },
          },
        },
        notes: { module: 'chronolog/reducer' },
      },
    })
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: admin.identity }),
      genesis: created.genesisBytes, casNodes: created.casNodes,
    })
    closes.push(() => session.close())
    await (await session.submit({
      updates: [{ topic: '$admission', input: { action: 'vouchAuthor', publicKey: vouched.identity.publicKey } }],
      authorTimestampMs: 1_000n,
    })).materialized()

    const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes })
    closes.push(async () => host.dispose())
    await host.apply({ publicOps: (await session.exportPublicControlFacts()).publicOps.map(input) })
    const roster = (await host.summary()).roster

    const checkParity = async (role: 'reader' | 'writer' | 'administrator' | 'publisher', actor: string, expected: boolean) => {
      const programCan = (await session.query('$admission', { kind: 'can', capability: role, actor, atMs: 2_000 })).value
      expect(programCan).toBe(expected)
      expect(controlCan(roster, role, actor, 2_000)).toBe(expected)
    }

    await checkParity('reader', mod.identity.publicKey, true)
    await checkParity('writer', mod.identity.publicKey, true)
    await checkParity('administrator', mod.identity.publicKey, false)
    await checkParity('writer', vouched.identity.publicKey, true)
    await checkParity('writer', stranger.identity.publicKey, false)
    await checkParity('reader', stranger.identity.publicKey, false)

    // Blocking a vouched author revokes writer on both program and host.
    await (await session.submit({
      updates: [{ topic: '$admission', input: { action: 'blockAuthor', publicKey: vouched.identity.publicKey } }],
      authorTimestampMs: 2_000n,
    })).materialized()
    await host.apply({ publicOps: (await session.exportPublicControlFacts()).publicOps.map(input) })
    const blockedRoster = (await host.summary()).roster
    expect((await session.query('$admission', { kind: 'can', capability: 'writer', actor: vouched.identity.publicKey, atMs: 3_000 })).value).toBe(false)
    expect(controlCan(blockedRoster, 'writer', vouched.identity.publicKey, 3_000)).toBe(false)
  })

  it('preserves consensusPartitions across subsequent ops in openAdmission and multisigAdmission', async () => {
    const admin = await member(), other = await member()
    for (const preset of ['openAdmission', 'multisigAdmission'] as const) {
      const created = await createLogGenesis({
        creator: { publicKey: admin.identity.publicKey, reader: true, writer: true, administrator: true },
        privateLog: false,
        topics: {
          $admission: {
            module: 'chronolog/admission',
            export: preset,
            initialState: preset === 'openAdmission'
              ? { admins: [admin.identity.publicKey], members: {}, openRead: true, openWrite: true }
              : { threshold: 1, signers: [admin.identity.publicKey], members: {}, proposals: {} },
          },
          notes: { module: 'chronolog/reducer' },
        },
      })
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: admin.identity }),
        genesis: created.genesisBytes, casNodes: created.casNodes,
      })
      closes.push(() => session.close())
      if (preset === 'openAdmission') {
        await (await session.admission.activateConsensus({ members: [admin.identity.publicKey], threshold: 1, partition: 'log' }, { authorTimestampMs: 1_000n })).materialized()
        await (await session.submit({
          updates: [{ topic: '$admission', input: { action: 'vouchAuthor', publicKey: other.identity.publicKey } }],
          authorTimestampMs: 2_000n,
        })).materialized()
      } else {
        const op = await session.admission.activateConsensus({ members: [admin.identity.publicKey], threshold: 1, partition: 'log' }, { authorTimestampMs: 1_000n })
        await op.materialized()
        // Multisig activates via proposal; verify direct activateConsensus or proposal preserves consensusPartitions.
        const contract = {
          format: 'chronolog-consensus-contract/v1',
          epoch: 0,
          partition: 'log',
          verifier: { module: `cas:sha256-${'0'.repeat(64)}`, export: 'default' },
          config: { members: [admin.identity.publicKey], threshold: 1 },
        }
        await (await session.submit({
          updates: [{ topic: '$admission', input: { action: 'propose', id: 'act-cons', kind: 'activateConsensus', consensus: contract } }],
          authorTimestampMs: 1_500n,
        })).materialized()
        await (await session.submit({
          updates: [{ topic: '$admission', input: { action: 'propose', id: 'add-other', kind: 'setMember', member: { publicKey: other.identity.publicKey, reader: true, writer: false, administrator: false, publisher: false } } }],
          authorTimestampMs: 2_000n,
        })).materialized()
      }
      const scopes = (await session.query('$admission', { kind: 'consensusPartitions' })).value as Record<string, unknown>
      expect(Object.keys(scopes)).toEqual(['log'])
    }
  })
})
