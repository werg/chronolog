import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  CHRONOLOG_VERSION,
  DEFAULT_RUNTIME_MANIFEST,
  signClaim,
  type JsonValue,
} from '@chronolog/protocol'
import { computeCasHash, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, UnsupportedReducerRuntimeError } from '@chronolog/materializer'
import {
  createApplicationSession,
  createLogGenesis,
  createSigningIdentity,
  openApplicationDevice,
} from './index.js'

const COUNTER_V1 = 'export default { reduce(s) { return { ok: true, state: ((typeof s === "number" ? s : 0) + 1) }; } }'
const COUNTER_V2 = 'export default { reduce(s) { return { ok: true, state: ((typeof s === "number" ? s : 0) + 10) }; } }'
const COUNTER_V3 = 'export default { reduce(s) { return { ok: true, state: ((typeof s === "number" ? s : 0) + 100) }; } }'
const EVIL_REDUCER = 'export default { reduce() { return { ok: true, state: -999 }; } }'

function casNodeFor(source: string): { readonly ref: string; readonly node: { readonly hash: string; readonly bytes: Uint8Array; readonly partition: 'public' } } {
  const bytes = utf8(source)
  const hash = computeCasHash(bytes)
  return { ref: `cas:sha256-${hash}`, node: { hash, bytes, partition: 'public' } }
}

async function signBuildClaim(
  authority: Awaited<ReturnType<typeof createSigningIdentity>>,
  outputRef: string,
  drvRef = `cas:sha256-${'aa'.repeat(32)}`,
): Promise<JsonValue> {
  return await signClaim({
    kind: 'build',
    drvRef,
    outputRef,
    runtime: DEFAULT_RUNTIME_MANIFEST.js,
  }, authority.publicKey, authority.privateKey) as unknown as JsonValue
}

describe('upgrade primitives', () => {
  it('enforces $reducers.runtime compatibility on TopicKernel open', async () => {
    const creator = await createSigningIdentity()
    const badJs = await createLogGenesis({
      creator: { publicKey: creator.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      runtime: { js: 'quickjs-ng@99.0.0', builtins: DEFAULT_RUNTIME_MANIFEST.builtins },
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(() => new TopicKernel({ genesis: badJs.genesisBytes, cas })).toThrow(UnsupportedReducerRuntimeError)

    const badBuiltin = await createLogGenesis({
      creator: { publicKey: creator.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      runtime: {
        js: DEFAULT_RUNTIME_MANIFEST.js,
        builtins: { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:crypto': 'crypto@99' },
      },
    })
    expect(() => new TopicKernel({ genesis: badBuiltin.genesisBytes, cas })).toThrow(UnsupportedReducerRuntimeError)
  })

  it('enforces per-topic trusted-authority upgrades even against administrators', async () => {
    const admin = await createSigningIdentity()
    const member = await createSigningIdentity()
    const ledgerAuthority = await createSigningIdentity()
    const securityAuthority = await createSigningIdentity()
    const auditor = await createSigningIdentity()

    const created = await createLogGenesis({
      creator: { publicKey: admin.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: member.publicKey, reader: true, writer: true, administrator: false }],
      privateLog: false,
      imports: {
        'app/ledger': COUNTER_V1,
        'app/notes': COUNTER_V1,
      },
      topics: {
        ledger: { module: 'app/ledger' },
        notes: { module: 'app/notes' },
      },
      builders: {
        builders: [ledgerAuthority.publicKey],
        auditors: [auditor.publicKey],
        threshold: 1,
        topicPolicies: {
          ledger: {
            authorities: [ledgerAuthority.publicKey],
            auditors: [auditor.publicKey],
            threshold: 1,
            requireAudit: true,
            allowAdminBypass: false,
            adminSubmitOnly: true,
          },
          $admission: {
            authorities: [securityAuthority.publicKey],
            threshold: 1,
            allowAdminBypass: false,
          },
        },
      },
      seals: {
        reducers: ['$reducers'],
        paths: [
          { topic: '$builders', path: 'topicPolicies', mode: 'append-only' },
        ],
      },
    })

    const adminDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: admin })
    const session = await createApplicationSession({
      device: adminDevice,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
    })

    try {
      const evil = casNodeFor(EVIL_REDUCER)
      const v2 = casNodeFor(COUNTER_V2)
      const v3 = casNodeFor(COUNTER_V3)
      await session.mergeFacts({
        publicOps: [],
        encryptedEnvelopes: [],
        casNodes: [evil.node, v2.node, v3.node],
        retentions: [],
        evidence: [],
      })

      // 1. Unprotected topic (`notes`) remains freely upgradeable by local administrators.
      const notesUpgrade = await (await session.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/notes': v2.ref } } }],
      })).materialized()
      expect(notesUpgrade.outcome).toBe('accepted')

      // 2. Protected topic (`ledger`) rejects unsigned admin upgrade — both direct binding AND alias swap!
      const evilDirect = await (await session.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { topics: { ledger: { module: evil.ref } } } }],
      })).materialized()
      expect(evilDirect.outcome).toBe('rejected')
      expect(evilDirect.rejectionCode).toBe('build_attestation_threshold_unmet')

      const evilAlias = await (await session.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/ledger': evil.ref } } }],
      })).materialized()
      expect(evilAlias.outcome).toBe('rejected')
      expect(evilAlias.rejectionCode).toBe('build_attestation_threshold_unmet')

      // 3. Admin cannot delete protected topic or weaken sealed `$builders.topicPolicies`.
      const deleteAttempt = await (await session.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { topics: { ledger: null } } }],
      })).materialized()
      expect(deleteAttempt.outcome).toBe('rejected')
      expect(deleteAttempt.rejectionCode).toBe('protected_topic_cannot_delete')

      const tamperPolicy = await (await session.submit({
        visibility: 'public',
        updates: [{ topic: '$builders', input: { action: 'removeTopicPolicy', topic: 'ledger' } }],
      })).materialized()
      expect(tamperPolicy.outcome).toBe('rejected')
      expect(tamperPolicy.rejectionCode).toBe('seal:path_append_only')

      // 4. Wrong authority key (securityAuthority signing for ledger) is rejected.
      const wrongAuthClaim = await signBuildClaim(securityAuthority, v2.ref)
      const wrongAuth = await (await session.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/ledger': v2.ref }, attestations: [wrongAuthClaim] } }],
      })).materialized()
      expect(wrongAuth.outcome).toBe('rejected')
      expect(wrongAuth.rejectionCode).toBe('build_attestation_threshold_unmet')

      // 5. Build claim without required audit claim is rejected (`audit_attestation_required`).
      const ledgerBuildClaim = await signBuildClaim(ledgerAuthority, v2.ref)
      const missingAudit = await (await session.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/ledger': v2.ref }, attestations: [ledgerBuildClaim] } }],
      })).materialized()
      expect(missingAudit.outcome).toBe('rejected')
      expect(missingAudit.rejectionCode).toBe('audit_attestation_required')

      // 6. Valid authority build claim + approved auditor claim upgrades `ledger` cleanly!
      const auditClaim = await signClaim({
        kind: 'audit',
        outputRef: v2.ref,
        verdict: 'approved',
      }, auditor.publicKey, auditor.privateKey) as unknown as JsonValue
      const validUpgrade = await (await session.submit({
        visibility: 'public',
        updates: [{
          topic: '$reducers',
          input: { imports: { 'app/ledger': v2.ref }, attestations: [ledgerBuildClaim, auditClaim] },
        }],
      })).materialized()
      expect(validUpgrade.outcome).toBe('accepted')

      // Verify the upgraded `ledger` reducer actually runs v2 (+10).
      await (await session.submit({
        visibility: 'public',
        updates: [{ topic: 'ledger', input: {} }],
      })).materialized()
      expect(session.topic('ledger')).toBe(10)

      // 7. Because `$builders.topicPolicies` is `append-only`, admins CAN add protection to `notes` later!
      const protectNotes = await (await session.submit({
        visibility: 'public',
        updates: [{
          topic: '$builders',
          input: { action: 'setTopicPolicy', topic: 'notes', policy: { authorities: [ledgerAuthority.publicKey], threshold: 1 } },
        }],
      })).materialized()
      expect(protectNotes.outcome).toBe('accepted')

      // Now even `notes` rejects unsigned admin upgrades!
      const notesBlocked = await (await session.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/notes': v3.ref } } }],
      })).materialized()
      expect(notesBlocked.outcome).toBe('rejected')
      expect(notesBlocked.rejectionCode).toBe('build_attestation_threshold_unmet')
    } finally {
      await session.close()
    }
  })

  it('tracks advisory minClientVersion on $admission without blocking older clients', async () => {
    const admin = await createSigningIdentity()
    const member = await createSigningIdentity()

    const created = await createLogGenesis({
      creator: { publicKey: admin.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: member.publicKey, reader: true, writer: true, administrator: false }],
      privateLog: false,
      minClientVersion: '0.1.0',
      imports: { 'app/counter': COUNTER_V1 },
      topics: { counter: { module: 'app/counter' } },
    })

    const adminDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: admin })
    const oldDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: member })

    const adminSession = await createApplicationSession({
      device: adminDevice,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      clientVersion: CHRONOLOG_VERSION,
    })
    const oldSession = await createApplicationSession({
      device: oldDevice,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      clientVersion: '0.0.9',
    })

    try {
      expect(adminSession.minClientVersion()).toBe('0.1.0')
      expect(adminSession.status.minClientVersion).toBe('0.1.0')
      expect(adminSession.status.clientUpgradeRecommended).toBeUndefined()
      expect((await adminSession.query('$admission', { kind: 'minClientVersion' })).value).toBe('0.1.0')

      // Older client sees advisory upgrade recommendation, yet reads and writes still work normally.
      expect(oldSession.status.minClientVersion).toBe('0.1.0')
      expect(oldSession.status.clientUpgradeRecommended).toEqual({ current: '0.0.9', minimum: '0.1.0' })
      const writeRes = await (await oldSession.submit({
        visibility: 'public',
        updates: [{ topic: 'counter', input: {} }],
      })).materialized()
      expect(writeRes.outcome).toBe('accepted')
      expect(oldSession.topic('counter')).toBe(1)

      // Non-admin cannot change minClientVersion.
      const nonAdminSet = await (await oldSession.setMinClientVersion('99.0.0')).materialized()
      expect(nonAdminSet.outcome).toBe('rejected')

      // Admin bumps minClientVersion above CHRONOLOG_VERSION -> admin sees recommendation too.
      const bumped = await (await adminSession.setMinClientVersion('99.0.0')).materialized()
      expect(bumped.outcome).toBe('accepted')
      expect(adminSession.minClientVersion()).toBe('99.0.0')
      expect(adminSession.status.clientUpgradeRecommended).toEqual({
        current: CHRONOLOG_VERSION,
        minimum: '99.0.0',
      })

      const wideVersion = '9007199254740993.0.0'
      expect((await (await adminSession.setMinClientVersion(wideVersion)).materialized()).outcome).toBe('accepted')
      expect(adminSession.status.clientUpgradeRecommended?.minimum).toBe(wideVersion)

      // Clearing with null removes the advisory minimum.
      const cleared = await (await adminSession.setMinClientVersion(null)).materialized()
      expect(cleared.outcome).toBe('accepted')
      expect(adminSession.minClientVersion()).toBeNull()
      expect(adminSession.status.minClientVersion).toBeUndefined()
      expect(adminSession.status.clientUpgradeRecommended).toBeUndefined()
    } finally {
      await adminSession.close()
      await oldSession.close()
    }
  })

  it('supports wildcard topicPolicies and distinguishes adminSubmitOnly vs open submission', async () => {
    const admin = await createSigningIdentity()
    const member = await createSigningIdentity()
    const releaseAuthority = await createSigningIdentity()

    const created = await createLogGenesis({
      creator: { publicKey: admin.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: member.publicKey, reader: true, writer: true, administrator: false }],
      privateLog: false,
      imports: { 'app/a': COUNTER_V1, 'app/b': COUNTER_V1 },
      topics: { a: { module: 'app/a' }, b: { module: 'app/b' } },
      builders: {
        builders: [releaseAuthority.publicKey],
        threshold: 1,
        topicPolicies: {
          '*': { allowAdminBypass: false, adminSubmitOnly: false },
          b: { allowAdminBypass: false, adminSubmitOnly: true },
        },
      },
    })

    const adminDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: admin })
    const memberDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: member })
    const adminSession = await createApplicationSession({ device: adminDevice, genesis: created.genesisBytes, casNodes: created.casNodes })
    const memberSession = await createApplicationSession({ device: memberDevice, genesis: created.genesisBytes, casNodes: created.casNodes })

    try {
      const v2 = casNodeFor(COUNTER_V2)
      await adminSession.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [v2.node], retentions: [], evidence: [] })
      await memberSession.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [v2.node], retentions: [], evidence: [] })

      // Query resolves exact and wildcard policies.
      expect((await adminSession.query('$builders', { kind: 'topicPolicy', topic: 'a' })).value).toMatchObject({
        authorities: [releaseAuthority.publicKey],
        allowAdminBypass: false,
        adminSubmitOnly: false,
      })
      expect((await adminSession.query('$builders', { kind: 'topicPolicy', topic: 'b' })).value).toMatchObject({
        allowAdminBypass: false,
        adminSubmitOnly: true,
      })

      // Even staging an unbound import requires authority attestation under wildcard '*'.
      const stagedUnsigned = await (await adminSession.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/staged': v2.ref } } }],
      })).materialized()
      expect(stagedUnsigned.outcome).toBe('rejected')
      expect(stagedUnsigned.rejectionCode).toBe('build_attestation_threshold_unmet')

      const claim = await signBuildClaim(releaseAuthority, v2.ref)

      // Non-admin CAN apply an authority-signed upgrade to `a` (`adminSubmitOnly: false`).
      const memberUpgradeA = await (await memberSession.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/a': v2.ref }, attestations: [claim] } }],
      })).materialized()
      expect(memberUpgradeA.outcome).toBe('accepted')

      // Non-admin CANNOT apply even an authority-signed upgrade to `b` (`adminSubmitOnly: true`).
      const memberUpgradeB = await (await memberSession.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/b': v2.ref }, attestations: [claim] } }],
      })).materialized()
      expect(memberUpgradeB.outcome).toBe('rejected')
      expect(memberUpgradeB.rejectionCode).toBe('admin_required')

      // Admin CAN apply the authority-signed upgrade to `b`.
      const adminUpgradeB = await (await adminSession.submit({
        visibility: 'public',
        updates: [{ topic: '$reducers', input: { imports: { 'app/b': v2.ref }, attestations: [claim] } }],
      })).materialized()
      expect(adminUpgradeB.outcome).toBe('accepted')
    } finally {
      await adminSession.close()
      await memberSession.close()
    }
  })
})
