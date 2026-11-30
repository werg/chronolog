import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { signHostAttestationV2, signHostPass } from '@chronolog/authority'
import { decodeSignedOperation, verifySignedOperation } from '@chronolog/protocol'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
} from './index.js'
import { openBlindHostControl } from './kernel.js'

const BOARD_REDUCER = `
import { enforcePublicQuota, moderateItem } from 'chronolog/quotas';

export default {
  reduce(state, tx, ctx) {
    const s = state && typeof state === 'object' ? state : { posts: {}, hidden: {}, quotas: {} };
    const input = tx.payload || {};
    if (input.action === 'hide' || input.action === 'unhide') {
      const mod = moderateItem(s.hidden, input.id, input.action === 'hide', tx, ctx, input.reason);
      if (!mod.ok) return mod;
      return { ok: true, state: { ...s, hidden: mod.hidden } };
    }
    if (input.action === 'post') {
      if (!ctx.can('writer') && !ctx.can('scope:comment')) return { ok: false, code: 'unauthorized' };
      const q = enforcePublicQuota(s.quotas, tx, ctx, { capacity: 2, refillPerSec: 0.01, maxBuckets: 32, maxPayloadBytes: 512 });
      if (!q.ok) return q;
      const posts = { ...(s.posts || {}), [input.id]: { author: tx.author, text: String(input.text || '') } };
      return { ok: true, state: { ...s, posts, quotas: q.buckets } };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state, input) {
    const s = state && typeof state === 'object' ? state : { posts: {}, hidden: {} };
    return s;
  },
};
`

const KV_REDUCER = `
export default {
  reduce(state, tx, ctx) {
    if (!ctx.can('writer')) return { ok: false, code: 'unauthorized' };
    const s = state && typeof state === 'object' ? state : {};
    return { ok: true, state: { ...s, [tx.payload.key]: tx.payload.value } };
  },
};
`

async function mkDevice() {
  return openApplicationDevice({ store: new MemoryBytesStore(), create: true })
}

describe('Public & large-group scaling primitives', () => {
  it('honours host passes for writers without growing $admission.members, plus quotas, antiSpam, and moderation', async () => {
    const admin = await mkDevice()
    const mod = await mkDevice()
    const visitor = await mkDevice()
    const late = await mkDevice()
    const host = (await mkDevice()).identity

    const passes = { capabilities: ['writer'] as const, maxAgeMs: 60_000, minIssuedAtMs: 5_000 }
    const gen = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey },
      privateLog: false,
      imports: { 'app/board': BOARD_REDUCER },
      topics: { board: { module: 'app/board' } },
      hostPublicKey: host.publicKey,
      passes: { ...passes, capabilities: [...passes.capabilities] },
    })
    expect((gen.genesis.initialTopics.$admission as { admission: unknown }).admission)
      .toEqual({ hostKey: host.publicKey, passes: { maxAgeMs: 60_000, minIssuedAtMs: 5_000, capabilities: ['writer'] } })
    // Switch $admission to openAdmission (openRead: true, openWrite: false) with antiSpam; the
    // open preset carries the same attested policy object (hostKey + passes).
    const openGen = {
      ...gen.genesis,
      initialTopics: {
        ...gen.genesis.initialTopics,
        $reducers: {
          ...(gen.genesis.initialTopics.$reducers as Record<string, unknown>),
          topics: {
            ...((gen.genesis.initialTopics.$reducers as { topics: Record<string, unknown> }).topics),
            $admission: { module: 'chronolog/admission', export: 'openAdmission' },
          },
        },
        $admission: {
          admins: [admin.identity.publicKey],
          moderators: [mod.identity.publicKey],
          openRead: true,
          openWrite: false,
          antiSpam: { minIntervalMs: 1_000, maxPayloadBytes: 512 },
          admission: (gen.genesis.initialTopics.$admission as { admission: unknown }).admission,
        },
      },
    } as typeof gen.genesis

    const sAdmin = await createApplicationSession({ device: admin, genesis: openGen, casNodes: gen.casNodes })
    const sMod = await createApplicationSession({ device: mod, genesis: openGen, casNodes: gen.casNodes })
    const sVisitor = await createApplicationSession({ device: visitor, genesis: openGen, casNodes: gen.casNodes })
    const sLate = await createApplicationSession({ device: late, genesis: openGen, casNodes: gen.casNodes })
    const post = async (s: typeof sVisitor, at: bigint, id: string, attestation?: { readonly payload: unknown; readonly signature: string }) => {
      const op = await s.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: at,
        ...(attestation === undefined ? {} : { attestation: attestation as never }),
        updates: [{ topic: 'board', input: { action: 'post', id, text: id } }],
      })
      return op.materialized()
    }
    try {
      // 1. Unattested visitor cannot write when openWrite: false
      expect((await post(sVisitor, 10_000n, 'p0')).outcome).toBe('rejected')

      // 2. A pass lets the visitor write WITHOUT being recorded in $admission.members
      const att1 = await signHostPass({
        logId: sAdmin.logId,
        publicKey: visitor.identity.publicKey,
        capabilities: ['writer'],
        issuedAt: 10_000,
        expiresAtMs: 40_000,
      }, host)
      expect(att1.payload.grant).toBe('pass')
      expect((await post(sVisitor, 11_000n, 'p1', att1)).outcome).toBe('accepted')
      expect(sVisitor.admission.roster().members.some(m => m.publicKey === visitor.identity.publicKey)).toBe(false)

      // 3. antiSpam.minIntervalMs rejects a rapid follow-up via ctx.authorLastOpTime
      const tooFast = await post(sVisitor, 11_500n, 'p2', att1)
      expect(tooFast.outcome).toBe('rejected')
      expect(tooFast.rejectionCode).toBe('quota:rate_limited')

      // 4. Second post after minIntervalMs succeeds, 3rd hits enforcePublicQuota capacity=2
      expect((await post(sVisitor, 13_000n, 'p2', att1)).outcome).toBe('accepted')
      expect((await post(sVisitor, 15_000n, 'p3', att1)).rejectionCode).toBe('quota:rate_limited')

      // 5. Records that are not passes, and passes outside their window, never act.
      const base = { logId: sAdmin.logId, publicKey: late.identity.publicKey, capabilities: ['writer'] }
      const memberRecord = await signHostAttestationV2({ ...base, accountId: 'acct', issuedAt: 20_000, expiresAtMs: 80_000 }, host)
      expect((await post(sLate, 20_000n, 'm0', memberRecord)).outcome).toBe('rejected')
      const explicitMember = await signHostAttestationV2({ ...base, grant: 'member', issuedAt: 20_000, expiresAtMs: 80_000 }, host)
      expect((await post(sLate, 20_000n, 'm1', explicitMember)).outcome).toBe('rejected')
      const expired = await signHostPass({ ...base, issuedAt: 20_000, expiresAtMs: 21_000 }, host)
      expect((await post(sLate, 21_000n, 'm2', expired)).outcome).toBe('rejected')
      const preMin = await signHostPass({ ...base, issuedAt: 4_000, expiresAtMs: 30_000 }, host)
      expect((await post(sLate, 5_000n, 'm3', preMin)).outcome).toBe('rejected')
      const longLived = await signHostPass({ ...base, issuedAt: 20_000, expiresAtMs: 500_000 }, host)
      expect((await post(sLate, 20_000n + 60_001n, 'm4', longLived)).outcome).toBe('rejected') // past maxAgeMs
      const otherSigner = await signHostPass({ ...base, issuedAt: 20_000, expiresAtMs: 80_000 }, admin.identity)
      expect((await post(sLate, 20_000n, 'm5', otherSigner)).outcome).toBe('rejected')
      // A pass never grants administrator, even when the host signs one that claims it.
      await expect(signHostPass({ ...base, capabilities: ['administrator'], issuedAt: 20_000, expiresAtMs: 80_000 }, host)).rejects.toThrow('HOST_PASS_CAPABILITIES_INVALID')
      const adminClaim = await signHostAttestationV2({ ...base, grant: 'pass', capabilities: ['administrator', 'writer', 'scope:moderate'], issuedAt: 20_000, expiresAtMs: 80_000 }, host)
      const escalate = await sLate.submit({
        visibility: 'public', awaitMaterialized: true, authorTimestampMs: 20_000n, attestation: adminClaim,
        updates: [{ topic: '$admission', input: { action: 'setOpen', openWrite: true } }],
      })
      expect((await escalate.materialized()).outcome).toBe('rejected')
      const valid = await signHostPass({ ...base, issuedAt: 20_000, expiresAtMs: 80_000 }, host)
      expect((await post(sLate, 20_000n, 'm6', valid)).outcome).toBe('accepted')

      // 6. canAct on a blind-host replica agrees with the reducers.
      const facts = await sLate.exportFacts({ includePrivateCas: false })
      await sAdmin.mergeFacts(await sVisitor.exportFacts())
      const allFacts = await sAdmin.exportFacts({ includePrivateCas: false })
      const publicOps = await Promise.all([...allFacts.publicOps, ...facts.publicOps].map(async raw => {
        const v = await verifySignedOperation(decodeSignedOperation(raw))
        return { opId: v.opId, core: v.core, verified: true as const }
      }))
      const control = await openBlindHostControl({ genesis: openGen, publicCasNodes: allFacts.casNodes.map(n => ({ hash: n.hash, bytes: n.bytes })) })
      try {
        await control.apply({ publicOps })
        const lateKey = late.identity.publicKey
        expect(await control.canAct({ actor: lateKey, capability: 'writer', atMs: 20_000 })).toBe(false)
        expect(await control.canAct({ actor: lateKey, capability: 'writer', atMs: 20_000, attestation: valid })).toBe(true)
        expect(await control.canAct({ actor: lateKey, capability: 'reader', atMs: 20_000, attestation: valid })).toBe(true)
        expect(await control.canAct({ actor: lateKey, capability: 'writer', atMs: 80_000, attestation: valid })).toBe(false)
        expect(await control.canAct({ actor: lateKey, capability: 'writer', atMs: 20_000, attestation: memberRecord })).toBe(false)
        expect(await control.canAct({ actor: lateKey, capability: 'writer', atMs: 5_000, attestation: preMin })).toBe(false)
        expect(await control.canAct({ actor: lateKey, capability: 'administrator', atMs: 20_000, attestation: adminClaim })).toBe(false)
        expect(await control.canAct({ actor: lateKey, capability: 'scope:moderate', atMs: 20_000, attestation: adminClaim })).toBe(false)
        expect(await control.canAct({ actor: lateKey, capability: 'writer', atMs: 20_000, attestation: adminClaim })).toBe(true)
        expect(await control.canAct({ actor: visitor.identity.publicKey, capability: 'writer', atMs: 20_000, attestation: valid })).toBe(false)
        expect(await control.canAct({ actor: admin.identity.publicKey, capability: 'administrator', atMs: 20_000 })).toBe(true)
      } finally {
        control.dispose()
      }

      // 7. Moderator hides a post AND blocks the visitor (even with a valid pass)
      await sMod.mergeFacts(await sVisitor.exportFacts())
      const hideOp = await sMod.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: 16_000n,
        updates: [{ topic: 'board', input: { action: 'hide', id: 'p1', reason: 'off-topic' } }],
      })
      expect((await hideOp.materialized()).outcome).toBe('accepted')
      const blockOp = await sMod.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: 16_100n,
        updates: [{ topic: '$admission', input: { action: 'blockAuthor', publicKey: visitor.identity.publicKey, reason: 'spam' } }],
      })
      expect((await blockOp.materialized()).outcome).toBe('accepted')

      await sVisitor.mergeFacts(await sMod.exportFacts())
      expect((await post(sVisitor, 25_000n, 'p4', att1)).outcome).toBe('rejected')
      expect((sVisitor.topic('board') as { hidden: Record<string, unknown> }).hidden.p1).toBeTruthy()

      // 8. An administrator turns passes off; the same valid pass stops acting.
      await sAdmin.mergeFacts(await sLate.exportFacts())
      const off = await sAdmin.submit({
        visibility: 'public', awaitMaterialized: true, authorTimestampMs: 30_000n,
        updates: [{ topic: '$admission', input: { action: 'setPasses', passes: null } }],
      })
      expect((await off.materialized()).outcome).toBe('accepted')
      await sLate.mergeFacts(await sAdmin.exportFacts())
      expect((await post(sLate, 31_000n, 'm7', valid)).outcome).toBe('rejected')
      const bad = await sAdmin.submit({
        visibility: 'public', awaitMaterialized: true, authorTimestampMs: 32_000n,
        updates: [{ topic: '$admission', input: { action: 'setPasses', passes: { capabilities: ['administrator'] } } }],
      })
      expect((await bad.materialized()).rejectionCode).toBe('invalid_passes')
    } finally {
      await sAdmin.close()
      await sMod.close()
      await sVisitor.close()
      await sLate.close()
    }
  })

  it('a pass never admits a member, and passes are inert on private logs', async () => {
    const admin = await mkDevice()
    const bob = await mkDevice()
    const host = (await mkDevice()).identity

    // Attested public log: a pass admits a writer op, but never a member.
    const pub = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey },
      privateLog: false,
      imports: { 'app/kv': KV_REDUCER },
      topics: { kv: { module: 'app/kv' } },
      hostPublicKey: host.publicKey,
      passes: { capabilities: ['writer'] },
    })
    const sAdmin = await createApplicationSession({ device: admin, genesis: pub.genesisBytes, casNodes: pub.casNodes })
    const sBob = await createApplicationSession({ device: bob, genesis: pub.genesisBytes, casNodes: pub.casNodes })
    try {
      const pass = await signHostPass({ logId: sAdmin.logId, publicKey: bob.identity.publicKey, capabilities: ['writer'], issuedAt: 10_000, expiresAtMs: 50_000 }, host)
      const write = await sBob.submit({
        visibility: 'public', awaitMaterialized: true, authorTimestampMs: 11_000n, attestation: pass,
        updates: [{ topic: 'kv', input: { key: 'a', value: 1 } }],
      })
      expect((await write.materialized()).outcome).toBe('accepted')
      const admit = await sAdmin.submit({
        visibility: 'public', awaitMaterialized: true, authorTimestampMs: 11_000n,
        updates: [{ topic: '$admission', input: { action: 'setMember', member: { publicKey: bob.identity.publicKey, wrapKey: bob.wrapKey.publicKey, reader: true, writer: true }, attestation: pass } }],
      })
      expect((await admit.materialized()).rejectionCode).toBe('attestation_grant_mismatch')
    } finally {
      await sAdmin.close()
      await sBob.close()
    }

    const owner = await mkDevice()
    await expect(createLogGenesis({
      creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey },
      privateLog: true,
      hostPublicKey: host.publicKey,
      passes: { capabilities: ['writer'] },
    })).rejects.toThrow('GENESIS_PRIVATE_PASSES')

    // Private log: the kernel rejects any op carrying an attestation before a reducer runs.
    const priv = await createLogGenesis({
      creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey },
      privateLog: true,
      imports: { 'app/kv': KV_REDUCER },
      topics: { kv: { module: 'app/kv' } },
      hostPublicKey: host.publicKey,
    })
    const sPriv = await createApplicationSession({ device: owner, genesis: priv.genesisBytes, casNodes: priv.casNodes, epochKeys: new Map([[0, priv.epoch0Key!]]) })
    try {
      const pass = await signHostPass({ logId: sPriv.logId, publicKey: owner.identity.publicKey, capabilities: ['writer'], issuedAt: 10_000, expiresAtMs: 50_000 }, host)
      const enc = await sPriv.submit({ awaitMaterialized: true, authorTimestampMs: 11_000n, attestation: pass, updates: [{ topic: 'kv', input: { key: 'a', value: 1 } }] })
      expect((await enc.materialized()).rejectionCode).toBe('attestation_private_log')
      const pubOp = await sPriv.submit({
        visibility: 'public', awaitMaterialized: true, authorTimestampMs: 12_000n, attestation: pass,
        updates: [{ topic: '$admission', input: { action: 'setSnapshotTrust', mode: 'verify' } }],
      })
      expect((await pubOp.materialized()).rejectionCode).toBe('attestation_private_log')
      const control = await openBlindHostControl({ genesis: priv.genesis, publicCasNodes: priv.casNodes.map(n => ({ hash: n.hash, bytes: n.bytes })) })
      try {
        await control.apply({ publicOps: [] })
        expect(await control.canAct({ actor: owner.identity.publicKey, capability: 'writer', atMs: 11_000 })).toBe(true)
        expect(await control.canAct({ actor: owner.identity.publicKey, capability: 'writer', atMs: 11_000, attestation: pass })).toBe(false)
      } finally {
        control.dispose()
      }
    } finally {
      await sPriv.close()
    }
  })

  it('auto-switches to TreeKEM past autoTreeThreshold, handles tree-epoch admissions/backfills cleanly, and supports forward-only joins', async () => {
    const admin = await mkDevice()
    const bob = await mkDevice()
    const carol = await mkDevice()
    const dave = await mkDevice()

    const gen = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey, ...(admin.pqWrapKey ? { pqWrapKey: admin.pqWrapKey.publicKey } : {}) },
      privateLog: true,
      keysPolicy: {
        autoTreeThreshold: 3,
        historyBackfill: 'none',
      },
      imports: { 'app/kv': KV_REDUCER },
      topics: { kv: { module: 'app/kv' } },
    })

    const sAdmin = await createApplicationSession({ device: admin, genesis: gen.genesisBytes, casNodes: gen.casNodes, epochKeys: new Map([[0, gen.epoch0Key!]]) })
    const sBob = await createApplicationSession({ device: bob, genesis: gen.genesisBytes, casNodes: gen.casNodes })
    const sCarol = await createApplicationSession({ device: carol, genesis: gen.genesisBytes, casNodes: gen.casNodes })
    const sDave = await createApplicationSession({ device: dave, genesis: gen.genesisBytes, casNodes: gen.casNodes })
    try {
      // Epoch 0: admin writes an encrypted secret before bob/carol/dave join
      const oldOp = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: 'kv', input: { key: 'old', value: 'epoch0-secret' } }],
      })
      await oldOp.materialized()

      // Admit bob (2 members total < autoTreeThreshold=3, historyBackfill='none' -> rotates to flat epoch 1, no epoch 0 box!)
      const admitBob = await sAdmin.admitMember({
        publicKey: bob.identity.publicKey,
        wrapKey: bob.wrapKey.publicKey,
        ...(bob.pqWrapKey ? { pqWrapKey: bob.pqWrapKey.publicKey } : {}),
      })
      expect((await admitBob.materialized()).outcome).toBe('accepted')
      expect(sAdmin.currentEpoch()).toBe(1)

      await sBob.mergeFacts(await sAdmin.exportFacts())
      // Forward-only join: bob has epoch 1, NOT epoch 0!
      expect(sBob.hasEpochKey(0)).toBe(false)
      expect(sBob.hasEpochKey(1)).toBe(true)

      // Bob writes & admin retains an epoch-1 secret so it settles at epoch 1 (not rewrapped into epoch 2/3)
      const ep1Op = await sBob.submit({
        awaitMaterialized: true,
        updates: [{ topic: 'kv', input: { key: 'ep1', value: 'epoch1-secret' } }],
      })
      await ep1Op.materialized()
      await sAdmin.mergeFacts(await sBob.exportFacts())
      await sBob.mergeFacts({
        publicOps: [], encryptedEnvelopes: [], casNodes: [], evidence: [],
        retentions: await sAdmin.retainMany([{ opId: ep1Op.id }]),
      })

      // Admit carol (3 members total >= autoTreeThreshold=3 -> auto-switches to TreeKEM epoch 2!)
      const admitCarol = await sAdmin.admitMember({
        publicKey: carol.identity.publicKey,
        wrapKey: carol.wrapKey.publicKey,
        ...(carol.pqWrapKey ? { pqWrapKey: carol.pqWrapKey.publicKey } : {}),
      })
      expect((await admitCarol.materialized()).outcome).toBe('accepted')
      expect(sAdmin.currentEpoch()).toBe(2)
      expect(sAdmin.keysState().groups.default?.epochs['2']?.treeRef).toMatch(/^cas:sha256-/u)

      // Admit dave AFTER a tree epoch exists (previously threw tree_epoch_grant_invalid in sealHeldEpochs!)
      const admitDave = await sAdmin.admitMember({
        publicKey: dave.identity.publicKey,
        wrapKey: dave.wrapKey.publicKey,
        ...(dave.pqWrapKey ? { pqWrapKey: dave.pqWrapKey.publicKey } : {}),
        minEpoch: 0, // explicit backfill includes epochs the admitter can open
      })
      expect((await admitDave.materialized()).outcome).toBe('accepted')
      expect(sAdmin.currentEpoch()).toBe(3)
      expect(sAdmin.keysState().groups.default?.epochs['3']?.treeRef).toMatch(/^cas:sha256-/u)

      // backfillMissingEpochBoxes respects historyBackfill: 'none' by default (returns 0)
      expect(await sAdmin.backfillMissingEpochBoxes()).toBe(0)

      // Write an encrypted op at epoch 3 and verify carol & dave open the TreeKEM epoch and decrypt it
      await (await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: 'kv', input: { key: 'fresh', value: 'epoch3-tree' } }],
      })).materialized()

      const facts = await sAdmin.exportFacts()
      await sCarol.mergeFacts(facts)
      await sDave.mergeFacts(facts)
      expect(sCarol.hasEpochKey(0)).toBe(false)
      expect(sCarol.hasEpochKey(1)).toBe(false)
      expect(sCarol.hasEpochKey(3)).toBe(true)
      expect(sDave.hasEpochKey(3)).toBe(true)
      expect((sDave.topic('kv') as Record<string, unknown>).fresh).toBe('epoch3-tree')
      expect((sCarol.topic('kv') as Record<string, unknown>).ep1).toBeUndefined() // forward-only!

      // Explicit backfillMissingEpochBoxes({ minEpoch: 0 }) fills missing boxes, including tree epochs
      await expect(sAdmin.backfillMissingEpochBoxes({ minEpoch: 0 })).resolves.toBeGreaterThanOrEqual(1)
    } finally {
      await sAdmin.close()
      await sBob.close()
      await sCarol.close()
      await sDave.close()
    }
  })
})
