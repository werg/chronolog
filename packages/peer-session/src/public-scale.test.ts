import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { signCapabilityAttestation } from '@chronolog/authority'
import { decodeSignedOperation, verifySignedOperation } from '@chronolog/protocol'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
} from './index.js'
import { openBlindHostControl, replayBlindHostControl } from './kernel.js'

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
  it('verifies stateless capability attestations without growing $admission.members, plus quotas, antiSpam, and moderation', async () => {
    const admin = await mkDevice()
    const mod = await mkDevice()
    const visitor = await mkDevice()
    const issuer = (await mkDevice()).identity

    const gen = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey },
      privateLog: false,
      imports: { 'app/board': BOARD_REDUCER },
      topics: { board: { module: 'app/board' } },
      capabilityPolicy: {
        issuerKey: issuer.publicKey,
        allowedCapabilities: ['writer', 'scope:comment'],
        maxAgeMs: 60_000,
      },
    })
    // Switch $admission to openAdmission (openRead: true, openWrite: false) with antiSpam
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
          capabilityPolicy: {
            issuerKey: issuer.publicKey,
            allowedCapabilities: ['writer', 'scope:comment'],
            maxAgeMs: 60_000,
          },
        },
      },
    }

    const sAdmin = await createApplicationSession({ device: admin, genesis: openGen, casNodes: gen.casNodes })
    const sMod = await createApplicationSession({ device: mod, genesis: openGen, casNodes: gen.casNodes })
    const sVisitor = await createApplicationSession({ device: visitor, genesis: openGen, casNodes: gen.casNodes })
    try {
      // 1. Unattested visitor cannot write when openWrite: false
      const rejectedNoAtt = await sVisitor.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: 10_000n,
        updates: [{ topic: 'board', input: { action: 'post', id: 'p0', text: 'no pass' } }],
      })
      expect((await rejectedNoAtt.materialized()).outcome).toBe('rejected')

      // 2. Attested visitor writes WITHOUT being recorded in $admission.members
      const att1 = await signCapabilityAttestation({
        logId: sAdmin.logId,
        publicKey: visitor.identity.publicKey,
        capabilities: ['writer', 'scope:comment'],
        issuedAt: 10_000,
        expiresAtMs: 40_000,
      }, issuer)
      const okPost1 = await sVisitor.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: 11_000n,
        attestation: att1,
        updates: [{ topic: 'board', input: { action: 'post', id: 'p1', text: 'hello world' } }],
      })
      expect((await okPost1.materialized()).outcome).toBe('accepted')
      // $admission.members stayed empty (only admin is synthesized in roster)!
      expect(sVisitor.admission.roster().members.some(m => m.publicKey === visitor.identity.publicKey)).toBe(false)

      // 3. antiSpam.minIntervalMs rejects rapid follow-up (< 1000ms after prev accepted op) via ctx.authorLastOpTime
      const tooFast = await sVisitor.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: 11_500n,
        attestation: att1,
        updates: [{ topic: 'board', input: { action: 'post', id: 'p2', text: 'spam' } }],
      })
      const tooFastMat = await tooFast.materialized()
      expect(tooFastMat.outcome).toBe('rejected')
      expect(tooFastMat.rejectionCode).toBe('quota:rate_limited')

      // 4. Second post after minIntervalMs succeeds, 3rd hits enforcePublicQuota maxPerWindow=2
      const okPost2 = await sVisitor.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: 13_000n,
        attestation: att1,
        updates: [{ topic: 'board', input: { action: 'post', id: 'p2', text: 'second ok' } }],
      })
      expect((await okPost2.materialized()).outcome).toBe('accepted')

      const quotaHit = await sVisitor.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: 15_000n,
        attestation: att1,
        updates: [{ topic: 'board', input: { action: 'post', id: 'p3', text: 'over quota' } }],
      })
      expect((await quotaHit.materialized()).rejectionCode).toBe('quota:rate_limited')

      // 5. Moderator hides post AND blocks visitor (even with a fresh valid attestation!)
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
      const postAfterBan = await sVisitor.submit({
        visibility: 'public',
        awaitMaterialized: true,
        authorTimestampMs: 25_000n,
        attestation: att1,
        updates: [{ topic: 'board', input: { action: 'post', id: 'p4', text: 'after ban' } }],
      })
      expect((await postAfterBan.materialized()).outcome).toBe('rejected')
      expect((sVisitor.topic('board') as { hidden: Record<string, unknown> }).hidden.p1).toBeTruthy()
    } finally {
      await sAdmin.close()
      await sMod.close()
      await sVisitor.close()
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
        minEpoch: 0, // even when asking for history backfill, tree epochs are skipped cleanly!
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

      // Explicit backfillMissingEpochBoxes({ minEpoch: 0 }) on a log with tree epochs skips tree epochs cleanly
      await expect(sAdmin.backfillMissingEpochBoxes({ minEpoch: 0 })).resolves.toBeGreaterThanOrEqual(1)
    } finally {
      await sAdmin.close()
      await sBob.close()
      await sCarol.close()
      await sDave.close()
    }
  })

  it('compacts blind-host control state into a frontier checkpoint and resumes without pre-frontier ops', async () => {
    const admin = await mkDevice()
    const m1 = await mkDevice()
    const m2 = await mkDevice()
    const m3 = await mkDevice()

    const gen = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey },
      privateLog: true,
    })
    const sAdmin = await createApplicationSession({ device: admin, genesis: gen.genesisBytes, casNodes: gen.casNodes, epochKeys: new Map([[0, gen.epoch0Key!]]) })
    try {
      await (await sAdmin.admitMember({ publicKey: m1.identity.publicKey, wrapKey: m1.wrapKey.publicKey, authorTimestampMs: 10_000n })).materialized()
      await (await sAdmin.admitMember({ publicKey: m2.identity.publicKey, wrapKey: m2.wrapKey.publicKey, authorTimestampMs: 20_000n })).materialized()

      const earlyFacts = await sAdmin.exportFacts({ includePrivateCas: false })
      const decodeOps = async (raws: readonly Uint8Array[]) => Promise.all(raws.map(async raw => {
        const signed = decodeSignedOperation(raw)
        const v = await verifySignedOperation(signed)
        return { opId: v.opId, core: v.core, verified: true as const }
      }))
      const earlyOps = await decodeOps(earlyFacts.publicOps)
      const pubCas = earlyFacts.casNodes.map(n => ({ hash: n.hash, bytes: n.bytes }))

      // 1. Open BlindHostControl, apply early ops, and compact to a checkpoint
      const host1 = await openBlindHostControl({ genesis: gen.genesis, publicCasNodes: pubCas })
      await host1.apply({ publicOps: earlyOps })
      const compacted = await host1.compactToCheckpoint()
      expect(compacted.frontierOpIds.length).toBe(earlyOps.length)
      expect(host1.publicOps.length).toBe(0) // pre-frontier ops dropped from live host!

      // 2. Author a tail op AFTER compaction
      await (await sAdmin.admitMember({ publicKey: m3.identity.publicKey, wrapKey: m3.wrapKey.publicKey, authorTimestampMs: 30_000n })).materialized()
      const allFacts = await sAdmin.exportFacts({ includePrivateCas: false })
      const allOps = await decodeOps(allFacts.publicOps)
      const earlySet = new Set(compacted.frontierOpIds)
      const tailOps = allOps.filter(o => !earlySet.has(o.opId.reduce((s, b) => s + b.toString(16).padStart(2, '0'), '')))
      expect(tailOps.length).toBe(1)

      // 3. Reopen a brand-new BlindHostControl from compacted checkpoint + ONLY tailOps (NO earlyOps!)
      const pinnedFrontier = {
        closedThroughMs: compacted.frontierMaxTimestampMs,
        stateRoot: compacted.stateRoot,
        historyDigest: compacted.historyDigest,
        includedOpIds: [...compacted.frontierOpIds],
      }
      const host2 = await openBlindHostControl({
        genesis: gen.genesis,
        publicCasNodes: allFacts.casNodes.map(n => ({ hash: n.hash, bytes: n.bytes })),
        checkpoint: {
          state: compacted.state,
          publicOps: tailOps,
          pinnedFrontier,
        },
      })
      expect(host2.restored?.resumed).toBe(true)
      const resumedSummary = await host2.summary()
      const fullSummary = await replayBlindHostControl({
        genesis: gen.genesis,
        publicOps: allOps,
        publicCasNodes: allFacts.casNodes.map(n => ({ hash: n.hash, bytes: n.bytes })),
      })

      expect(resumedSummary.stateRoot).toBe(fullSummary.stateRoot)
      expect(resumedSummary.historyDigest).toBe(fullSummary.historyDigest)
      expect(resumedSummary.roster.readers).toEqual(fullSummary.roster.readers)
      expect(resumedSummary.mailboxVerifyKeys).toEqual(fullSummary.mailboxVerifyKeys)

      // 4. One-shot replayBlindHostControl({ checkpointState }) also matches full replay identically
      const oneShot = await replayBlindHostControl({
        genesis: gen.genesis,
        publicOps: tailOps,
        publicCasNodes: allFacts.casNodes.map(n => ({ hash: n.hash, bytes: n.bytes })),
        checkpointState: compacted.state,
        pinnedFrontier,
      })
      expect(oneShot.stateRoot).toBe(fullSummary.stateRoot)
      expect(oneShot.historyDigest).toBe(fullSummary.historyDigest)

      host1.dispose()
      host2.dispose()
    } finally {
      await sAdmin.close()
    }
  })
})
