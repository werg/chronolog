import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import {
  assertSnapshotFsmInvariants,
  createApplicationSession,
  createLogGenesis,
  createWrapKeyPair,
  importWrapPrivateKey,
  openApplicationDevice,
  stepSnapshotFsm,
  type ApplicationSession,
  type SnapshotFsmAction,
  type SnapshotFsmState,
  type SnapshotTraceEvent,
} from '@chronolog/peer-session'
import { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage } from '../../peer-session/src/snapshot-codec.js'
import { runTlaTraceValidation } from './tla.js'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')

const KV_REDUCER = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    next[tx.payload.key] = tx.payload.value;
    return { ok: true, state: next };
  },
  query(state, input) {
    return input && input.key ? ((state || {})[input.key] ?? null) : (state || {});
  },
};
`

const closes: (() => Promise<void>)[] = []
afterEach(async () => {
  for (const close of closes.splice(0).reverse()) {
    await close().catch(() => undefined)
  }
})

async function makeMember() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return {
    identity,
    wrap: {
      publicKey: pair.publicKey,
      privateKey: await importWrapPrivateKey(pair.privateKey),
    },
  }
}

const opIdHex = (raw: Uint8Array): string =>
  Buffer.from(operationIdDigest(decodeSignedOperation(raw).coreBytes)).toString('hex')

describe('SnapshotTrust FSM + live ApplicationSession trace validation & persisted rejection', () => {
  it('fast-check: signatures and caches never authorize state across arbitrary verifier histories', () => {
    const actionArb: fc.Arbitrary<SnapshotFsmAction> = fc.oneof(
      fc.record({ type: fc.constant('ReceiveBundle' as const), sealer: fc.constantFrom('s1', 's2'), frontier: fc.constantFrom(1, 2), forged: fc.boolean() }),
      fc.constantFrom('ReceiveSignature', 'ReceiveMemo', 'DeliverFacts', 'Recompute', 'SealOwnCache', 'SignCheckpoint', 'Reload', 'InvalidateEvidence').map(type => ({ type })),
    )
    fc.assert(fc.property(fc.array(actionArb, { minLength: 1, maxLength: 40 }), actions => {
      let state: SnapshotFsmState = { adoptedKind: 'none', adoptedSealer: 'none', adoptedFrontier: 0, adoptedForged: false, ownCacheSealed: false, checkpointSigned: false, rejectedPersisted: [], factsHeld: false }
      for (const action of actions) { state = stepSnapshotFsm(state, action); assertSnapshotFsmInvariants(state) }
    }), { seed: 20261130, numRuns: 300 })
  })

  it('persists rejected forged snapshot across cold reopen AND validates live onSnapshotTrace against SnapshotTrust.tla', async () => {
    const [admin, writer, victimMember] = await Promise.all([makeMember(), makeMember(), makeMember()])
    const created = await createLogGenesis({
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [
        { publicKey: writer.identity.publicKey, wrapKey: writer.wrap.publicKey, reader: true, writer: true },
        { publicKey: victimMember.identity.publicKey, wrapKey: victimMember.wrap.publicKey, reader: true, writer: false },
      ],
      privateLog: false,
      imports: { 'app/kv': KV_REDUCER },
      topics: { kv: { module: 'app/kv', initialState: {} } },
    })

    const open = async (
      m: Awaited<ReturnType<typeof makeMember>>,
      store: MemoryBytesStore = new MemoryBytesStore(),
      onSnapshotTrace?: (ev: SnapshotTraceEvent) => void,
      create = true,
    ): Promise<ApplicationSession> => {
      const device = await openApplicationDevice({
        store,
        ...(create ? { create: true as const } : {}),
        managedSigner: m.identity,
        managedWrapKey: m.wrap,
      })
      const session = await createApplicationSession({
        device,
        genesis: created.genesisBytes,
        casNodes: created.casNodes,
        ...(onSnapshotTrace ? { onSnapshotTrace } : {}),
      })
      closes.push(() => session.close())
      return session
    }

    // Honest history authored by admin
    const source = await open(admin)
    for (let i = 0; i < 4; i++) {
      await (await source.command('set', { key: `k${String(i)}`, value: i }, { authorTimestampMs: BigInt(1000 + i) })).materialized()
    }
    const honestFacts = await source.exportFacts()

    // Forged snapshot bundle sealed by writer claiming to cover admin's frontier with forged values
    const forger = await open(writer)
    for (let i = 0; i < 4; i++) {
      await (await forger.command('set', { key: `k${String(i)}`, value: 9999 }, { authorTimestampMs: BigInt(2000 + i) })).materialized()
    }
    const forgedOpened = (await openSnapshotBundle((await forger.exportMaterializedSnapshot())!, forger.logId, false, () => undefined))!
    const forgedBundle = await encodeSnapshotBundle({
      logId: source.logId,
      cache: { ...forgedOpened.cache, frontierOpIds: honestFacts.publicOps.map(opIdHex), frontierMaxTimestampMs: 1003n },
      casNodes: forgedOpened.casNodes,
      partitions: forgedOpened.header.partitions,
      envelopes: snapshotCoverage([]),
      evidence: [],
      sealer: writer.identity,
    })

    // Durable store shared across cold reopen for the victim replica
    const victimStore = new MemoryBytesStore()
    const liveEvents: SnapshotTraceEvent[] = []
    const victim1 = await open(victimMember, victimStore, ev => liveEvents.push(ev))

    // 1. Victim adopts forged bundle provisionally
    expect(await victim1.importMaterializedSnapshot(forgedBundle)).toBe(true)
    expect(victim1.snapshotProvisional).toBe(true)
    expect(await victim1.query('kv', { key: 'k0' })).not.toBe(9999)
    expect(liveEvents.map(e => e.action)).toEqual(['adopt'])
    expect(liveEvents[0]?.kind).toBe('provisional')

    // 2. Real facts arrive and settle -> forged bundle is detected, rejected, and persisted to BytesStore
    await victim1.mergeFacts({ ...honestFacts, casNodes: [], retentions: [] })
    expect(await victim1.settleProvisionalSnapshot()).toBe(false)
    expect(victim1.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(liveEvents.map(e => e.action)).toEqual(['adopt', 'reject'])
    expect(liveEvents[1]?.forged).toBe(true)

    // Close victim1 completely (simulate process shutdown / reload)
    await victim1.close()

    // 3. Cold reopen from the SAME durable BytesStore -> #rejectedBundles is hydrated from storage!
    const victim2 = await open(victimMember, victimStore, ev => liveEvents.push(ev), false)
    expect(await victim2.importMaterializedSnapshot(forgedBundle)).toBe(false)
    // No second 'adopt' event emitted!
    expect(liveEvents.map(e => e.action)).toEqual(['adopt', 'reject'])

    // 3b. A throwing onSnapshotTrace observer MUST NOT prevent rejecting a forged snapshot or replacing the kernel!
    const throwingStore = new MemoryBytesStore()
    const victimThrowing = await open(victimMember, throwingStore, () => { throw new Error('BOOM_SNAPSHOT_TRACE') })
    expect(await victimThrowing.importMaterializedSnapshot(forgedBundle)).toBe(true)
    await victimThrowing.mergeFacts({ ...honestFacts, casNodes: [], retentions: [] })
    expect(await victimThrowing.settleProvisionalSnapshot()).toBe(false)
    expect(victimThrowing.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(await victimThrowing.importMaterializedSnapshot(forgedBundle)).toBe(false)

    // 4. Project the real emitted live trace into SnapshotTrust.tla states and validate with tla-ts!
    const specSource = await readFile(join(REPO_ROOT, 'specs/tla/SnapshotTrust.tla'), 'utf8')
    const base = { adoptedKind: 'none', adoptedSealer: 'none', adoptedFrontier: 0, adoptedForged: false, ownCacheSealed: false, checkpointSigned: false, rejectedMem: { $tlaSet: [] }, factsHeld: false }
    const pending = { ...base, adoptedKind: 'pending', adoptedSealer: 's2', adoptedFrontier: 1, adoptedForged: true }
    const replayed = { ...base, adoptedKind: 'replayed', adoptedFrontier: 1, rejectedMem: { $tlaSet: [['s2', 1]] }, factsHeld: true }
    expect(liveEvents.some(event => event.action === 'reject' && event.forged === true)).toBe(true)
    const validated = await runTlaTraceValidation({
      specModuleName: 'SnapshotTrust', specSource,
      constantsConfig: 'CONSTANTS\n  Sealers = {"s1", "s2"}\n  Frontiers = {1, 2}\n',
      stateVars: Object.keys(base),
      trace: { format: 'chronolog-trace/v1', schema: 'SnapshotTrust/v2', init: base, steps: [
        { seq: 1, action: 'ReceiveBundle', args: {}, state: pending },
        { seq: 2, action: 'DeliverFacts', args: {}, state: { ...pending, factsHeld: true } },
        { seq: 3, action: 'Recompute', args: {}, state: replayed },
        { seq: 4, action: 'Reload', args: {}, state: replayed },
      ] },
    })
    expect(validated.verdict).toBe('proved')
  }, 30_000)
})
