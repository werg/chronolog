/**
 * Key groups past ~100 hybrid-PQ members: a removal's rotation names a public-CAS lockbox set
 * (`boxesRef`) instead of carrying ~2.4 KB per member inline, admissions grant through CAS grant
 * nodes (`epochBoxesRef`), so every control op stays far below MAX_CONTROL_OP_BYTES and `$keys`
 * below the topic-state limit; a blind host replays the same control state from the public CAS;
 * a control op over the bound fails at authoring (`CONTROL_OP_TOO_LARGE`); and tree groups admit.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { epochKeyCommitment, openEpochChainLink, type EpochChainLink } from '@chronolog/crypto'
import { decodeOperationCore, decodeSignedOperation, MAX_CONTROL_OP_BYTES, operationIdDigest } from '@chronolog/protocol'
import { createLogGenesis, hpkeOpenEpochKey } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createPqWrapKeyPair, createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { keyedMapGet } from './keyed-map.js'
import { readLockboxFromSet, resolveGrantedBox } from './lockbox-set.js'
import { replayBlindHostControl } from './blind-host.js'
import type { ApplicationSession } from './session.js'
import type { EpochKeyBox } from './genesis.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

interface Member { readonly publicKey: string; readonly wrapKey: string; readonly wrapPrivate: CryptoKey; readonly pqWrapKey: string; readonly pqSecret: Uint8Array }
async function member(): Promise<Member> {
  const identity = await createSigningIdentity()
  const wrap = await createWrapKeyPair()
  const pq = createPqWrapKeyPair()
  return { publicKey: identity.publicKey, wrapKey: wrap.publicKey, wrapPrivate: await importWrapPrivateKey(wrap.privateKey), pqWrapKey: pq.publicKey, pqSecret: pq.secretKey }
}

async function adminPage() {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, ...(device.pqWrapKey ? { pqWrapKey: device.pqWrapKey.publicKey } : {}), reader: true, writer: true, administrator: true },
    privateLog: true,
    imports: { 'app/kv': 'export default { reduce(s, tx) { return { ok: true, state: tx.payload } } }' },
    topics: { kv: { module: 'app/kv', initialState: null } },
  })
  const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
  closes.push(() => session.close())
  return { session, created }
}

async function newPublicOps(session: ApplicationSession, before: ReadonlySet<string>): Promise<Uint8Array[]> {
  const ids = session.factIds('public').ids('').filter(id => !before.has(id))
  return [...(await session.exportFactsById('public', ids)).publicOps]
}

type Epoch = { readonly epoch: number; readonly scopeLogId: string; readonly keyCommitment: string; readonly boxes: unknown; readonly boxesRef?: string; readonly activeMembers?: readonly string[]; readonly prev?: EpochChainLink; readonly treeRef?: string }
function epochOf(session: ApplicationSession, epoch: number): Epoch {
  return (session.topic('$keys') as unknown as { groups: Record<string, { epochs: Record<string, Epoch> }> }).groups.default!.epochs[String(epoch)]!
}

/** The member's box for `epoch`: inline, behind a grant ref, or in the epoch's lockbox set. */
async function boxFor(session: ApplicationSession, epoch: number, publicKey: string): Promise<EpochKeyBox | null> {
  const entry = epochOf(session, epoch)
  const get = async (h: string): Promise<Uint8Array | null> => (await session.cas.get(h, 'public'))?.bytes ?? null
  const inline = keyedMapGet(entry.boxes as never, publicKey)
  const found = inline !== undefined
    ? await resolveGrantedBox(inline, epoch, get)
    : entry.boxesRef !== undefined ? await readLockboxFromSet(entry.boxesRef, publicKey, get) : { box: null }
  return 'box' in found ? found.box : null
}

async function openKey(session: ApplicationSession, epoch: number, m: Member): Promise<Uint8Array | null> {
  const box = await boxFor(session, epoch, m.publicKey)
  if (box === null) return null
  const key = await hpkeOpenEpochKey(m.wrapPrivate, m.wrapKey, box, session.logId, epoch, m.pqSecret)
  return epochKeyCommitment(key) === epochOf(session, epoch).keyCommitment ? key : null
}

async function opens(session: ApplicationSession, epoch: number, m: Member): Promise<boolean> {
  return (await openKey(session, epoch, m)) !== null
}

/** Epoch `epoch - 1`'s key from epoch `epoch`'s key through the epoch's backward chain link. */
async function chainDown(session: ApplicationSession, epoch: number, key: Uint8Array): Promise<Uint8Array | null> {
  const next = epochOf(session, epoch)
  const prev = epochOf(session, epoch - 1)
  if (next.prev === undefined) return null
  return openEpochChainLink(key, next.prev, {
    registry: '$keys', group: 'default',
    next: { scopeLogId: next.scopeLogId, epoch, keyCommitment: next.keyCommitment },
    prev: { scopeLogId: prev.scopeLogId, epoch: epoch - 1, keyCommitment: prev.keyCommitment },
  })
}

describe('large key groups', () => {
  it('removing a member of a 500-member PQ group: one small op, every remaining member opens the new epoch; admission still works', async () => {
    const { session, created } = await adminPage()
    const members: Member[] = []
    let maxAdmitOp = 0
    for (let i = 0; i < 500; i++) {
      const m = await member()
      const before = new Set(session.factIds('public').ids(''))
      const done = await (await session.admitMember({ publicKey: m.publicKey, wrapKey: m.wrapKey, pqWrapKey: m.pqWrapKey, reader: true, writer: true })).materialized()
      expect(done.outcome).toBe('accepted')
      for (const op of await newPublicOps(session, before)) maxAdmitOp = Math.max(maxAdmitOp, op.byteLength)
      members.push(m)
    }
    // Inline, the removal's rotation would be ~1.2 MB (~2.46 KB per member).
    const victim = members.shift()!
    const before = new Set(session.factIds('public').ids(''))
    const removal = await (await session.removeMember(victim.publicKey, { rotateEpoch: true })).materialized()
    expect(removal.outcome).toBe('accepted')
    const ops = await newPublicOps(session, before)
    expect(ops).toHaveLength(1)
    expect(ops[0]!.byteLength).toBeLessThan(4 * 1024)
    const epoch = session.currentEpoch()
    expect(epoch).toBe(1)
    const entry = epochOf(session, epoch)
    expect(entry.boxesRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/)
    expect(entry.activeMembers).not.toContain(victim.publicKey)
    expect(session.hasEpochKey(epoch)).toBe(true)
    // Every remaining member opens the new epoch; the removed one has no box.
    for (const m of members) expect(await opens(session, epoch, m)).toBe(true)
    expect(await boxFor(session, epoch, victim.publicKey)).toBeNull()

    // The linked rotation pruned epoch 0 to its header: only the removed member keeps its box.
    const pruned = epochOf(session, 0)
    expect(entry.prev).toBeDefined()
    expect(keyedMapGet(pruned.boxes as never, members[0]!.publicKey)).toBeUndefined()
    expect(keyedMapGet(pruned.boxes as never, victim.publicKey)).toBeDefined()

    // Admitting into the large group after the rotation: one small op with one current-epoch box;
    // the chain reaches epoch 0.
    const late = await member()
    const beforeAdmit = new Set(session.factIds('public').ids(''))
    expect((await (await session.admitMember({ publicKey: late.publicKey, wrapKey: late.wrapKey, pqWrapKey: late.pqWrapKey, reader: true })).materialized()).outcome).toBe('accepted')
    for (const op of await newPublicOps(session, beforeAdmit)) maxAdmitOp = Math.max(maxAdmitOp, op.byteLength)
    expect(await opens(session, 0, late)).toBe(false)
    const lateKey = await openKey(session, 1, late)
    expect(lateKey).not.toBeNull()
    expect(epochKeyCommitment((await chainDown(session, 1, lateKey!))!)).toBe(epochOf(session, 0).keyCommitment)
    expect(maxAdmitOp).toBeLessThan(8 * 1024)
    // `$keys` keeps the current epoch's holders (refs, not boxes) and small headers for older epochs.
    expect(JSON.stringify(session.topic('$keys')).length).toBeLessThan(200_000)

    // A blind host holding only the public ops and public CAS derives the same control state.
    const control = await session.exportPublicControlFacts()
    const input = (raw: Uint8Array) => {
      const signed = decodeSignedOperation(raw)
      return { opId: operationIdDigest(signed.coreBytes), core: decodeOperationCore(signed.coreBytes), verified: true as const }
    }
    const blind = await replayBlindHostControl({ genesis: created.genesis, publicOps: control.publicOps.map(input), publicCasNodes: control.casNodes })
    expect(blind.pendingDependencies).toEqual([])
    expect(blind.outcomes.every(o => o.outcome === 'accepted')).toBe(true)
    expect(blind.publicPartition.stateRoot).toBe(session.partitionRoots().public?.stateRoot)
    expect(blind.referencedCasHashes.has(entry.boxesRef!.slice('cas:sha256-'.length))).toBe(true)
  }, 600_000)

  it('member devices unseal epochs from a CAS lockbox set and from CAS grant nodes', async () => {
    const { session, created } = await adminPage()
    const deviceOf = () => openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const admit = async (d: Awaited<ReturnType<typeof deviceOf>>) => (await (await session.admitMember({
      publicKey: d.identity.publicKey, wrapKey: d.wrapKey.publicKey, ...(d.pqWrapKey ? { pqWrapKey: d.pqWrapKey.publicKey } : {}), reader: true, writer: true,
    })).materialized()).outcome
    const early = await deviceOf()
    expect(await admit(early)).toBe('accepted')
    // Enough PQ members (~2.4 KB each) that the rotation's boxes exceed INLINE_LOCKBOX_BYTES.
    const others: Member[] = []
    for (let i = 0; i < 20; i++) {
      const m = await member()
      expect((await (await session.admitMember({ publicKey: m.publicKey, wrapKey: m.wrapKey, pqWrapKey: m.pqWrapKey, reader: true })).materialized()).outcome).toBe('accepted')
      others.push(m)
    }
    expect((await (await session.removeMember(others[0]!.publicKey, { rotateEpoch: true })).materialized()).outcome).toBe('accepted')
    expect(epochOf(session, 1).boxesRef).toBeDefined()
    const lateDevice = await deviceOf()
    expect(await admit(lateDevice)).toBe('accepted')
    await (await session.command('set', { after: 'rotation' })).materialized()
    const facts = await session.exportFacts()
    for (const device of [early, lateDevice]) {
      const s = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
      closes.push(() => s.close())
      await s.mergeFacts(facts)
      // The early member opens epoch 1 from the lockbox set; the late one opens both epochs
      // through its grant node.
      expect(s.hasEpochKey(0)).toBe(true)
      expect(s.hasEpochKey(1)).toBe(true)
      expect(s.topic('kv')).toMatchObject({ after: 'rotation' })
    }
  }, 120_000)

  it('refuses to author a control op over MAX_CONTROL_OP_BYTES (CONTROL_OP_TOO_LARGE) and stores nothing', async () => {
    const { session } = await adminPage()
    const before = session.factIds('public').size
    await expect(session.submit({ visibility: 'public', updates: [{ topic: '$seals', input: { pad: 'x'.repeat(MAX_CONTROL_OP_BYTES) } }] }))
      .rejects.toMatchObject({ code: 'CONTROL_OP_TOO_LARGE' })
    expect(session.factIds('public').size).toBe(before)
    expect(MAX_CONTROL_OP_BYTES).toBe(256 * 1024)
  })

  it('admits into a tree-distribution group (no tree_epoch_grant_invalid)', async () => {
    const { session } = await adminPage()
    for (let i = 0; i < 3; i++) {
      const m = await member()
      expect((await (await session.admitMember({ publicKey: m.publicKey, wrapKey: m.wrapKey, pqWrapKey: m.pqWrapKey, reader: true })).materialized()).outcome).toBe('accepted')
    }
    expect((await (await session.setKeysPolicy({ distribution: 'tree' })).materialized()).outcome).toBe('accepted')
    await (await session.rotateTreeEpoch()).operation.materialized()
    const treeEpoch = session.currentEpoch()
    const late = await member()
    const done = await (await session.admitMember({ publicKey: late.publicKey, wrapKey: late.wrapKey, pqWrapKey: late.pqWrapKey, reader: true })).materialized()
    expect(done.outcome).toBe('accepted')
    // The admitter (an administrator) rotated the new reader into a linked tree epoch: the chain
    // reaches the earlier tree epoch, whose tree is no longer named (every holder moved on).
    expect(session.currentEpoch()).toBe(treeEpoch + 1)
    expect(epochOf(session, treeEpoch + 1).activeMembers).toContain(late.publicKey)
    expect(epochOf(session, treeEpoch).treeRef).toBeUndefined()
    const key = session.groups.key('default', treeEpoch + 1)!
    expect(epochKeyCommitment((await chainDown(session, treeEpoch + 1, key))!)).toBe(epochOf(session, treeEpoch).keyCommitment)
  }, 120_000)
})
