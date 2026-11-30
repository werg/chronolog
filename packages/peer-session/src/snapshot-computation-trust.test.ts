import { afterEach, describe, expect, it } from 'vitest'
import { createSigningIdentity, decodeRecord, encodeRecord } from '@chronolog/authority'
import { decodeSignedOperation, operationIdDigest, type ComputationResult } from '@chronolog/protocol'
import { casRef, decodeDerivationNode, derivationInput, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { computeStateRoot, decodeMaterializedCache, replayHistoryIds, encodeMaterializedCache, evaluateDerivation, QuickJsSandbox } from '@chronolog/materializer'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { inspectBranch } from './branches.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { encodeSnapshotBundle, openSnapshotBundle, readSnapshotBundleHeader } from './snapshot-codec.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}
type Member = Awaited<ReturnType<typeof member>>
const idOf = (bytes: Uint8Array): string => Buffer.from(operationIdDigest(decodeSignedOperation(bytes).coreBytes)).toString('hex')

async function fixture(scope: 'state' | 'control', snapshotTrust: 'verify' | 'administrators') {
  const [author, writer, visitor, otherAdmin] = await Promise.all([member(), member(), member(), member()])
  const privateLog = scope === 'control'
  const created = await createLogGenesis({
    creator: { publicKey: author.identity.publicKey, wrapKey: author.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [writer, visitor, otherAdmin].map(m => ({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, reader: true, writer: true, administrator: m === otherAdmin })),
    privateLog, snapshotTrust, topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
  })
  const open = async (m: Member, store = new MemoryBytesStore()): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store, create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(privateLog ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}),
    })
    sessions.push(session)
    return session
  }
  const source = await open(author)
  if (privateLog) {
    const added = await member()
    await (await source.admitMember({ publicKey: added.identity.publicKey, wrapKey: added.wrap.publicKey, reader: true, writer: false, authorTimestampMs: 1000n })).materialized()
  }
  await (await source.command('set', { key: 'note', value: 7 }, { authorTimestampMs: 2000n })).materialized()
  const bundle = (scope === 'state'
    ? await source.exportMaterializedSnapshot({ includeDerivation: true })
    : await source.exportControlSnapshot({ includeDerivation: true }))!
  const facts = scope === 'state' ? await source.exportFacts() : await source.exportPublicControlFacts()
  const mergedFacts = { publicOps: facts.publicOps, encryptedEnvelopes: [], casNodes: facts.casNodes, retentions: [], evidence: [] }
  return { scope, privateLog, created, author, writer, visitor, otherAdmin, source, open, bundle, facts: mergedFacts }
}

async function forgedPolicyBundle(f: Awaited<ReturnType<typeof fixture>>): Promise<Uint8Array> {
  const opened = (await openSnapshotBundle(f.bundle, f.source.logId, f.privateLog, epoch => f.source.epochKey(epoch) ?? undefined))!
  const derivation = opened.header.derivation!
  const output = (await f.source.cas.get(parseCasRef(derivation.outputRef), 'public'))!
  const descriptor = decodeRecord<{ format: string; logId: string; cacheRef: string; policyCacheRef: string; excludedOpIds: readonly string[]; stateRoot: string; historyDigest: string }>(output.bytes)
  const policy = decodeMaterializedCache((await readBlobDag(f.source.cas, parseCasRef(descriptor.policyCacheRef), 'public'))!)!
  const topics = { ...policy.topics, $forgedPolicyMetadata: true }
  const altered = { ...policy, topics, stateRoot: computeStateRoot(topics, f.privateLog, policy.executionState) }
  const policyCacheRef = casRef((await putBlobDag(f.source.cas, encodeMaterializedCache(altered), 'public')).hash)
  const links = new Set(output.links)
  if (descriptor.policyCacheRef !== descriptor.cacheRef) links.delete(parseCasRef(descriptor.policyCacheRef))
  links.add(parseCasRef(policyCacheRef))
  const outputRef = casRef(await f.source.cas.put(encodeRecord({ ...descriptor, policyCacheRef }), [...links], 'public'))
  const newNodes = await f.source.exportCasNodes([parseCasRef(outputRef)], false, { subgraph: true })
  const nodes = new Map([...opened.casNodes, ...newNodes].map(node => [node.hash, node]))
  return encodeSnapshotBundle({
    logId: f.source.logId, scope: f.scope, cache: opened.cache, casNodes: [...nodes.values()], partitions: opened.header.partitions,
    envelopes: opened.header.envelopes, evidence: [], derivation: { ...derivation, outputRef }, sealer: f.writer.identity,
  })
}

async function verifyComputation(session: ApplicationSession, computation: ComputationResult): Promise<void> {
  const sandbox = new QuickJsSandbox()
  try {
    expect((await evaluateDerivation({ drvRefOrHash: computation.drvRef, cas: session.cas, sandbox })).outputRef).toBe(computation.outputRef)
  } finally { sandbox.dispose() }
}

describe('snapshot computation trust boundaries', () => {
  it.each(['state', 'control'] as const)('does not promote unchecked %s policy metadata after state-only settlement or reload', async scope => {
    const f = await fixture(scope, 'verify')
    const store = new MemoryBytesStore()
    const victim = await f.open(f.visitor, store)
    const forged = await forgedPolicyBundle(f)
    expect(scope === 'state' ? await victim.importMaterializedSnapshot(forged) : await victim.importControlSnapshot(forged)).toBe(true)
    expect(scope === 'state' ? victim.snapshotProvisional : victim.controlSnapshot === 'provisional').toBe(true)
    await victim.mergeFacts(f.facts)
    await expect.poll(() => scope === 'state' ? victim.snapshotProvisional : victim.controlSnapshot !== null).toBe(false)
    expect(victim.rejectedSnapshots).toBe(0) // Its application state was correct; only its computation metadata was forged.
    if (scope === 'control') {
      const fresh = (await victim.exportControlSnapshot({ includeDerivation: true }))!
      const derivation = (await readSnapshotBundleHeader(fresh, victim.logId))!.derivation!
      await verifyComputation(victim, derivation)
      expect(derivationInput(decodeDerivationNode((await victim.cas.get(parseCasRef(derivation.drvRef)))!.bytes), 'base')).toBeUndefined()
    }
    await victim.close()
    const cached = await store.get(`v2/${victim.logId}/materialized-cache`)
    expect(cached).not.toBeNull()
    const local = await openSnapshotBundle(cached!, victim.logId, f.privateLog, () => undefined, { ownStore: true })
    expect(local?.replayBase).toBeNull()
    const reopened = await f.open(f.visitor, store)
    if (scope === 'state') {
      const checkpoint = await reopened.checkpoint()
      await verifyComputation(reopened, checkpoint.derivation)
      expect(derivationInput(decodeDerivationNode((await reopened.cas.get(parseCasRef(checkpoint.derivation.drvRef)))!.bytes), 'base')).toBeUndefined()
    } else {
      const fresh = (await reopened.exportControlSnapshot({ includeDerivation: true }))!
      await verifyComputation(reopened, (await readSnapshotBundleHeader(fresh, reopened.logId))!.derivation!)
    }
  })

  it('a replica booted from a snapshot without history checkpoints and forks by replaying only later ops', async () => {
    const f = await fixture('state', 'administrators')
    const bundle = (await f.source.exportMaterializedSnapshot())!
    expect((await readSnapshotBundleHeader(bundle, f.source.logId))!.derivation).toBeNull()
    const booted = await f.open(f.writer)
    expect(await booted.importMaterializedSnapshot(bundle)).toBe(true)
    expect(booted.snapshotTrusted).toBe(true)
    await (await booted.command('set', { key: 'later', value: 8 }, { authorTimestampMs: 3000n })).materialized()
    const checkpoint = await booted.checkpoint()
    expect(checkpoint.snapshot.stateRoot).toBe(booted.revision().stateRoot)
    const drv = decodeDerivationNode((await booted.cas.get(parseCasRef(checkpoint.derivation.drvRef)))!.bytes)
    // Its base is the adopted state (and its coverage), not history it never held.
    expect(derivationInput(drv, 'state')).toBeDefined()
    expect(derivationInput(drv, 'base')).toBeUndefined()
    const covered = (await readSnapshotBundleHeader(bundle, f.source.logId))!.ops.ids
    expect(covered.length).toBeGreaterThan(0)
    // The step's operations are only those after the adopted state; the frontier covers both.
    const replayed = await replayHistoryIds(booted.cas, derivationInput(drv, 'operations')!)
    expect(replayed.length).toBeGreaterThan(0)
    expect(replayed.some(id => covered.includes(id))).toBe(false)
    expect(covered.every(id => checkpoint.opIds.includes(id))).toBe(true)
    await verifyComputation(booted, checkpoint.derivation)
    const branch = await booted.fork({ authorTimestampMs: 4000n })
    const source = inspectBranch(branch.genesisBytes).sourceCheckpoint!
    await verifyComputation(booted, source.derivation)
    expect(derivationInput(decodeDerivationNode((await booted.cas.get(parseCasRef(source.derivation.drvRef)))!.bytes), 'state')).toBeDefined()
  })

  it.each(['state', 'control'] as const)('retains the original administrator seal for %s reloads and revokes its composition trust', async scope => {
    const f = await fixture(scope, 'administrators')
    const store = new MemoryBytesStore()
    const victim = await f.open(f.visitor, store)
    expect(scope === 'state' ? await victim.importMaterializedSnapshot(f.bundle) : await victim.importControlSnapshot(f.bundle)).toBe(true)
    expect(scope === 'state' ? victim.snapshotTrusted : victim.controlSnapshot === 'trusted').toBe(true)
    if (scope === 'control') {
      // A control-only bootstrap cannot invent a complete-state base for the missing prefix.
      await expect(victim.checkpoint()).rejects.toThrow('CHECKPOINT_SOURCE_REPLAY_MISMATCH')
    } else {
      expect((await victim.checkpoint()).snapshot.stateRoot).toBe(victim.revision().stateRoot)
    }
    expect(await victim.exportMaterializedSnapshot()).toBeNull()
    if (scope === 'control') expect(await victim.exportControlSnapshot()).toBeNull()
    await expect(victim.admission.createCheckpoint({ throughMs: 3000n, scopeId: 'ab'.repeat(32) })).rejects.toThrow('CHECKPOINT_BASE_AUDIT_REQUIRED')
    await victim.close()
    expect(await store.get(`v2/${victim.logId}/materialized-cache`)).toBeNull()
    const pendingKey = `v2/${victim.logId}/${scope === 'state' ? 'pending-snapshot' : 'pending-control-snapshot'}`
    expect(await store.get(pendingKey)).toEqual(f.bundle)

    const reopened = await f.open(f.visitor, store)
    expect(scope === 'state' ? reopened.snapshotTrusted : reopened.controlSnapshot === 'trusted').toBe(true)
    const admin = await f.open(f.otherAdmin)
    await admin.mergeFacts(await f.source.exportFacts())
    await (await admin.removeMember(f.author.identity.publicKey, { authorTimestampMs: 4000n })).materialized()
    const all = await admin.exportPublicControlFacts()
    const covered = new Set(f.facts.publicOps.map(idOf))
    await reopened.mergeFacts({ publicOps: all.publicOps.filter(bytes => !covered.has(idOf(bytes))), encryptedEnvelopes: [], casNodes: all.casNodes, retentions: [], evidence: [] })
    await expect.poll(() => scope === 'state' ? reopened.snapshotTrusted : reopened.controlSnapshot === 'trusted').toBe(false)
    await reopened.close()

    const afterRevocation = await f.open(f.visitor, store)
    expect(scope === 'state' ? afterRevocation.snapshotTrusted : afterRevocation.controlSnapshot === 'trusted').toBe(false)
    await afterRevocation.mergeFacts(scope === 'state' ? await admin.exportFacts() : { publicOps: all.publicOps, encryptedEnvelopes: [], casNodes: all.casNodes, retentions: [], evidence: [] })
    await expect.poll(() => scope === 'state' ? afterRevocation.snapshotProvisional : afterRevocation.controlSnapshot !== null).toBe(false)
    expect(afterRevocation.isAdministrator(f.author.identity.publicKey)).toBe(false)
    const fresh = (scope === 'state'
      ? await afterRevocation.exportMaterializedSnapshot({ includeDerivation: true })
      : await afterRevocation.exportControlSnapshot({ includeDerivation: true }))!
    expect(fresh).not.toBeNull()
    const derivation = (await readSnapshotBundleHeader(fresh, afterRevocation.logId))!.derivation!
    await verifyComputation(afterRevocation, derivation)
    expect(derivationInput(decodeDerivationNode((await afterRevocation.cas.get(parseCasRef(derivation.drvRef)))!.bytes), 'base')).toBeUndefined()
  })
})
