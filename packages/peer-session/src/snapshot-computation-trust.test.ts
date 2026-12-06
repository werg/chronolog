import type { ReplayPartition } from '@chronolog/protocol'
import { afterEach, describe, expect, it } from 'vitest'
import { createSigningIdentity, decodeRecord, encodeRecord } from '@chronolog/authority'
import type { ComputationResult } from '@chronolog/protocol'
import { casRef, decodeDerivationNode, derivationInput, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { computeStateRoot, decodeMaterializedCache, encodeMaterializedCache, evaluateDerivation, QuickJsSandbox } from '@chronolog/materializer'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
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

async function fixture(scope: ReplayPartition) {
  const [author, writer, visitor, otherAdmin] = await Promise.all([member(), member(), member(), member()])
  const privateLog = scope === 'public'
  const created = await createLogGenesis({
    creator: { publicKey: author.identity.publicKey, wrapKey: author.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [writer, visitor, otherAdmin].map(m => ({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, reader: true, writer: true, administrator: m === otherAdmin })),
    privateLog, topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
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
  const bundle = (scope === 'log'
    ? await source.exportMaterializedSnapshot({ includeDerivation: true })
    : await source.exportControlSnapshot({ includeDerivation: true }))!
  const facts = scope === 'log' ? await source.exportFacts() : await source.exportPublicControlFacts()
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
    logId: f.source.logId, partition: f.scope, cache: opened.cache, casNodes: [...nodes.values()], partitions: opened.header.partitions,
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
  it.each(['log', 'public'] as const)('does not promote unchecked %s policy metadata after state-only settlement or reload', async scope => {
    const f = await fixture(scope)
    const store = new MemoryBytesStore()
    const victim = await f.open(f.visitor, store)
    const forged = await forgedPolicyBundle(f)
    expect(scope === 'log' ? await victim.importMaterializedSnapshot(forged) : await victim.importControlSnapshot(forged)).toBe(true)
    expect(scope === 'log' ? victim.snapshotProvisional : victim.controlSnapshot === 'pending-verification').toBe(true)
    await victim.mergeFacts(f.facts)
    await expect.poll(() => scope === 'log' ? victim.snapshotProvisional : victim.controlSnapshot !== null).toBe(false)
    expect(victim.rejectedSnapshots).toBe(0) // Its application state was correct; only its computation metadata was forged.
    if (scope === 'public') {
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
    if (scope === 'log') {
      const checkpoint = await reopened.checkpoint()
      await verifyComputation(reopened, checkpoint.derivation)
      expect(derivationInput(decodeDerivationNode((await reopened.cas.get(parseCasRef(checkpoint.derivation.drvRef)))!.bytes), 'base')).toBeUndefined()
    } else {
      const fresh = (await reopened.exportControlSnapshot({ includeDerivation: true }))!
      await verifyComputation(reopened, (await readSnapshotBundleHeader(fresh, reopened.logId))!.derivation!)
    }
  })

})
