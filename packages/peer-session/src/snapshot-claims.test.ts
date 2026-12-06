import { afterEach, describe, expect, it } from 'vitest'
import { createSigningIdentity, decodeRecord, encodeRecord } from '@chronolog/authority'
import { casRef, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { ClaimVerifier, computePartitionRoots, computeStateRoot, decodeMaterializedCache, encodeMaterializedCache } from '@chronolog/materializer'
import { claimId, signClaim, verifyClaim, type JsonValue } from '@chronolog/protocol'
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

async function fixture() {
  const [author, sealer, visitor] = await Promise.all([member(), member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: author.identity.publicKey, wrapKey: author.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [sealer, visitor].map(m => ({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, reader: true, writer: true, administrator: m === sealer })),
    privateLog: false, topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
  })
  const open = async (m: Member): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes,
    })
    sessions.push(session)
    return session
  }
  const source = await open(author)
  await (await source.command('set', { key: 'note', value: 7 }, { authorTimestampMs: 2000n })).materialized()
  const honest = (await source.exportMaterializedSnapshot())!
  const opened = (await openSnapshotBundle(honest, source.logId, false, () => undefined))!
  // The administrator `sealer` seals a tampered state: the note says 666.
  const original = opened.cache.topics.notes as { entries: Record<string, Record<string, unknown>> }
  const notes = { ...original, entries: { ...original.entries, note: { ...original.entries.note, value: 666 } } }
  const topics = { ...opened.cache.topics, notes } as typeof opened.cache.topics
  const cache = { ...opened.cache, topics, stateRoot: computeStateRoot(topics, false, opened.cache.executionState) }
  const roots = computePartitionRoots(topics, false, opened.cache.executionState)
  const partitions = Object.fromEntries(Object.entries(opened.header.partitions).map(([id, p]) => [id, { ...p, stateRoot: roots[id] ?? null }]))
  const tampered = await encodeSnapshotBundle({
    logId: source.logId, cache, casNodes: opened.casNodes, partitions, envelopes: opened.header.envelopes,
    evidence: [], sealer: sealer.identity,
  })
  const honestBySealer = await encodeSnapshotBundle({
    logId: source.logId, cache: opened.cache, casNodes: opened.casNodes, partitions: opened.header.partitions, envelopes: opened.header.envelopes,
    evidence: [], sealer: sealer.identity,
  })
  // The same tampered state, sealed with a derivation: the header carries the sealer's signed claim.
  // A dishonest sealer also forges the derivation's output record to name the tampered state.
  const withDerivation = (await openSnapshotBundle((await source.exportMaterializedSnapshot({ includeDerivation: true }))!, source.logId, false, () => undefined))!
  const honestDerivation = withDerivation.header.derivation!
  const outputNode = (await source.cas.get(parseCasRef(honestDerivation.outputRef), 'public'))!
  const cacheRef = casRef((await putBlobDag(source.cas, encodeMaterializedCache(cache), 'public')).hash)
  const outputRecord = decodeRecord<Record<string, unknown>>(outputNode.bytes)
  // The output names a cut; the forged cut names the tampered cache.
  const forgedCut = casRef(await source.cas.put(encodeRecord({ format: 'chronolog-replay-state/v2', cacheRef, stateRoot: cache.stateRoot, historyDigest: cache.historyDigest }), [parseCasRef(cacheRef)], 'public'))
  const forgedOutputRef = casRef(await source.cas.put(encodeRecord({ ...outputRecord, state: forgedCut }), [...new Set([...outputNode.links.filter(h => h !== parseCasRef(outputRecord.state as string)), parseCasRef(forgedCut)])], 'public'))
  const forgedNodes = await source.exportCasNodes([parseCasRef(forgedOutputRef)], false, { subgraph: true })
  const tamperedClaimed = await encodeSnapshotBundle({
    logId: source.logId, cache, casNodes: [...new Map([...withDerivation.casNodes, ...forgedNodes].map(node => [node.hash, node])).values()], partitions, envelopes: opened.header.envelopes,
    evidence: [], derivation: { ...honestDerivation, outputRef: forgedOutputRef }, sealer: sealer.identity,
  })
  const facts = await source.exportFacts()
  return { source, sealer, visitor, open, tampered, tamperedClaimed, honestBySealer, facts }
}

describe('derivation trust: snapshot seals under the client verification policy', () => {
  it('an administrator seal cannot change reads before independent replay; tampering flags the sealer', async () => {
    const f = await fixture()
    const client = await f.open(f.visitor)
    expect((await client.query('notes', { query: "get", arguments: { key: 'note' } })).value).not.toBe(666)
    expect(await client.importMaterializedSnapshot(f.tampered)).toBe(true)
    expect(client.status.snapshot).toBe('pending-verification') // no replay before serving reads
    await client.mergeFacts(f.facts)
    await expect.poll(() => client.rejectedSnapshots).toBe(1)
    expect(client.derivations.locallyDistrusted.has(f.sealer.identity.publicKey)).toBe(true)
  })

  it('a tampered snapshot makes a cautious (full) client fall back to replay and flag the sealer; later seals by it lose trust', async () => {
    const f = await fixture()
    const cautious = await f.open(f.visitor)
    expect(await cautious.importMaterializedSnapshot(f.tampered)).toBe(true)
    // Even an administrator seal is only provisional for a `full` client: replay verifies it.
    expect((await cautious.query('notes', { query: "get", arguments: { key: 'note' } })).value).not.toBe(666)
    expect(cautious.snapshotProvisional).toBe(true)
    await cautious.mergeFacts(f.facts)
    await expect.poll(() => cautious.snapshotProvisional).toBe(false)
    expect(cautious.rejectedSnapshots).toBe(1)
    expect(cautious.snapshotRejections.at(-1)).toMatchObject({ sealer: f.sealer.identity.publicKey, reason: 'replay_mismatch' })
    expect(cautious.derivations.isDistrusted(f.sealer.identity.publicKey)).toBe(true)
    expect((await cautious.query('notes', { query: "get", arguments: { key: 'note' } })).value).not.toBe(666)

    // A trust client that already caught this sealer never adopts its seals on trust again.
    // A disproved bundle that carried a derivation hands its sealer's signed claim to the rejection.
    const claimed = await f.open(f.visitor)
    const claim = (await readSnapshotBundleHeader(f.tamperedClaimed, f.source.logId))!.claim!
    expect(claim.signer).toBe(f.sealer.identity.publicKey)
    expect(await claimed.importMaterializedSnapshot(f.tamperedClaimed)).toBe(true)
    await claimed.mergeFacts(f.facts)
    await expect.poll(() => claimed.rejectedSnapshots).toBe(1)
    expect(claimed.snapshotRejections.at(-1)).toMatchObject({ sealer: f.sealer.identity.publicKey, reason: 'replay_mismatch', claim })

    const trusting = await f.open(f.visitor)
    trusting.derivations.distrust(f.sealer.identity.publicKey, 'caught elsewhere')
    expect(await trusting.importMaterializedSnapshot(f.honestBySealer)).toBe(true)
    expect((await trusting.query('notes', { query: "get", arguments: { key: 'note' } })).value).not.toBe(666)
    expect(trusting.snapshotProvisional).toBe(true)
  })
})

describe('snapshot seals are challengeable derivation claims', () => {
  it('a forged state claim is refuted by recomputation, challenged on-log, and the sealer sanctioned for everyone', async () => {
    const [author, otherAdmin, writer, visitor] = await Promise.all([member(), member(), member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: author.identity.publicKey, wrapKey: author.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [otherAdmin, writer, visitor].map(m => ({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, reader: true, writer: true, administrator: m === otherAdmin })),
      privateLog: false, builders: { builders: [] }, topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const open = async (m: Member): Promise<ApplicationSession> => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
        genesis: created.genesisBytes, casNodes: created.casNodes,
      })
      sessions.push(session)
      return session
    }
    const source = await open(author)
    await (await source.command('set', { key: 'note', value: 7 }, { authorTimestampMs: 2000n })).materialized()
    const honest = (await source.exportMaterializedSnapshot({ includeDerivation: true }))!
    const header = (await readSnapshotBundleHeader(honest, source.logId))!
    // Every sealed derivation is a signed `state` claim by the sealer.
    expect(header.claim).toMatchObject({ signer: author.identity.publicKey, payload: { kind: 'state', drvRef: header.derivation!.drvRef, outputRef: header.derivation!.outputRef } })
    expect(verifyClaim(header.claim!)).toBe(true)

    // The writer seals the same state with a forged output for the honest derivation.
    const opened = (await openSnapshotBundle(honest, source.logId, false, () => undefined))!
    const derivation = opened.header.derivation!
    const output = (await source.cas.get(parseCasRef(derivation.outputRef), 'public'))!
    const descriptor = decodeRecord<{ format: string; logId: string; cacheRef: string; policyCacheRef: string; excludedOpIds: readonly string[]; stateRoot: string; historyDigest: string }>(output.bytes)
    const policy = decodeMaterializedCache((await readBlobDag(source.cas, parseCasRef(descriptor.policyCacheRef), 'public'))!)!
    const topics = { ...policy.topics, $forged: true }
    const policyCacheRef = casRef((await putBlobDag(source.cas, encodeMaterializedCache({ ...policy, topics, stateRoot: computeStateRoot(topics, false, policy.executionState) }), 'public')).hash)
    const links = new Set(output.links)
    links.delete(parseCasRef(descriptor.policyCacheRef))
    links.add(parseCasRef(policyCacheRef))
    const forgedOutput = casRef(await source.cas.put(encodeRecord({ ...descriptor, policyCacheRef }), [...links], 'public'))
    const extra = await source.exportCasNodes([parseCasRef(forgedOutput)], false, { subgraph: true })
    const nodes = new Map([...opened.casNodes, ...extra].map(node => [node.hash, node]))
    const forged = await encodeSnapshotBundle({
      logId: source.logId, cache: opened.cache, casNodes: [...nodes.values()], partitions: opened.header.partitions,
      envelopes: opened.header.envelopes, evidence: [], derivation: { ...derivation, outputRef: forgedOutput }, sealer: writer.identity,
    })
    const lie = (await readSnapshotBundleHeader(forged, source.logId))!.claim!
    expect(lie.signer).toBe(writer.identity.publicKey)

    // A cautious client re-derives the claim, uses its own output and challenges the sealer.
    const cautious = await open(visitor)
    await cautious.mergeFacts(await source.exportFacts())
    expect(await cautious.importMaterializedSnapshot(forged)).toBe(true) // staged for verification; the claim is still checkable
    const recompute = async (drvRef: string): Promise<string> => (await cautious.evaluateDerivation(drvRef, { skipMemo: true })).outputRef
    const verifier = cautious.derivations.verifier({ recompute })
    const resolved = await verifier.resolve(lie.payload.drvRef!, [lie])
    expect(resolved).toMatchObject({ source: 'recomputed', outputRef: derivation.outputRef })
    expect(cautious.derivations.locallyDistrusted.has(writer.identity.publicKey)).toBe(true)
    const challenge = ClaimVerifier.challengeFor(resolved.mismatches[0]!, visitor.identity.publicKey)
    await (await cautious.submit({ updates: [{ topic: '$builders', input: challenge as unknown as JsonValue }] })).materialized()

    // Two administrators re-derive independently and co-sign; the quorum sanctions the sealer on-log.
    const votes = await Promise.all([author, otherAdmin].map(m => signClaim({ kind: 'state', drvRef: lie.payload.drvRef!, outputRef: resolved.outputRef, runtime: lie.payload.runtime! }, m.identity.publicKey, m.identity.privateKey)))
    await (await cautious.submit({ updates: [{ topic: '$builders', input: { action: 'attest', challenge: claimId(lie), claims: votes as unknown as JsonValue } }] })).materialized()
    expect(cautious.derivations.sanctions()).toMatchObject([{ signer: writer.identity.publicKey, reason: 'refuted-claim', kind: 'state' }])

    // Every other replica sees the sanction once it holds the refutation, and stops trusting that sealer.
    const other = await open(otherAdmin)
    await other.mergeFacts(await cautious.exportFacts())
    expect(other.derivations.isDistrusted(writer.identity.publicKey)).toBe(true)
  })
})
