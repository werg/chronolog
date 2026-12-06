import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hashDomainSync, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { generateSigningKeyPair, type SigningKeyPair } from './primitives.js'
import {
  forkLogId, decodeForkOrigin, encodeForkOrigin, MAX_FORK_DEPTH,
  signForkOrigin, verifyForkOrigin, type ForkOrigin,
} from './forks.js'
import {
  decodeLogGenesis, decodeOperationCore, effectiveGenesisHash, encodeLogGenesis, encodeOperationCore,
  genesisLineage, genesisLogId, operationIdDigest, signOperationCore, verifyImportedOperation,
  verifySignedOperation, type LogGenesis, type OperationCore,
} from './v2.js'

const hash = (value: number): Uint8Array => new Uint8Array(32).fill(value)
const rootGenesis = (): LogGenesis => ({
  version: 1, privateLog: false,
  initialTopics: {
    $reducers: { runtime: { js: 'quickjs-ng@1', builtins: {} }, imports: {}, topics: {} },
    counter: 3,
  },
  limits: { maxMemoryBytes: 1024 * 1024, maxTopicStateBytes: 65536, maxUpdatesPerOp: 32, maxFuel: 100000 },
  salt: new Uint8Array(16).fill(7),
})

async function fork(parent: LogGenesis, keys: SigningKeyPair, value: number): Promise<LogGenesis> {
  const effective: LogGenesis = { ...rootGenesis(), initialTopics: { ...rootGenesis().initialTopics, counter: value } }
  const origin = await signForkOrigin({
    version: 1, parentLogId: genesisLogId(parent), author: keys.publicKeyBytes,
    authorTimestampMs: 100n, nonce: new Uint8Array(16).fill(value),
    sourceHistoryRef: 'cas:sha256-' + '11'.repeat(32),
    sourceDerivation: { drvRef: 'cas:sha256-' + '12'.repeat(32), outputRef: 'cas:sha256-' + '13'.repeat(32), runtime: 'chronolog/replay/v1' },
    genesisHash: effectiveGenesisHash(effective),
    sourceStateRoot: hash(21), sourceHistoryDigest: hash(22),
  }, keys.privateKey)
  return { ...effective, fork: { rootLogId: genesisLineage(parent).rootLogId, origins: [...(parent.fork?.origins ?? []), origin] } }
}

describe('signed Merkle fork origins', () => {
  it('keeps root genesis as its canonical five-field content hash', () => {
    const root = rootGenesis()
    const bytes = encodeLogGenesis(root)
    const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS) as ReadonlyMap<CborMapKey, CborValue>
    expect([...raw.keys()]).toEqual([0n, 1n, 2n, 3n, 4n])
    expect(genesisLogId(root)).toEqual(hashDomainSync('genesis', bytes))
    expect(genesisLogId(bytes)).toEqual(hashDomainSync('genesis', bytes))
    expect(genesisLineage(bytes)).toEqual({ rootLogId: genesisLogId(root), logIds: [genesisLogId(root)] })
  })

  it('derives nested identities from every ordinary origin', async () => {
    const keys = await generateSigningKeyPair()
    const root = rootGenesis()
    const first = await fork(root, keys, 10)
    const second = await fork(first, keys, 11)
    const decoded = decodeLogGenesis(encodeLogGenesis(second))
    expect(decoded).toEqual(second)
    const lineage = genesisLineage(decoded)
    expect(lineage.rootLogId).toEqual(genesisLogId(root))
    expect(lineage.parentLogId).toEqual(genesisLogId(first))
    expect(lineage.logIds).toEqual([genesisLogId(root), genesisLogId(first), genesisLogId(second)])
    expect(genesisLogId(first)).toEqual(forkLogId(genesisLogId(root), first.fork!.origins[0]!))
    expect(genesisLogId(first)).not.toEqual(genesisLogId(root))
    expect(genesisLogId(second)).not.toEqual(genesisLogId(first))
  })

  it('binds arbitrary rewrites, including control state, to the final signed origin', async () => {
    const keys = await generateSigningKeyPair()
    const child = await fork(rootGenesis(), keys, 10)
    const edited = { ...child, initialTopics: { ...child.initialTopics, $admission: { open: true }, counter: 999 } }
    expect(() => encodeLogGenesis(edited)).toThrow(/genesis commitment mismatch/)
    const old = verifyForkOrigin(child.fork!.origins[0]!).core
    const signed = await signForkOrigin({ ...old, genesisHash: effectiveGenesisHash(edited) }, keys.privateKey)
    const rewritten = { ...edited, fork: { ...child.fork!, origins: [signed] } }
    expect(decodeLogGenesis(encodeLogGenesis(rewritten))).toEqual(rewritten)
    expect(genesisLogId(rewritten)).not.toEqual(genesisLogId(child))
  })

  it('rejects forged signatures, broken parent links, and substituted roots', async () => {
    const keys = await generateSigningKeyPair()
    const first = await fork(rootGenesis(), keys, 10)
    const second = await fork(first, keys, 11)
    const origin = first.fork!.origins[0]!
    expect(() => verifyForkOrigin({ ...origin, signature: new Uint8Array(3309) })).toThrow(/signature verification failed/)
    expect(() => genesisLogId({ ...first, fork: { ...first.fork!, rootLogId: hash(9) } })).toThrow(/parent identity mismatch/)
    expect(() => encodeLogGenesis({ ...second, fork: { ...second.fork!, origins: second.fork!.origins.slice(1) } })).toThrow(/parent identity mismatch/)
    const wrongKeys = await generateSigningKeyPair()
    await expect(signForkOrigin(verifyForkOrigin(origin).core, wrongKeys.privateKey)).rejects.toThrow(/signature verification failed/)
  })

  it('validates fork origin bounds and canonical schema', async () => {
    const keys = await generateSigningKeyPair()
    const child = await fork(rootGenesis(), keys, 10)
    const signed = child.fork!.origins[0]!
    const origin = verifyForkOrigin(signed).core
    expect(decodeForkOrigin(encodeForkOrigin(origin))).toEqual(origin)
    expect(() => encodeForkOrigin({ ...origin, authorTimestampMs: -1n })).toThrow(/timestamp/)
    expect(() => encodeForkOrigin({ ...origin, genesisHash: new Uint8Array(31) })).toThrow(/genesisHash/)
    expect(() => genesisLogId({ ...child, fork: { ...child.fork!, origins: Array.from({ length: MAX_FORK_DEPTH + 1 }, () => signed) } })).toThrow(/1\.\.64 origins/)
    const raw = new Map(assertCanonicalCbor(encodeForkOrigin(origin), DEFAULT_DECODE_LIMITS) as ReadonlyMap<CborMapKey, CborValue>)
    raw.set(11n, true)
    expect(() => decodeForkOrigin(encodeCanonicalCbor(raw))).toThrow(/origin fields/)
    const missingHistory = new Map(assertCanonicalCbor(encodeForkOrigin(origin), DEFAULT_DECODE_LIMITS) as ReadonlyMap<CborMapKey, CborValue>)
    missingHistory.delete(6n)
    expect(() => decodeForkOrigin(encodeCanonicalCbor(missingHistory))).toThrow(/source history reference/)
    const missingDerivation = new Map(assertCanonicalCbor(encodeForkOrigin(origin), DEFAULT_DECODE_LIMITS) as ReadonlyMap<CborMapKey, CborValue>)
    missingDerivation.delete(7n)
    expect(() => decodeForkOrigin(encodeCanonicalCbor(missingDerivation))).toThrow(/source computation descriptor/)
    const changed: ForkOrigin = { ...origin, sourceHistoryDigest: hash(23) }
    const changedSigned = await signForkOrigin(changed, keys.privateKey)
    expect(forkLogId(origin.parentLogId, changedSigned)).not.toEqual(forkLogId(origin.parentLogId, signed))
  })

  it('commits explicit public execution state without putting private roots into genesis', () => {
    const root = rootGenesis()
    const executionState = { public: 'cas:sha256-' + '44'.repeat(32) }
    const seeded = { ...root, executionState }
    expect(decodeLogGenesis(encodeLogGenesis(seeded))).toEqual(seeded)
    expect(genesisLogId(seeded)).not.toEqual(genesisLogId(root))
    expect(() => encodeLogGenesis({ ...root, executionState: { default: executionState.public } })).toThrow(/public CAS root/)
    expect(() => encodeLogGenesis({ ...root, executionState: { public: 'not-a-root' } })).toThrow(/public CAS root/)
  })
})

function operation(keys: SigningKeyPair, target = 1): OperationCore {
  return {
    version: 1, logId: hash(target), author: keys.publicKeyBytes, operationId: 'edit', authorTimestampMs: 100n,
    nonce: new Uint8Array(16).fill(2), visibility: 'public',
    updates: [{ topic: 'notes', input: { action: 'set', text: 'original' } }, { topic: 'index', input: { add: 'note-1' } }],
  }
}

describe('signed import provenance', () => {
  it('keeps source author, target, timestamp and signature while admitting a new destination operation', async () => {
    const sourceKeys = await generateSigningKeyPair()
    const importingKeys = await generateSigningKeyPair()
    const original = operation(sourceKeys)
    const source = await signOperationCore(original, sourceKeys.privateKey)
    const imported: OperationCore = { ...original, logId: hash(2), author: importingKeys.publicKeyBytes, authorTimestampMs: 200n, operationId: 'pick-edit', importedFrom: source }
    const signed = await signOperationCore(imported, importingKeys.privateKey)
    const verified = await verifySignedOperation(signed)
    expect(verified.core).toEqual(imported)
    expect(decodeOperationCore(encodeOperationCore(imported))).toEqual(imported)
    expect(verified.opId).not.toEqual(operationIdDigest(source.coreBytes))
    expect(verifyImportedOperation(verified.core)).toEqual({ core: original, opId: operationIdDigest(source.coreBytes) })
    expect(verifyImportedOperation(original)).toBeNull()
  })

  it('rejects forged source signatures even when the importer signed correctly', async () => {
    const keys = await generateSigningKeyPair()
    const original = operation(keys)
    const source = await signOperationCore(original, keys.privateKey)
    const imported = { ...original, logId: hash(2), importedFrom: { ...source, signature: new Uint8Array(3309) } }
    const signed = await signOperationCore(imported, keys.privateKey)
    await expect(verifySignedOperation(signed)).rejects.toThrow(/Imported operation signature verification failed/)
    expect(() => verifyImportedOperation(imported)).toThrow(/Imported operation signature verification failed/)
  })

  it('forbids dropping, changing or reordering source updates and changing source visibility', async () => {
    const keys = await generateSigningKeyPair()
    const original = operation(keys)
    const source = await signOperationCore(original, keys.privateKey)
    const imported = { ...original, logId: hash(2), importedFrom: source }
    expect(() => encodeOperationCore({ ...imported, updates: imported.updates.slice(0, 1) })).toThrow(/updates must be unchanged/)
    expect(() => encodeOperationCore({ ...imported, updates: [...imported.updates].reverse() })).toThrow(/updates must be unchanged/)
    expect(() => encodeOperationCore({ ...imported, updates: [{ ...imported.updates[0]!, input: { text: 'forged' } }, imported.updates[1]!] })).toThrow(/updates must be unchanged/)
    expect(() => encodeOperationCore({ ...imported, visibility: 'encrypted', encryptionContext: { group: 'default', epoch: 0 } })).toThrow(/visibility must be unchanged/)
  })

  it('rejects nested imports before following their embedded source', async () => {
    const keys = await generateSigningKeyPair()
    const original = operation(keys)
    const source = await signOperationCore(original, keys.privateKey)
    const once = await signOperationCore({ ...original, logId: hash(2), importedFrom: source }, keys.privateKey)
    expect(() => encodeOperationCore({ ...original, logId: hash(3), importedFrom: once })).toThrow(/Nested operation imports/)
    const raw = new Map(assertCanonicalCbor(encodeOperationCore(original), DEFAULT_DECODE_LIMITS) as ReadonlyMap<CborMapKey, CborValue>)
    raw.set(9n, [once.coreBytes, once.signature])
    expect(() => decodeOperationCore(encodeCanonicalCbor(raw))).toThrow(/Nested operation imports/)
  })
})
