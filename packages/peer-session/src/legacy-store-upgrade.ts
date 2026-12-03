import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { materializedCacheRoots } from '@chronolog/materializer'
import { decodeEncryptedEnvelope, decodeLogGenesis, decodeSignedOperation, encryptedEnvelopeDigest, genesisLogId, verifyBranchOrigin, verifySignedOperation, type JsonValue } from '@chronolog/protocol'
import { CasRetention, ContentAddressedStore, decodeCasNode, type BytesStore, type CasRetentionNode } from '@chronolog/records'
import type { ApplicationDevice } from './device.js'
import { decodeFactPack, factPackHash, FACT_PACK_PREFIX, FACT_PACKS_KEY, PackedFacts } from './fact-packs.js'
import { openSnapshotBundle, type SnapshotBundleHeader } from './snapshot-codec.js'

const FORMAT = 'chronolog-legacy-cas-scopes/v1'
const RECEIPT_PREFIX = 'peer-session/legacy-cas-scopes/v1/log/'
const HEX = /^[0-9a-f]{64}$/u
const GENESIS_KEY = /^v2\/([0-9a-f]{64})\/genesis$/u
const MANIFEST_LIMITS = { ...DEFAULT_DECODE_LIMITS, maxBytes: 256 * 1024 * 1024, maxBlobBytes: 256 * 1024 * 1024 }
const statuses = ['ready', 'SESSION_LEGACY_CACHE_REQUIRED', 'SESSION_LEGACY_CACHE_INVALID', 'SESSION_LEGACY_CACHE_STALE', 'SESSION_LEGACY_GENESIS_INVALID', 'SESSION_LEGACY_CAS_INVALID'] as const
type LegacyStatus = typeof statuses[number]
interface LegacyLog { readonly logId: string; readonly status: LegacyStatus; readonly hashes: readonly string[] }
interface UpgradeOptions { readonly store: BytesStore; readonly device: ApplicationDevice; readonly logId: string }
const sameBytes = (a: Uint8Array | null, b: Uint8Array): boolean => a !== null && a.length === b.length && a.every((byte, index) => byte === b[index])
const isStatus = (value: unknown): value is LegacyStatus => typeof value === 'string' && (statuses as readonly string[]).includes(value)

function packHashes(hashes: readonly string[]): Uint8Array {
  const bytes = new Uint8Array(hashes.length * 32)
  hashes.forEach((hash, index) => bytes.set(hexToBytes(hash), index * 32))
  return bytes
}
function unpackHashes(bytes: Uint8Array): readonly string[] {
  if (bytes.length % 32 !== 0) throw new Error('SESSION_LEGACY_MANIFEST_INVALID')
  const hashes: string[] = []
  for (let offset = 0; offset < bytes.length; offset += 32) {
    const hash = bytesToHex(bytes.subarray(offset, offset + 32))
    if (hashes.length > 0 && hashes[hashes.length - 1]! >= hash) throw new Error('SESSION_LEGACY_MANIFEST_INVALID')
    hashes.push(hash)
  }
  return hashes
}

/** These roots are used only while freezing authenticated, pre-upgrade local evidence. */
function addRoots(value: JsonValue | undefined, roots: Set<string>): void {
  if (typeof value === 'string') {
    if (HEX.test(value)) roots.add(value)
    else if (/^cas:sha256-[0-9a-f]{64}$/u.test(value)) roots.add(value.slice(11))
  } else if (Array.isArray(value)) {
    for (const item of value as readonly JsonValue[]) addRoots(item, roots)
  } else if (value !== null && typeof value === 'object') {
    for (const item of Object.values(value)) addRoots(item, roots)
  }
}

async function savedGeneses(store: BytesStore): Promise<readonly { readonly logId: string; readonly bytes: Uint8Array }[]> {
  const result: { logId: string; bytes: Uint8Array }[] = []
  if (store.keys !== undefined) {
    for (const key of await store.keys('v2/')) {
      const match = GENESIS_KEY.exec(key)
      if (match === null) continue
      const bytes = await store.get(key)
      if (bytes === null) throw new Error('SESSION_LEGACY_STORE_CHANGED')
      result.push({ logId: match[1]!, bytes })
    }
  } else {
    const entries = store.iteratePrefix?.('v2/') ?? await store.entries?.()
    if (entries === undefined) throw new Error('CAS_RETENTION_UNSUPPORTED')
    for await (const { key, value } of entries) {
      const match = GENESIS_KEY.exec(key)
      if (match !== null) result.push({ logId: match[1]!, bytes: value })
    }
  }
  return result.sort((a, b) => a.logId < b.logId ? -1 : 1)
}

/** A best-effort own cache can lag durable facts. Never report that partial state as an upgrade. */
async function uncoveredJournalStatus(store: BytesStore, header: SnapshotBundleHeader): Promise<LegacyStatus | null> {
  const prefix = `v2/${header.logId}/`, ops = new Set(header.ops.ids), envelopes = new Set(header.envelopes.ids)
  let keys: readonly string[]
  if (store.keys !== undefined) keys = await store.keys(prefix)
  else {
    const listed: string[] = [], entries = store.iteratePrefix?.(prefix) ?? await store.entries?.()
    if (entries === undefined) throw new Error('CAS_RETENTION_UNSUPPORTED')
    for await (const { key } of entries) if (key.startsWith(prefix)) listed.push(key)
    keys = listed
  }
  for (const key of keys) {
    const match = /^(public-op|enc-env|local-pending)\/([0-9a-f]{64})$/u.exec(key.slice(prefix.length))
    if (match === null) continue
    const [, kind, id] = match
    if ((kind === 'enc-env' ? envelopes : ops).has(id!)) continue
    const value = await store.get(key)
    if (value === null) throw new Error('SESSION_LEGACY_STORE_CHANGED')
    try {
      if (kind === 'enc-env') {
        decodeEncryptedEnvelope(value)
        if (bytesToHex(encryptedEnvelopeDigest(value)) !== id) throw new Error()
      } else {
        let raw = value
        if (kind === 'local-pending') {
          const pending = assertCanonicalCbor(value, DEFAULT_DECODE_LIMITS)
          if (!Array.isArray(pending) || pending.length !== 5 || pending[0] !== 1n || !(pending[1] instanceof Uint8Array) ||
            !(pending[2] instanceof Uint8Array) || pending[2].length !== 32 || typeof pending[3] !== 'bigint' ||
            !(pending[4] instanceof Uint8Array) || pending[4].length !== 32) throw new Error()
          raw = pending[1]
        }
        const verified = await verifySignedOperation(decodeSignedOperation(raw))
        if (bytesToHex(verified.opId) !== id || verified.core.visibility !== (kind === 'public-op' ? 'public' : 'encrypted')) throw new Error()
      }
    } catch { return 'SESSION_LEGACY_CACHE_INVALID' }
    return 'SESSION_LEGACY_CACHE_STALE'
  }
  const packedBytes = await store.get(prefix + FACT_PACKS_KEY)
  if (packedBytes !== null) {
    let packed: PackedFacts
    try { packed = PackedFacts.decode(packedBytes) } catch { return 'SESSION_LEGACY_CACHE_INVALID' }
    for (let index = 0; index < packed.size; index++) {
      const digest = packed.digestAt(index)
      if (envelopes.has(digest)) continue
      // The unsigned index and fact-heads cannot prove operation coverage. Check the actual
      // journal body against the signed envelope-digest set, including rewrapped duplicates.
      const hash = packed.packAt(index), bytes = await store.get(FACT_PACK_PREFIX + hash)
      try {
        if (bytes === null || factPackHash(bytes) !== hash) throw new Error()
        const raw = decodeFactPack(bytes).get(digest)
        if (raw === undefined || bytesToHex(encryptedEnvelopeDigest(raw)) !== digest) throw new Error()
        decodeEncryptedEnvelope(raw)
      } catch { return 'SESSION_LEGACY_CACHE_INVALID' }
      return 'SESSION_LEGACY_CACHE_STALE'
    }
  }
  return null
}

/**
 * Trusted one-time import from the old, device-wide CAS into explicit per-log scopes. The
 * snapshot's own-device signature and the already stored canonical genesis are the import
 * evidence. A supplied genesis, application alias, later cache or ordinary hash/link is not.
 */
async function prepareManifest(options: UpgradeOptions, nodes: readonly CasRetentionNode[]): Promise<Uint8Array> {
  const { store, device } = options
  if (!sameBytes(await store.get('peer-session/storage-binding/v1'), encodeCanonicalCbor([device.identity.publicKey, device.storageId]))) {
    throw new Error('SESSION_LEGACY_STORAGE_BINDING_INVALID')
  }
  const publicHashes = new Set(nodes.filter(node => node.partition === 'public').map(node => node.hash))
  const privateHashes = new Set(nodes.filter(node => node.partition === 'private').map(node => node.hash))
  const maintenance = new ContentAddressedStore({ store })
  const logs: LegacyLog[] = []
  for (const { logId, bytes } of await savedGeneses(store)) {
    const blocked = (status: LegacyStatus): void => { logs.push({ logId, status, hashes: [] }) }
    let genesis
    try {
      genesis = decodeLogGenesis(bytes)
      if (bytesToHex(genesisLogId(bytes)) !== logId) throw new Error('SESSION_CHAIN_ID_MISMATCH')
    } catch { blocked('SESSION_LEGACY_GENESIS_INVALID'); continue }
    const cached = await store.get(`v2/${logId}/materialized-cache`)
    if (cached === null) { blocked('SESSION_LEGACY_CACHE_REQUIRED'); continue }
    // Never use ownStore:true here: the upgrade is establishing new access grants. Only this
    // bound device's fully checked plaintext local cache can attest its historical availability.
    const opened = await openSnapshotBundle(cached, logId, genesis.privateLog, () => undefined)
    if (opened === null || opened.header.sealer !== device.identity.publicKey || opened.header.scope !== 'state' || opened.header.sealing !== 'plain') {
      blocked('SESSION_LEGACY_CACHE_INVALID'); continue
    }
    const journalStatus = await uncoveredJournalStatus(store, opened.header)
    if (journalStatus !== null) { blocked(journalStatus); continue }
    const roots = new Set(materializedCacheRoots(opened.cache))
    addRoots(genesis.initialTopics, roots)
    addRoots(genesis.executionState, roots)
    for (const origin of genesis.branch?.origins ?? []) {
      const { core } = verifyBranchOrigin(origin)
      roots.add(core.sourceHistoryRef.slice(11))
      roots.add(core.sourceDerivation.drvRef.slice(11)); roots.add(core.sourceDerivation.outputRef.slice(11))
    }
    for (const computation of [opened.replayBase, opened.header.derivation]) if (computation !== null) {
      roots.add(computation.drvRef.slice(11)); roots.add(computation.outputRef.slice(11))
    }
    const hashes = new Set<string>(), visited = new Set<string>(), pending = [...roots]
    try {
      for (let index = 0; index < pending.length; index++) {
        const hash = pending[index]!
        if (visited.has(hash)) continue
        visited.add(hash)
        // Freeze exactly the old physical inventory. Missing references are not permission to
        // adopt bytes that arrive later; all children are verified now, never during grant replay.
        const partition = privateHashes.has(hash) ? 'private' : publicHashes.has(hash) ? 'public' : null
        if (partition === null) continue
        const raw = await maintenance.getRaw(hash, partition)
        if (raw === null) throw new Error('SESSION_LEGACY_STORE_CHANGED')
        const node = decodeCasNode(raw)
        if (partition === 'private') hashes.add(hash)
        pending.push(...node.links)
      }
    } catch { blocked('SESSION_LEGACY_CAS_INVALID'); continue }
    logs.push({ logId, status: 'ready', hashes: [...hashes].sort() })
  }
  return encodeCanonicalCbor([FORMAT, device.identity.publicKey, device.storageId,
    logs.map(log => [hexToBytes(log.logId), log.status, packHashes(log.hashes)])])
}

function readManifest(payload: Uint8Array, device: ApplicationDevice): readonly LegacyLog[] {
  try {
    const decoded = assertCanonicalCbor(payload, MANIFEST_LIMITS)
    if (!Array.isArray(decoded) || decoded.length !== 4 || decoded[0] !== FORMAT || decoded[1] !== device.identity.publicKey ||
      decoded[2] !== device.storageId || !Array.isArray(decoded[3])) throw new Error()
    const logs: LegacyLog[] = []
    for (const entry of decoded[3]) {
      if (!Array.isArray(entry) || entry.length !== 3 || !(entry[0] instanceof Uint8Array) || entry[0].length !== 32 ||
        !isStatus(entry[1]) || !(entry[2] instanceof Uint8Array) || (entry[1] !== 'ready' && entry[2].length !== 0)) throw new Error()
      const logId = bytesToHex(entry[0])
      if (logs.length > 0 && logs[logs.length - 1]!.logId >= logId) throw new Error()
      logs.push({ logId, status: entry[1], hashes: unpackHashes(entry[2]) })
    }
    return logs
  } catch { throw new Error('SESSION_LEGACY_MANIFEST_INVALID') }
}

function receiptBytes(options: UpgradeOptions, status: LegacyStatus): Uint8Array {
  return encodeCanonicalCbor([FORMAT, options.device.identity.publicKey, options.device.storageId, options.logId, status])
}
function readReceipt(bytes: Uint8Array, options: UpgradeOptions): LegacyStatus {
  try {
    const decoded = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(decoded) || decoded.length !== 5 || !isStatus(decoded[4]) || !sameBytes(bytes, receiptBytes(options, decoded[4]))) throw new Error()
    return decoded[4]
  } catch { throw new Error('SESSION_LEGACY_RECEIPT_INVALID') }
}

/** Run after verifying the requested genesis, before importing any supplied nodes or writing it. */
export async function upgradeLegacySessionStore(options: UpgradeOptions): Promise<void> {
  const { store, device, logId } = options, key = RECEIPT_PREFIX + logId
  const receipt = await store.get(key)
  if (receipt !== null) {
    const status = readReceipt(receipt, options)
    if (status !== 'ready') throw new Error(status)
    return
  }
  const retention = new CasRetention(store)
  if (!retention.supported) return // Existing scoped-write checks reject non-atomic backends.
  const payload = await retention.bootstrapLegacy({
    beforePrepare: () => { if (store.legacyCasUpgradeSafe !== true) throw new Error('SESSION_LEGACY_STORE_EXCLUSIVE_REQUIRED') },
    prepare: nodes => prepareManifest(options, nodes),
  })
  const frozen = payload === null ? undefined : readManifest(payload, device).find(log => log.logId === logId)
  const status = frozen?.status ?? 'ready'
  if (status === 'ready' && frozen !== undefined) {
    const maintenance = new ContentAddressedStore({ store }), target = new ContentAddressedStore({ store, scope: logId })
    // Conservative physical ownership is complete before revision 1 is visible. Grants can
    // therefore resume in bounded chunks after a crash or an uncertain write acknowledgement.
    // No graph traversal or new evidence is consulted here, only the selected immutable list.
    for (let offset = 0; offset < frozen.hashes.length; offset += 64) {
      const entries = []
      for (const hash of frozen.hashes.slice(offset, offset + 64)) {
        const bytes = await maintenance.getRaw(hash, 'private')
        if (bytes === null) throw new Error('SESSION_LEGACY_CAS_MISSING')
        entries.push({ hash, bytes, partition: 'private' as const })
      }
      await target.putManyVerified(entries)
    }
  }
  // This receipt only skips already completed work; it never grants access. Blocked logs keep
  // their frozen failure, so a later supplied cache cannot silently expand migration authority.
  await store.put(key, receiptBytes(options, status), { durability: 'strict' })
  if (status !== 'ready') throw new Error(status)
}
