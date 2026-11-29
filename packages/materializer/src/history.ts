import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { compareOperationOrder, MAX_HISTORY_INCLUSION_DEPTH, MAX_HISTORY_INCLUSION_OPERATIONS, normalizeHistoryInclusion, verifyImportedOperation, verifySignedOperation, type HistoryInclusion, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { casRef, parseCasRef, putSharedValue, readSharedValue, sharedRef, SharedValueMissingDependencyError, type CasPartition, type ContentAddressedStore, type SharedValueInput } from '@chronolog/records'
import type { KernelOperationInput } from './kernel.js'
import { MissingDependencyError } from './quickjs-sandbox.js'

const HASH = /^[0-9a-f]{64}$/u
export const MAX_REPLAY_HISTORY_OPERATIONS = 100_000

export interface ReplayHistorySource {
  readonly signed: SignedOperation
  readonly group?: string
  readonly epoch?: number
}

export interface ReplayHistoryEntry extends KernelOperationInput { readonly signed: SignedOperation }

export interface ResolvedHistoryNode {
  readonly entry: ReplayHistoryEntry
  readonly children?: readonly ResolvedHistoryNode[]
}

export class HistoryInclusionError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'HistoryInclusionError' }
}

/** Canonical relative ordering and nested selection, shared by authoring and materialization. */
export async function resolveHistoryInclusion(cas: ContentAddressedStore, inclusion: HistoryInclusion, partition: CasPartition | 'any' = 'any'): Promise<{
  readonly roots: readonly ResolvedHistoryNode[]
  readonly leaves: readonly ReplayHistoryEntry[]
}> {
  const active = new Set<string>()
  const histories = new Map<string, readonly ReplayHistoryEntry[]>()
  const leaves: ReplayHistoryEntry[] = []
  let count = 0
  async function visit(raw: HistoryInclusion, depth: number): Promise<readonly ResolvedHistoryNode[]> {
    const value = normalizeHistoryInclusion(raw)
    if (depth >= MAX_HISTORY_INCLUSION_DEPTH) throw new HistoryInclusionError('history:depth_limit')
    if (active.has(value.historyRef)) throw new HistoryInclusionError('history:cycle')
    active.add(value.historyRef)
    try {
      let history = histories.get(value.historyRef)
      if (history === undefined) { history = await readReplayHistory(cas, value.historyRef, partition); histories.set(value.historyRef, history) }
      const selected = value.opIds === undefined ? null : new Set(value.opIds)
      const entries = selected === null ? history : history.filter(entry => selected.has(bytesToHex(entry.opId)))
      if (selected !== null && entries.length !== selected.size) throw new HistoryInclusionError('history:selection_missing')
      const nodes: ResolvedHistoryNode[] = []
      for (const entry of entries) {
        if (++count > MAX_HISTORY_INCLUSION_OPERATIONS) throw new HistoryInclusionError('history:operation_limit')
        if (entry.core.historyInclusion === undefined) {
          leaves.push(entry)
          nodes.push({ entry })
        } else {
          nodes.push({ entry, children: await visit(entry.core.historyInclusion, depth + 1) })
        }
      }
      return nodes
    } finally { active.delete(value.historyRef) }
  }
  return { roots: await visit(inclusion, 0), leaves }
}

interface StoredOperation {
  readonly opId: string
  readonly sourceLogId: string
  readonly author: string
  readonly authorTimestampMs: string
  readonly visibility: 'public' | 'encrypted'
  readonly signed: { readonly coreBytes: string; readonly signature: string }
  readonly group?: string
  readonly epoch?: number
}

function validContext(value: { readonly group?: unknown; readonly epoch?: unknown }): boolean {
  return (value.epoch === undefined || (typeof value.epoch === 'number' && Number.isSafeInteger(value.epoch) && value.epoch >= 0)) &&
    (value.group === undefined || value.group === 'default' || (typeof value.group === 'string' && HASH.test(value.group)))
}

/** Raw resources named by decoded signed payloads, including nested histories and original imports. */
export function replayHistoryResourceHashes(cores: readonly OperationCore[]): readonly string[] {
  const hashes = new Set<string>()
  const scan = (value: unknown): void => {
    if (typeof value === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(value)) hashes.add(parseCasRef(value))
    else if (Array.isArray(value)) for (const child of value) scan(child)
    else if (value !== null && typeof value === 'object') {
      const record = value as Record<string, unknown>
      if (record.profile === 'authored-content-v1' && typeof record.applicationId === 'string' && HASH.test(record.applicationId) && typeof record.id === 'string' && HASH.test(record.id)) hashes.add(record.id)
      if (record.profile === 'chronolog-blob-v2' && typeof record.hash === 'string' && HASH.test(record.hash)) hashes.add(record.hash)
      for (const child of Object.values(value)) scan(child)
    }
  }
  for (const core of cores) {
    scan(core.updates)
    scan(core.historyInclusion)
    const original = verifyImportedOperation(core)
    if (original !== null) scan(original.core.updates)
  }
  return [...hashes].sort()
}

/** Store a logical value containing complete signed operations; typed holes share unchanged subtrees. */
export async function putReplayHistory(cas: ContentAddressedStore, entries: readonly ReplayHistorySource[], partition: CasPartition = 'private'): Promise<string> {
  if (entries.length > MAX_REPLAY_HISTORY_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  const operations: Record<string, SharedValueInput> = {}
  const cores: OperationCore[] = []
  for (const entry of entries) {
    if (!validContext(entry)) throw new Error('REPLAY_HISTORY_INVALID')
    const { core, opId } = await verifySignedOperation(entry.signed)
    if (partition === 'public' && core.visibility === 'encrypted') throw new Error('REPLAY_HISTORY_PRIVATE_OPERATION')
    const context = core.encryptionContext
    if ((entry.group !== undefined && entry.group !== context?.group) || (entry.epoch !== undefined && entry.epoch !== context?.epoch)) throw new Error('REPLAY_HISTORY_CONTEXT_MISMATCH')
    cores.push(core)
    const id = bytesToHex(opId)
    const value: StoredOperation = {
      opId: id, sourceLogId: bytesToHex(core.logId), author: bytesToHex(core.author), authorTimestampMs: core.authorTimestampMs.toString(), visibility: core.visibility,
      signed: { coreBytes: bytesToHex(entry.signed.coreBytes), signature: bytesToHex(entry.signed.signature) },
      ...(context === undefined ? {} : { ...context }),
    }
    const ref = await putSharedValue(cas, { ...value, signed: { ...value.signed } }, partition)
    const previous = operations[id]
    if (previous !== undefined && (previous as { readonly ref: string }).ref !== ref) throw new Error('REPLAY_HISTORY_CONTEXT_CONFLICT')
    operations[id] = sharedRef(ref)
  }
  const valueRef = await putSharedValue(cas, { format: 'chronolog-replay-history/v1', operations }, partition)
  const resources = replayHistoryResourceHashes(cores)
  const valueHash = parseCasRef(valueRef)
  // The typed history codec contributes resource edges that are opaque inside signed CBOR.
  // The logical shared map remains representation-independent and shares every unchanged subtree.
  return casRef(await cas.put(encodeCanonicalCbor(['chronolog-history/v1', hexToBytes(valueHash), resources.map(hexToBytes)]), [valueHash, ...resources], partition))
}

/** Read the complete logical history, verify original signatures, and derive its canonical order. */
export async function readReplayHistory(cas: ContentAddressedStore, historyRef: string, partition: CasPartition | 'any' = 'any'): Promise<readonly ReplayHistoryEntry[]> {
  const rootHash = parseCasRef(historyRef)
  const root = await cas.get(rootHash, partition)
  if (root === null) throw new MissingDependencyError(rootHash, 'cas')
  const descriptor = assertCanonicalCbor(root.bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(descriptor) || descriptor.length !== 3 || descriptor[0] !== 'chronolog-history/v1' ||
      !(descriptor[1] instanceof Uint8Array) || descriptor[1].length !== 32 || !Array.isArray(descriptor[2])) throw new Error('REPLAY_HISTORY_INVALID')
  const valueHash = bytesToHex(descriptor[1])
  const resources = descriptor[2].map(hash => {
    if (!(hash instanceof Uint8Array) || hash.length !== 32) throw new Error('REPLAY_HISTORY_INVALID')
    return bytesToHex(hash)
  })
  if (resources.some((hash, index) => index > 0 && resources[index - 1]! >= hash) ||
      JSON.stringify(root.links) !== JSON.stringify([...new Set([valueHash, ...resources])].sort())) throw new Error('REPLAY_HISTORY_INVALID')
  let value: Awaited<ReturnType<typeof readSharedValue>>
  try { value = await readSharedValue(cas, valueHash, partition) } catch (error) {
    if (error instanceof SharedValueMissingDependencyError) throw new MissingDependencyError(error.hash, 'cas')
    throw error
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('REPLAY_HISTORY_INVALID')
  const manifest = value as Readonly<Record<string, unknown>>
  if (Object.keys(manifest).length !== 2 || manifest.format !== 'chronolog-replay-history/v1' || manifest.operations === null || typeof manifest.operations !== 'object' || Array.isArray(manifest.operations)) throw new Error('REPLAY_HISTORY_INVALID')
  const stored = Object.entries(manifest.operations as Record<string, StoredOperation>)
  if (stored.length > MAX_REPLAY_HISTORY_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  const entries: ReplayHistoryEntry[] = []
  for (const [id, item] of stored) {
    if (item === null || typeof item !== 'object' || id !== item.opId || !HASH.test(id) ||
        Object.keys(item).some(key => !['opId', 'sourceLogId', 'author', 'authorTimestampMs', 'visibility', 'signed', 'group', 'epoch'].includes(key)) ||
        typeof item.signed?.coreBytes !== 'string' || !/^(?:[0-9a-f]{2})+$/u.test(item.signed.coreBytes) ||
        typeof item.signed.signature !== 'string' || !/^[0-9a-f]{128}$/u.test(item.signed.signature) || Object.keys(item.signed).length !== 2 || !validContext(item)) throw new Error('REPLAY_HISTORY_INVALID')
    const signed: SignedOperation = { coreBytes: hexToBytes(item.signed.coreBytes), signature: hexToBytes(item.signed.signature) }
    const { core, opId } = await verifySignedOperation(signed)
    if (bytesToHex(opId) !== id || bytesToHex(core.logId) !== item.sourceLogId || bytesToHex(core.author) !== item.author ||
        core.authorTimestampMs.toString() !== item.authorTimestampMs || core.visibility !== item.visibility ||
        item.group !== core.encryptionContext?.group || item.epoch !== core.encryptionContext?.epoch) throw new Error('REPLAY_HISTORY_INVALID')
    entries.push({ core, opId, signed, ...(item.group === undefined ? {} : { group: item.group }), ...(item.epoch === undefined ? {} : { epoch: item.epoch }) })
  }
  entries.sort((a, b) => compareOperationOrder({ ...a.core, opId: a.opId }, { ...b.core, opId: b.opId }))
  if (JSON.stringify(replayHistoryResourceHashes(entries.map(entry => entry.core))) !== JSON.stringify(resources)) throw new Error('REPLAY_HISTORY_RESOURCE_MISMATCH')
  return entries
}
