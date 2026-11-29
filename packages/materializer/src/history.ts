import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { compareOperationOrder, MAX_HISTORY_INCLUSION_DEPTH, MAX_HISTORY_INCLUSION_OPERATIONS, normalizeHistoryInclusion, verifyImportedOperation, verifySignedOperation, type HistoryInclusion, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import {
  casRef, lookupSharedMap, parseCasRef, putSharedMap, putSharedValue, readSharedMap, readSharedMapEntries, readSharedValue,
  sharedMapSize, sharedRef, SharedValueMissingDependencyError, updateSharedMap,
  type CasPartition, type ContentAddressedStore, type SharedJsonValue, type SharedReference,
} from '@chronolog/records'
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

export interface ReplayHistoryIndex {
  readonly operationsRef: string
  readonly count: number
  readonly resources: readonly string[]
}

export interface ReplayHistoryHeader {
  readonly opId: string
  readonly sourceLogId: string
  readonly author: string
  readonly authorTimestampMs: bigint
  readonly visibility: 'public' | 'encrypted'
  readonly group?: string
  readonly epoch?: number
}

function compareHeaders(a: ReplayHistoryHeader, b: ReplayHistoryHeader): number {
  return a.authorTimestampMs < b.authorTimestampMs ? -1 : a.authorTimestampMs > b.authorTimestampMs ? 1
    : a.author < b.author ? -1 : a.author > b.author ? 1 : a.opId < b.opId ? -1 : a.opId > b.opId ? 1 : 0
}

/** Metadata from a verified history, without fetching signed payloads or signatures. */
export async function readReplayHistoryHeaders(cas: ContentAddressedStore, historyRef: string, partition: CasPartition | 'any' = 'any'): Promise<readonly ReplayHistoryHeader[]> {
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  const headers: ReplayHistoryHeader[] = []
  try {
    const entries = await readSharedMapEntries(cas, index.operationsRef, partition, { maxEntries: MAX_REPLAY_HISTORY_OPERATIONS })
    for (const [opId, ref] of entries) {
      const fields = await readSharedMapEntries(cas, ref.ref, partition, { maxEntries: 8 })
      const values: Record<string, SharedJsonValue> = {}
      for (const [key, child] of fields) {
        if (!['opId', 'sourceLogId', 'author', 'authorTimestampMs', 'visibility', 'signed', 'group', 'epoch'].includes(key)) throw new Error('REPLAY_HISTORY_INVALID')
        if (key !== 'signed') values[key] = await readSharedValue(cas, child.ref, partition, { maxEntries: 1, maxNodes: 1 })
      }
      if (!HASH.test(opId) || values.opId !== opId || typeof values.sourceLogId !== 'string' || !HASH.test(values.sourceLogId) ||
          typeof values.author !== 'string' || !HASH.test(values.author) || typeof values.authorTimestampMs !== 'string' || !/^(?:0|[1-9][0-9]{0,18})$/u.test(values.authorTimestampMs) ||
          BigInt(values.authorTimestampMs) > (1n << 63n) - 1n ||
          (values.visibility !== 'public' && values.visibility !== 'encrypted') || !fields.some(([key]) => key === 'signed') ||
          !validContext(values) || (values.visibility === 'public' ? values.group !== undefined || values.epoch !== undefined : values.group === undefined || values.epoch === undefined) ||
          (partition === 'public' && values.visibility !== 'public')) throw new Error('REPLAY_HISTORY_INVALID')
      headers.push({
        opId, sourceLogId: values.sourceLogId, author: values.author, authorTimestampMs: BigInt(values.authorTimestampMs), visibility: values.visibility,
        ...(values.group === undefined ? {} : { group: values.group as string }), ...(values.epoch === undefined ? {} : { epoch: values.epoch as number }),
      })
    }
  } catch (error) {
    if (error instanceof SharedValueMissingDependencyError) throw new MissingDependencyError(error.hash, 'cas')
    throw error
  }
  return headers.sort(compareHeaders)
}

/** Read just the typed history root and shared map header; signed operation values remain lazy. */
export async function readReplayHistoryIndex(cas: ContentAddressedStore, historyRef: string, partition: CasPartition | 'any' = 'any'): Promise<ReplayHistoryIndex> {
  const rootHash = parseCasRef(historyRef)
  const root = await cas.get(rootHash, partition)
  if (root === null) throw new MissingDependencyError(rootHash, 'cas')
  const descriptor = assertCanonicalCbor(root.bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(descriptor) || descriptor.length !== 4 || descriptor[0] !== 'chronolog-history/v2' ||
      !(descriptor[1] instanceof Uint8Array) || descriptor[1].length !== 32 ||
      typeof descriptor[2] !== 'bigint' || descriptor[2] < 0n || descriptor[2] > BigInt(MAX_REPLAY_HISTORY_OPERATIONS) ||
      !Array.isArray(descriptor[3])) throw new Error('REPLAY_HISTORY_INVALID')
  const operationsHash = bytesToHex(descriptor[1])
  const resources = descriptor[3].map(hash => {
    if (!(hash instanceof Uint8Array) || hash.length !== 32) throw new Error('REPLAY_HISTORY_INVALID')
    return bytesToHex(hash)
  })
  const links = [...new Set([operationsHash, ...resources])].sort()
  if (resources.some((hash, index) => index > 0 && resources[index - 1]! >= hash) ||
      root.links.length !== links.length || root.links.some((hash, index) => hash !== links[index])) throw new Error('REPLAY_HISTORY_INVALID')
  const operationsRef = casRef(operationsHash)
  try {
    if (await sharedMapSize(cas, operationsRef, partition) !== Number(descriptor[2])) throw new Error('REPLAY_HISTORY_COUNT_MISMATCH')
  } catch (error) {
    if (error instanceof SharedValueMissingDependencyError) throw new MissingDependencyError(error.hash, 'cas')
    throw error
  }
  return { operationsRef, count: Number(descriptor[2]), resources }
}

async function storeHistoryIndex(cas: ContentAddressedStore, index: ReplayHistoryIndex, partition: CasPartition): Promise<string> {
  const hash = parseCasRef(index.operationsRef)
  return casRef(await cas.put(encodeCanonicalCbor([
    'chronolog-history/v2', hexToBytes(hash), BigInt(index.count), index.resources.map(hexToBytes),
  ]), [hash, ...index.resources], partition))
}

/** Store a canonical operation map, sharing complete signed leaves and payload resource edges. */
export function putReplayHistory(cas: ContentAddressedStore, entries: readonly ReplayHistorySource[], partition: CasPartition = 'private'): Promise<string> {
  return extendReplayHistory(cas, null, entries, partition)
}

/** Append by immutable map updates without reading any already committed signed operation body. */
export async function extendReplayHistory(cas: ContentAddressedStore, baseHistoryRef: string | null, entries: readonly ReplayHistorySource[], partition: CasPartition = 'private'): Promise<string> {
  if (entries.length > MAX_REPLAY_HISTORY_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  const allowed = partition === 'private' ? 'any' : 'public'
  const base = baseHistoryRef === null ? null : await readReplayHistoryIndex(cas, baseHistoryRef, allowed)
  const operations: Record<string, SharedReference> = {}
  const cores: OperationCore[] = []
  let added = 0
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
    if (previous !== undefined) {
      if (previous.ref !== ref) throw new Error('REPLAY_HISTORY_CONTEXT_CONFLICT')
      continue
    }
    const existing = base === null ? undefined : await lookupSharedMap(cas, base.operationsRef, id, allowed)
    if (existing !== undefined && existing.ref !== ref) throw new Error('REPLAY_HISTORY_CONTEXT_CONFLICT')
    if (existing === undefined) added++
    operations[id] = sharedRef(ref)
  }
  const count = (base?.count ?? 0) + added
  if (count > MAX_REPLAY_HISTORY_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  const operationsRef = base === null
    ? await putSharedMap(cas, operations, partition)
    : await updateSharedMap(cas, base.operationsRef, operations, partition)
  const resources = [...new Set([...(base?.resources ?? []), ...replayHistoryResourceHashes(cores)])].sort()
  return storeHistoryIndex(cas, { operationsRef, count, resources }, partition)
}

/** Read the complete logical history, verify original signatures, and derive its canonical order. */
export async function readReplayHistory(cas: ContentAddressedStore, historyRef: string, partition: CasPartition | 'any' = 'any'): Promise<readonly ReplayHistoryEntry[]> {
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  let value: Awaited<ReturnType<typeof readSharedMap>>
  try { value = await readSharedMap(cas, index.operationsRef, partition, { maxEntries: MAX_REPLAY_HISTORY_OPERATIONS }) } catch (error) {
    if (error instanceof SharedValueMissingDependencyError) throw new MissingDependencyError(error.hash, 'cas')
    throw error
  }
  const stored = Object.entries(value as unknown as Record<string, StoredOperation>)
  if (stored.length !== index.count) throw new Error('REPLAY_HISTORY_COUNT_MISMATCH')
  const entries: ReplayHistoryEntry[] = []
  for (const [id, item] of stored) {
    if (item === null || typeof item !== 'object' || id !== item.opId || !HASH.test(id) ||
        Object.keys(item).some(key => !['opId', 'sourceLogId', 'author', 'authorTimestampMs', 'visibility', 'signed', 'group', 'epoch'].includes(key)) ||
        typeof item.signed?.coreBytes !== 'string' || !/^(?:[0-9a-f]{2})+$/u.test(item.signed.coreBytes) ||
        typeof item.signed.signature !== 'string' || !/^[0-9a-f]{128}$/u.test(item.signed.signature) || Object.keys(item.signed).length !== 2 || !validContext(item)) throw new Error('REPLAY_HISTORY_INVALID')
    const signed: SignedOperation = { coreBytes: hexToBytes(item.signed.coreBytes), signature: hexToBytes(item.signed.signature) }
    const { core, opId } = await verifySignedOperation(signed)
    if (partition === 'public' && core.visibility !== 'public') throw new Error('REPLAY_HISTORY_PRIVATE_OPERATION')
    if (bytesToHex(opId) !== id || bytesToHex(core.logId) !== item.sourceLogId || bytesToHex(core.author) !== item.author ||
        core.authorTimestampMs.toString() !== item.authorTimestampMs || core.visibility !== item.visibility ||
        item.group !== core.encryptionContext?.group || item.epoch !== core.encryptionContext?.epoch) throw new Error('REPLAY_HISTORY_INVALID')
    entries.push({ core, opId, signed, ...(item.group === undefined ? {} : { group: item.group }), ...(item.epoch === undefined ? {} : { epoch: item.epoch }) })
  }
  entries.sort((a, b) => compareOperationOrder({ ...a.core, opId: a.opId }, { ...b.core, opId: b.opId }))
  if (JSON.stringify(replayHistoryResourceHashes(entries.map(entry => entry.core))) !== JSON.stringify(index.resources)) throw new Error('REPLAY_HISTORY_RESOURCE_MISMATCH')
  return entries
}
