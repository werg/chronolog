import { authorityAudienceMatches, normalizeNativeAuthorityPolicy } from './native-authority.js'
import { bytesToHex } from './bytes.js'
import { hashDomainSync, encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { canonicalJson, type JsonValue, genesisLogId, type LogGenesis, type OperationCore } from './v2.js'

export const OUTBOX_TOPIC = '$outbox'
export const OUTBOX_MAX_LEAVES = 256
export const OUTBOX_MAX_CIPHERTEXT_BYTES = 24 * 1024
const REF = /^cas:sha256-[0-9a-f]{64}$/u
const HASH = /^[0-9a-f]{64}$/u, NAME = /^[a-z][a-z0-9_-]{0,63}$/u
const WRAP = /^[0-9a-f]{2368}$/u, ENCAP = /^[0-9a-f]{2176}$/u
const utf8 = (text: string) => new TextEncoder().encode(text)
const fail = (): never => { throw new Error('OUTBOX_INVALID') }
function object(raw: unknown): Record<string, unknown> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return fail()
  return raw as Record<string, unknown>
}
function keys(raw: Record<string, unknown>, expected: readonly string[]): void {
  if (Object.keys(raw).length !== expected.length || expected.some(key => !Object.hasOwn(raw, key))) fail()
}
function hash(value: unknown): value is string { return typeof value === 'string' && HASH.test(value) }

/** Immutable protocol policy, committed in genesis.initialTopics.$outbox. */
export interface OutboxPolicy {
  readonly format: 'chronolog-outbox/v1'
  readonly authority: string
  readonly channels: readonly string[]
}
export function normalizeOutboxPolicy(raw: unknown): OutboxPolicy {
  const p = object(raw)
  keys(p, ['format', 'authority', 'channels'])
  if (p.format !== 'chronolog-outbox/v1' || (p.authority !== 'self' && !hash(p.authority)) || !Array.isArray(p.channels) || p.channels.length < 1 || p.channels.length > 32 ||
      p.channels.some((x, i) => typeof x !== 'string' || !NAME.test(x) || (i > 0 && (p.channels as string[])[i - 1]! >= x))) fail()
  return { format: 'chronolog-outbox/v1', authority: p.authority as string, channels: [...p.channels as string[]] }
}

/** Everything except root is known before encryption; the signature binds the final root. */
export interface OutboxBatch {
  readonly format: 'chronolog-outbox-batch/v1'
  readonly target: string
  readonly channel: string
  readonly generation: string
  readonly wrapKey: string
  readonly recipient: string
  readonly recipientEpoch: number
  readonly nonce: string
  readonly count: number
  readonly encapsulation: string
  readonly root: string
}
export interface OutboxLeaf { readonly commitment: string; readonly ciphertext: string }
export interface OutboxPath { readonly index: number; readonly siblings: readonly string[] }
export function normalizeOutboxBatch(raw: unknown): OutboxBatch {
  const b = object(raw)
  keys(b, ['format', 'target', 'channel', 'generation', 'wrapKey', 'recipient', 'recipientEpoch', 'nonce', 'count', 'encapsulation', 'root'])
  if (b.format !== 'chronolog-outbox-batch/v1' || !hash(b.target) || typeof b.channel !== 'string' || !NAME.test(b.channel) ||
      !hash(b.generation) || typeof b.wrapKey !== 'string' || !WRAP.test(b.wrapKey) ||
      !hash(b.recipient) || typeof b.recipientEpoch !== 'number' || !Number.isSafeInteger(b.recipientEpoch) || b.recipientEpoch < 0 || !hash(b.nonce) ||
      typeof b.count !== 'number' || !Number.isInteger(b.count) || b.count < 1 || b.count > OUTBOX_MAX_LEAVES ||
      typeof b.encapsulation !== 'string' || !ENCAP.test(b.encapsulation) || typeof b.root !== 'string' || !REF.test(b.root)) fail()
  return { ...b } as unknown as OutboxBatch
}
export function normalizeOutboxLeaf(raw: unknown): OutboxLeaf {
  const leaf = object(raw)
  keys(leaf, ['commitment', 'ciphertext'])
  if (!hash(leaf.commitment) || typeof leaf.ciphertext !== 'string' || leaf.ciphertext.length < 32 ||
      leaf.ciphertext.length > OUTBOX_MAX_CIPHERTEXT_BYTES * 2 || !/^(?:[0-9a-f]{2})+$/u.test(leaf.ciphertext)) fail()
  return { commitment: leaf.commitment as string, ciphertext: leaf.ciphertext as string }
}

/** Pure shape/isolation rule shared by source kernel and foreign verifier. Signature checking is separate. */
export function validateOutboxOperation(genesis: LogGenesis, core: OperationCore): { readonly policy: OutboxPolicy; readonly batch: OutboxBatch } {
  const policy = normalizeOutboxPolicy(genesis.initialTopics[OUTBOX_TOPIC])
  if (bytesToHex(core.logId) !== bytesToHex(genesisLogId(genesis)) || core.visibility !== 'public' ||
      core.updates.length !== 1 || core.updates[0]!.topic !== OUTBOX_TOPIC || core.assumptions !== undefined ||
      core.importedFrom !== undefined || core.historyInclusion !== undefined || core.attestation !== undefined || core.encryptionContext !== undefined) fail()
  if (policy.authority === 'self') normalizeNativeAuthorityPolicy(genesis.initialTopics.$authority)
  const batch = normalizeOutboxBatch(core.updates[0]!.input)
  if (!policy.channels.includes(batch.channel)) fail()
  return { policy, batch }
}
export function outboxAuthority(policy: OutboxPolicy, source: string): string {return policy.authority === 'self' ? source : policy.authority}
export function outboxGrantProjection(_policy: OutboxPolicy, batch: OutboxBatch) {
  return {kind:'authority' as const,query:{kind:'grant' as const,generation:batch.generation}}
}
export function outboxGrantMatches(raw: unknown, source: string, author: string, batch: OutboxBatch, authority = source): boolean {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return false
  const grant = raw as Record<string, unknown>
  if (Array.isArray(grant.outbox)) {
    if (grant.publicKey !== author || grant.wrapKey !== batch.wrapKey || grant.generation !== batch.generation) return false
    return grant.outbox.some((right: {channel?:unknown;sources?:unknown;destinations?:unknown}) => {
      try { return right.channel === batch.channel && authorityAudienceMatches(right.sources as Parameters<typeof authorityAudienceMatches>[0], authority, source) && authorityAudienceMatches(right.destinations as Parameters<typeof authorityAudienceMatches>[0], authority, batch.target) } catch {return false}
    })
  }
  return false
}
export interface OutboxCasNode { readonly ref: string; readonly bytes: Uint8Array; readonly links: readonly string[] }
function node(value: JsonValue, refs: readonly string[] = []): OutboxCasNode {
  const bytes = utf8(canonicalJson(value)), links = [...new Set(refs.map(ref => ref.slice(11)))].sort()
  const hash = bytesToHex(hashDomainSync('cas', encodeCanonicalCbor([bytes, links.map(hexToBytes)])))
  return { ref: 'cas:sha256-' + hash, bytes, links }
}
export function outboxLeafNode(leaf: OutboxLeaf, index: number): OutboxCasNode {
  return node({ format: 'chronolog-outbox-leaf/v1', index, leaf: normalizeOutboxLeaf(leaf) as unknown as JsonValue })
}
function parentNode(left: string, right: string): OutboxCasNode { return node({ format: 'chronolog-outbox-node/v1', left, right }, [left, right]) }
const EMPTY = node({ format: 'chronolog-outbox-empty/v1' })
export function buildOutboxTree(leaves: readonly OutboxLeaf[]): { readonly root: string; readonly paths: readonly OutboxPath[]; readonly nodes: readonly OutboxCasNode[] } {
  if (leaves.length < 1 || leaves.length > OUTBOX_MAX_LEAVES) fail()
  const nodes = new Map<string, OutboxCasNode>([[EMPTY.ref, EMPTY]])
  const keep = (node: OutboxCasNode): string => { nodes.set(node.ref, node); return node.ref }
  const width = 2 ** Math.ceil(Math.log2(leaves.length)), levels: string[][] = [Array.from({ length: width }, (_, i) => i < leaves.length ? keep(outboxLeafNode(leaves[i]!, i)) : EMPTY.ref)]
  while (levels.at(-1)!.length > 1) {
    const level = levels.at(-1)!, next: string[] = []
    for (let i = 0; i < level.length; i += 2) next.push(keep(parentNode(level[i]!, level[i + 1]!)))
    levels.push(next)
  }
  return { root: levels.at(-1)![0]!, nodes: [...nodes.values()], paths: leaves.map((_, index) => ({ index, siblings: levels.slice(0, -1).map((level, depth) => level[(index >> depth) ^ 1]!) })) }
}
export function verifyOutboxPath(raw: OutboxBatch, leaf: OutboxLeaf, path: OutboxPath): void {
  const batch = normalizeOutboxBatch(raw)
  if (!Number.isInteger(path.index) || path.index < 0 || path.index >= batch.count || !Array.isArray(path.siblings) ||
      path.siblings.length !== Math.ceil(Math.log2(batch.count)) || path.siblings.some(s => typeof s !== 'string' || !REF.test(s))) fail()
  let value = outboxLeafNode(leaf, path.index).ref, position = path.index
  for (const sibling of path.siblings) { value = position & 1 ? parentNode(sibling, value).ref : parentNode(value, sibling).ref; position >>= 1 }
  if (value !== batch.root) throw new Error('OUTBOX_PATH_MISMATCH')
}
/** Random salt hides low-entropy message contents until the recipient opens them. */
export function outboxMessageCommitment(bytes: Uint8Array, salt: Uint8Array): string {
  if (!(bytes instanceof Uint8Array) || bytes.length > OUTBOX_MAX_CIPHERTEXT_BYTES - 48 || !(salt instanceof Uint8Array) || salt.length !== 32) fail()
  return bytesToHex(hashDomainSync('outboxMessage', new Uint8Array([...salt, ...bytes])))
}
export function outboxRecipientCommitment(publicKey: Uint8Array): string {
  if (publicKey.length !== 1184) fail()
  return bytesToHex(hashDomainSync('outboxRecipient', publicKey))
}
/** Canonical encryption context excludes the ciphertext root and KEM output. */
export function outboxEncryptionContext(source: string, author: string, batch: Omit<OutboxBatch, 'root' | 'encapsulation'>): Uint8Array {
  if (!hash(source) || !/^[0-9a-f]{3904}$/u.test(author)) fail()
  // Validate exactly the same fields before allocating crypto work.
  const valid = normalizeOutboxBatch({ ...batch, root: 'cas:sha256-' + '00'.repeat(32), encapsulation: '00'.repeat(1088) })
  const { root: _root, encapsulation: _encapsulation, ...header } = valid
  return utf8(canonicalJson([source, author, header]))
}
/** Native operations never enter source history-admission closure. Both rejected and accepted
 * candidates remain visible to the native rule; authority knowledge decides their usability. */
export function nativeOutboxOperationIds(genesis: LogGenesis, inputs: readonly { readonly core: OperationCore; readonly opId: Uint8Array }[]): ReadonlySet<string> {
  if (genesis.initialTopics[OUTBOX_TOPIC] === undefined) return new Set()
  normalizeOutboxPolicy(genesis.initialTopics[OUTBOX_TOPIC])
  const source = bytesToHex(genesisLogId(genesis))
  return new Set(inputs.filter(input => bytesToHex(input.core.logId) === source && input.core.visibility === 'public' &&
    input.core.updates.some(u => u.topic === OUTBOX_TOPIC)).map(input => bytesToHex(input.opId)))
}
