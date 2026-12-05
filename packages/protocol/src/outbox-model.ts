import { authorityAudienceMatches } from './authority-model.js'

export const OUTBOX_TOPIC = '$outbox'
export const OUTBOX_MAX_LEAVES = 256
export const OUTBOX_MAX_CIPHERTEXT_BYTES = 24 * 1024
const REF = /^cas:sha256-[0-9a-f]{64}$/u
const HASH = /^[0-9a-f]{64}$/u, NAME = /^[a-z][a-z0-9_-]{0,63}$/u
const WRAP = /^[0-9a-f]{2368}$/u, ENCAP = /^[0-9a-f]{2176}$/u
const fail = (): never => { throw new Error('OUTBOX_INVALID') }
function object(raw: unknown): Record<string, unknown> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return fail()
  return raw as Record<string, unknown>
}
function keys(raw: Record<string, unknown>, expected: readonly string[]): void {
  if (Object.keys(raw).length !== expected.length || expected.some(key => !Object.hasOwn(raw, key))) fail()
}
function hash(value: unknown): value is string { return typeof value === 'string' && HASH.test(value) }

/** Immutable sender policy, pinned in the sealed $outbox binding configuration. */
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
