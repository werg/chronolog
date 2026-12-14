import { encodeCanonicalCbor, hashDomainSync } from '@chronolog/canonical'
import { bytesToHex } from './bytes.js'
import { canonicalJson, jsonToCbor, type JsonValue } from './json.js'
import { isKeyGroupId } from './reducers.js'

/**
 * Domain-bound commitments (`interpretation` hash domain) over typed semantic values: the
 * protocol step journal and the effect identities (`commandRequestKey`, `applicationEffectId`)
 * the `chronolog:crypto` builtin exposes to programs.
 */
export const INTERPRETATION_LIMITS = Object.freeze({
  maxFacts: 262_144,
  maxImports: 4096,
  maxBytes: 64 * 1024 * 1024,
  maxNodes: 2_000_000,
  maxDepth: 64,
})

const REF = /^[0-9a-f]{64}$/u

export function assertInterpretationRef(value: unknown, label = 'reference'): asserts value is string {
  if (typeof value !== 'string' || !REF.test(value)) throw new Error(`INTERPRETATION_INVALID:${label}`)
}

function topic(value: unknown): asserts value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 256 || value.includes('\0')) {
    throw new Error('INTERPRETATION_INVALID:topic')
  }
}

/** The larger bounds are deliberate: an exact cut can contain hundreds of thousands of facts. */
export function canonicalInterpretationBytes(value: unknown): Uint8Array {
  canonicalJson(value as JsonValue, INTERPRETATION_LIMITS)
  return encodeCanonicalCbor(jsonToCbor(value as JsonValue, INTERPRETATION_LIMITS))
}

/** Domain-bound commitment for an explicitly typed semantic object. */
export function interpretationCommitment(kind: string, value: unknown): string {
  if (!/^[a-z][a-z0-9/-]{0,127}$/u.test(kind)) throw new Error('INTERPRETATION_INVALID:domain')
  return bytesToHex(hashDomainSync('interpretation', canonicalInterpretationBytes({ kind, value })))
}

/** Immutable privacy domain inside an application's atomic owner. */
export type RequestPartition = 'public' | `encrypted/${string}`

export function requestPartition(visibility: 'public' | 'encrypted', group?: string): RequestPartition {
  if (visibility === 'public' && group === undefined) return 'public'
  if (visibility !== 'encrypted' || !isKeyGroupId(group)) throw new Error('INTERPRETATION_INVALID:request-partition')
  return `encrypted/${group}`
}

export interface CommandRequestIdentity {
  readonly logId: string
  readonly topic: string
  readonly partition: RequestPartition
  readonly author: string
  readonly commandId: string
}

export function commandRequestKey(request: CommandRequestIdentity): string {
  if (request === null || typeof request !== 'object' || Array.isArray(request) || Object.keys(request).length !== 5 ||
      ['logId', 'topic', 'partition', 'author', 'commandId'].some(key =>
        typeof (request as unknown as Record<string, unknown>)[key] !== 'string')) throw new Error('INTERPRETATION_INVALID:request')
  assertInterpretationRef(request.logId)
  topic(request.topic)
  if (request.partition !== 'public' && (request.partition.slice(0, 10) !== 'encrypted/' ||
      requestPartition('encrypted', request.partition.slice(10)) !== request.partition)) throw new Error('INTERPRETATION_INVALID:request-partition')
  if (request.author.length === 0 || request.author.length > 8192 || request.commandId.length === 0 || request.commandId.length > 512) throw new Error('INTERPRETATION_INVALID:request')
  return interpretationCommitment('request', request)
}

/** A new materialization never silently creates another external delivery identity. */
export function applicationEffectId(request: CommandRequestIdentity, slot: string, generation = 0): string {
  if (typeof slot !== 'string' || slot.length === 0 || slot.length > 256 || !Number.isSafeInteger(generation) || generation < 0) throw new Error('INTERPRETATION_INVALID:effect')
  return interpretationCommitment('effect', { request: commandRequestKey(request), slot, generation })
}
