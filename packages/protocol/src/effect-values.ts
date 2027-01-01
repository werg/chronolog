import type { JsonValue } from './json.js'
import { effectCanonical, effectHash } from './effect-primitives.js'
import { EffectReleaseError } from './effect-errors.js'
export { EffectReleaseError } from './effect-errors.js'

export interface EffectOwner { readonly logId: string; readonly owner: 'application' }
export interface EffectIntention { readonly id: string; readonly topic: string; readonly payload: JsonValue }
/** An ordinary pinned application program, governed by the rights of the log. */
export interface EffectProgramConfig {
  readonly format: 'chronolog-effect-program/v1'
  readonly source: { readonly topic: string; readonly query: string }
  /** Who releases: a word of the log, a circle by its id, `agent` or `confirmed`. */
  readonly word: string
  /** Guests may be among them. Absent: a guest never is, whatever the log has given to everybody. */
  readonly guests?: true
  readonly destinations: readonly string[]
}
/** An immutable on-log decision. Its existence alone does not assert settlement. */
export interface EffectReleaseRecord {
  readonly format: 'chronolog-effect-release/v1'
  readonly owner: EffectOwner
  readonly effectId: string
  readonly topic: string
  readonly destination: string
  readonly payload: JsonValue
  readonly payloadDigest: string
  /** The name of the request that released it. */
  readonly releaseOpId: string
}
const hash = /^[0-9a-f]{64}$/u
const list = (value: unknown): value is readonly unknown[] => Array.isArray(value)
function object(value: unknown, fields: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || list(value) || Object.keys(value).length !== fields.length ||
    fields.some(field => !Object.hasOwn(value, field))) throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'fields')
  return value as Record<string, unknown>
}
function label(value: unknown): string {
  if (typeof value !== 'string' || value.length < 1 || value.length > 256 || [...value].some(char => char.charCodeAt(0) < 33 || char.charCodeAt(0) === 127))
    throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'label')
  return value
}
/** A request's name, as whoever made it gave it. */
function request(value: unknown): string {
  if (typeof value !== 'string' || value.length < 1 || value.length > 256) throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'request')
  return value
}
function reference(value: unknown): string {
  if (typeof value !== 'string' || !hash.test(value)) throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'reference')
  return value
}
export function normalizeEffectOwner(value: unknown): EffectOwner {
  const entry = object(value, ['logId', 'owner'])
  if (entry.owner !== 'application') throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'owner')
  return { logId: reference(entry.logId), owner: 'application' }
}
export function normalizeEffectIntention(value: unknown): EffectIntention {
  const entry = object(value, ['id', 'topic', 'payload'])
  const payload = JSON.parse(effectCanonical(entry.payload as JsonValue)) as JsonValue
  return { id: reference(entry.id), topic: label(entry.topic), payload }
}
export function normalizeEffectProgram(value: unknown): EffectProgramConfig {
  const open = value !== null && typeof value === 'object' && Object.hasOwn(value, 'guests')
  const entry = object(value, ['format', 'source', 'word', 'destinations', ...(open ? ['guests'] : [])])
  if (open && entry.guests !== true) throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'guests')
  if (entry.format !== 'chronolog-effect-program/v1') throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'program')
  const source = object(entry.source, ['topic', 'query'])
  if (!list(entry.destinations) || entry.destinations.length < 1 || entry.destinations.length > 256)
    throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'destinations')
  const destinations = entry.destinations.map(label)
  if (destinations.some((value, index) => index > 0 && destinations[index - 1]! >= value))
    throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'destinations-order')
  return { format: entry.format, source: { topic: label(source.topic), query: label(source.query) },
    word: label(entry.word), ...(open ? { guests: true as const } : {}), destinations }
}
export function effectPayloadDigest(payload: JsonValue): string { return effectHash('payload', payload) }
export function normalizeEffectReleaseRecord(value: unknown): EffectReleaseRecord {
  const entry = object(value, ['format', 'owner', 'effectId', 'topic', 'destination', 'payload', 'payloadDigest', 'releaseOpId'])
  if (entry.format !== 'chronolog-effect-release/v1') throw new EffectReleaseError('EFFECT_VALUE_INVALID', 'release')
  const intention = normalizeEffectIntention({ id: entry.effectId, topic: entry.topic, payload: entry.payload })
  if (effectPayloadDigest(intention.payload) !== reference(entry.payloadDigest)) throw new EffectReleaseError('EFFECT_PAYLOAD_MISMATCH')
  return { format: entry.format, owner: normalizeEffectOwner(entry.owner), effectId: intention.id,
    topic: intention.topic, destination: label(entry.destination), payload: intention.payload,
    payloadDigest: entry.payloadDigest as string, releaseOpId: request(entry.releaseOpId) }
}
/** A receiver's permanent key never changes with a policy, settlement height, revision or retry. */
export function effectReleaseKey(owner: EffectOwner, effectId: string): string {
  return effectHash('key', { owner: normalizeEffectOwner(owner) as unknown as JsonValue, effectId: reference(effectId) })
}
export function effectReleaseId(value: EffectReleaseRecord): string {
  const record = normalizeEffectReleaseRecord(value)
  return effectHash('release', { owner: record.owner as unknown as JsonValue, effectId: record.effectId,
    topic: record.topic, destination: record.destination, payloadDigest: record.payloadDigest })
}
