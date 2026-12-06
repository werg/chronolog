import { PROTOCOL_ENGINE_MAX_BYTES } from './protocol-engine.js'

const encoder = new TextEncoder()

/** Wire codec for the production Rust core's append/truncate journal effects. */
export interface ProtocolDurableDelta {
  readonly format: 'chronolog-consensus-delta/v1'
  readonly fields: Readonly<Record<string, { readonly kind: 'set'; readonly value: unknown } | { readonly kind: 'splice'; readonly from: number; readonly remove: number; readonly values: readonly unknown[] }>>
}
export interface ProtocolPersistenceEffect {
  readonly format: 'chronolog-consensus-persistence/v2'
  readonly expectedRevision: number
  readonly revision: number
  readonly delta: ProtocolDurableDelta
}
export function applyProtocolDelta(previous: Readonly<Record<string, unknown>>, raw: unknown): Record<string, unknown> {
  const delta = raw as ProtocolDurableDelta
  if (delta === null || typeof delta !== 'object' || Object.keys(delta).length !== 2 || delta.format !== 'chronolog-consensus-delta/v1' ||
      delta.fields === null || typeof delta.fields !== 'object' || Array.isArray(delta.fields)) throw new Error('PROTOCOL_DELTA_FORMAT')
  const next = { ...previous }
  for (const [field, change] of Object.entries(delta.fields)) {
    if (!Object.hasOwn(previous, field) || change === null || typeof change !== 'object') throw new Error('PROTOCOL_DELTA_FIELD')
    if (change.kind === 'set' && Object.keys(change).length === 2 && Object.hasOwn(change, 'value')) next[field] = structuredClone(change.value)
    else if (change.kind === 'splice' && Object.keys(change).length === 4 && Array.isArray(change.values)) {
      const old = previous[field]
      if (!Array.isArray(old) || !Number.isSafeInteger(change.from) || change.from < 0 || change.from > old.length || !Number.isSafeInteger(change.remove) || change.remove < 0 || change.remove > old.length - change.from) throw new Error('PROTOCOL_DELTA_SPLICE')
      next[field] = [...old.slice(0, change.from) as unknown[], ...structuredClone(change.values as readonly unknown[]), ...old.slice(change.from + change.remove) as unknown[]]
    } else throw new Error('PROTOCOL_DELTA_CHANGE')
  }
  if (encoder.encode(JSON.stringify(next)).length > PROTOCOL_ENGINE_MAX_BYTES) throw new Error('PROTOCOL_DURABLE_CAPACITY')
  return next
}
export function applyProtocolPersistence(previous: Readonly<Record<string, unknown>>, raw: unknown): { readonly effect: ProtocolPersistenceEffect; readonly next: Record<string, unknown> } {
  const effect = raw as ProtocolPersistenceEffect
  if (effect === null || typeof effect !== 'object' || Object.keys(effect).length !== 4 || effect.format !== 'chronolog-consensus-persistence/v2' ||
      effect.expectedRevision !== previous.revision || !Number.isSafeInteger(effect.revision) || effect.revision <= effect.expectedRevision) throw new Error('PROTOCOL_PERSISTENCE_CONTEXT')
  const next = applyProtocolDelta(previous, effect.delta)
  if (next.revision !== effect.revision) throw new Error('PROTOCOL_PERSISTENCE_REVISION')
  return { effect, next }
}
