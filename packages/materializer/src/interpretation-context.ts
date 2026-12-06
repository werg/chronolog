import type { JsonValue } from '@chronolog/protocol'

export const PRIVATE_INTERPRETATION_PROFILE = 'chronolog-scoped-interpretation/v1'
export const SCOPED_INTERPRETATION_CONTEXT = 'chronolog-scoped-interpretation-context/v1'
interface ScopedContext { readonly format: typeof SCOPED_INTERPRETATION_CONTEXT; readonly domains: Readonly<Record<string, JsonValue>> }

/** Called only for explicitly selected private custom interpretation. */
export function scopedInterpretationContext(context: JsonValue, partition: string): JsonValue {
  if (context !== null && typeof context === 'object' && !Array.isArray(context) && (context as Readonly<Record<string, JsonValue>>).format === SCOPED_INTERPRETATION_CONTEXT) {
    const domains = (context as unknown as ScopedContext).domains
    if (domains === null || typeof domains !== 'object' || Array.isArray(domains)) throw new Error('INTERPRETATION_SCOPE_CONTEXT_INVALID')
    return domains[partition] ?? {}
  }
  // Before the first interpretation, only the explicitly public initial dependency view exists.
  return partition === 'public' ? context : {}
}

