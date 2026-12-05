import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS } from '@chronolog/canonical'
import { assertProtocolCheckpoint, canonicalInterpretationBytes, cborToJson, INTERPRETATION_LIMITS, type ProtocolCheckpoint } from '@chronolog/protocol'
import type { ProtocolInterpretationFailure } from './protocol-interpretation-host.js'
import type { RevisionAdoptionResult } from './revision-adoption.js'

export const NATIVE_CHECKPOINT_BYTES = 1024 * 1024
export type NativeCheckpointValidation = { readonly kind: 'valid' } | ProtocolInterpretationFailure

/** Native control messages have a separate, explicit capacity from full application CAS graphs. */
export function encodeNativeCheckpoint(checkpoint: ProtocolCheckpoint): { readonly kind: 'encoded'; readonly bytes: readonly number[] } | { readonly kind: 'unsupported'; readonly reason: string } {
  assertProtocolCheckpoint(checkpoint)
  const bytes = canonicalInterpretationBytes(checkpoint)
  return bytes.length > NATIVE_CHECKPOINT_BYTES ? { kind: 'unsupported', reason: 'native-checkpoint-capacity' } : { kind: 'encoded', bytes: [...bytes] }
}
export function decodeNativeCheckpoint(input: unknown): ProtocolCheckpoint {
  if (!Array.isArray(input) || input.length > NATIVE_CHECKPOINT_BYTES || !input.every(value => Number.isInteger(value) && value >= 0 && value <= 255)) throw new Error('NATIVE_CHECKPOINT_ENCODING')
  const checkpoint = cborToJson(assertCanonicalCbor(Uint8Array.from(input as number[]), { ...DEFAULT_DECODE_LIMITS,
    maxBytes: NATIVE_CHECKPOINT_BYTES, maxTextBytes: NATIVE_CHECKPOINT_BYTES, maxBlobBytes: NATIVE_CHECKPOINT_BYTES }), INTERPRETATION_LIMITS) as unknown as ProtocolCheckpoint
  assertProtocolCheckpoint(checkpoint)
  return checkpoint
}
export function checkpointAcceptance(result: RevisionAdoptionResult | ProtocolInterpretationFailure): NativeCheckpointValidation {
  switch (result.kind) {
    case 'advanced': case 'known': return { kind: 'valid' }
    case 'unavailable': return { kind: 'missing', requirements: result.requirements }
    case 'missing-predecessor': return { kind: 'missing', requirements: ['revision/' + result.predecessor] }
    case 'stale': return { kind: 'unsupported', reason: 'checkpoint-adoption-raced' }
    case 'conflict': return { kind: 'invalid', reason: 'checkpoint-conflict' }
    default: return result
  }
}
