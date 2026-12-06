import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { assertInterpretationRef, interpretationCommitment } from '@chronolog/protocol'

export type ProtocolEngineProfile = 'raft-cft' | 'tendermint-bft'
export const PROTOCOL_ENGINE_WIRE = 'chronolog-consensus-step/v1'
export const PROTOCOL_ENGINE_MAX_BYTES = 16 * 1024 * 1024
export const PROTOCOL_ENGINE_CORES = Object.freeze({ 'raft-cft': 'raft-rs@0.7.0', 'tendermint-bft': 'malachite-driver@0.5.0' })

/** Every permitted artifact is pinned by the on-log driver's configuration. */
export interface ProtocolEngineManifest {
  readonly format: 'chronolog-protocol-engine/v1'
  readonly profile: ProtocolEngineProfile
  readonly core: string
  readonly wire: typeof PROTOCOL_ENGINE_WIRE
  readonly artifacts: Readonly<Record<string, string>>
}
export interface ProtocolEngineArtifact { readonly target: string; readonly sha256: string }
export type ProtocolEffectKind = 'persist' | 'authenticate' | 'validate' | 'validateCheckpoint' | 'acceptCheckpoint'
export type ProtocolCompletionKind = 'persisted' | 'authenticated' | 'validated' | 'validatedCheckpoint' | 'acceptedCheckpoint'
export type ProtocolStepInput =
  | { readonly id: number; readonly method: string; readonly params: unknown }
  | ({ readonly id: number; readonly effect: number } & Partial<Readonly<Record<ProtocolCompletionKind, unknown>>>)
export type ProtocolStepOutput =
  | { readonly id: number; readonly result: unknown }
  | { readonly id: number; readonly error: string }
  | ({ readonly id: number; readonly effect: number } & Partial<Readonly<Record<ProtocolEffectKind, unknown>>>)

/** One local protocol identity. A failed durability acknowledgement requires a fresh instance. */
export interface ProtocolStepEngine {
  step(input: ProtocolStepInput): Promise<ProtocolStepOutput>
  close(): void
}
export interface ProtocolEngineFactory {
  readonly manifest: ProtocolEngineManifest
  readonly artifact: ProtocolEngineArtifact
  readonly id: string
  open(): Promise<ProtocolStepEngine>
}
export const PROTOCOL_EFFECT_COMPLETION = Object.freeze({ persist: 'persisted', authenticate: 'authenticated', validate: 'validated',
  validateCheckpoint: 'validatedCheckpoint', acceptCheckpoint: 'acceptedCheckpoint' } as const)

export function immutableProtocolEngineManifest(value: ProtocolEngineManifest): ProtocolEngineManifest {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 5 ||
      value.format !== 'chronolog-protocol-engine/v1' || !Object.hasOwn(PROTOCOL_ENGINE_CORES, value.profile) ||
      value.core !== PROTOCOL_ENGINE_CORES[value.profile] || value.wire !== PROTOCOL_ENGINE_WIRE ||
      value.artifacts === null || typeof value.artifacts !== 'object' || Array.isArray(value.artifacts)) throw new Error('PROTOCOL_ENGINE_MANIFEST_INVALID')
  const entries = Object.entries(value.artifacts).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
  if (entries.length < 1 || entries.length > 32) throw new Error('PROTOCOL_ENGINE_MANIFEST_INVALID')
  for (const [target, digest] of entries) {
    if (!/^[a-z0-9][a-z0-9-]{0,95}$/u.test(target)) throw new Error('PROTOCOL_ENGINE_TARGET_INVALID')
    assertInterpretationRef(digest)
  }
  return Object.freeze({ format: value.format, profile: value.profile, core: value.core, wire: value.wire,
    artifacts: Object.freeze(Object.fromEntries(entries)) })
}
export function protocolEngineId(value: ProtocolEngineManifest): string {
  return interpretationCommitment('protocol-engine', immutableProtocolEngineManifest(value))
}
export function qualifyProtocolEngineArtifact(manifest: ProtocolEngineManifest, target: string, bytes: Uint8Array): ProtocolEngineArtifact {
  const pinned = immutableProtocolEngineManifest(manifest)
  if (bytes.length < 1 || bytes.length > 128 * 1024 * 1024) throw new Error('PROTOCOL_ENGINE_ARTIFACT_CAPACITY')
  const sha256 = bytesToHex(sha256Sync(bytes))
  if (pinned.artifacts[target] !== sha256) throw new Error('PROTOCOL_ENGINE_ARTIFACT_MISMATCH')
  return Object.freeze({ target, sha256 })
}
export function singleProtocolEngineManifest(profile: ProtocolEngineProfile, target: string, sha256: string): ProtocolEngineManifest {
  return immutableProtocolEngineManifest({ format: 'chronolog-protocol-engine/v1', profile, core: PROTOCOL_ENGINE_CORES[profile],
    wire: PROTOCOL_ENGINE_WIRE, artifacts: { [target]: sha256 } })
}
export function encodeProtocolStep(input: ProtocolStepInput): Uint8Array {
  const bytes = new TextEncoder().encode(JSON.stringify(input))
  if (bytes.length < 1 || bytes.length > PROTOCOL_ENGINE_MAX_BYTES) throw new Error('PROTOCOL_ENGINE_WIRE_LIMIT')
  return bytes
}
export function decodeProtocolStep(bytes: Uint8Array): ProtocolStepOutput {
  if (bytes.length < 1 || bytes.length > PROTOCOL_ENGINE_MAX_BYTES) throw new Error('PROTOCOL_ENGINE_WIRE_LIMIT')
  const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('PROTOCOL_ENGINE_RESPONSE_FORMAT')
  const record = value as Record<string, unknown>, keys = Object.keys(record)
  if (!Number.isSafeInteger(record.id) || (record.id as number) < 1) throw new Error('PROTOCOL_ENGINE_RESPONSE_CONTEXT')
  if (keys.length === 2 && (Object.hasOwn(record, 'result') || typeof record.error === 'string')) return record as ProtocolStepOutput
  if (keys.length === 3 && Number.isSafeInteger(record.effect) && (record.effect as number) >= 1 &&
      Object.keys(PROTOCOL_EFFECT_COMPLETION).some(key => Object.hasOwn(record, key))) return record as ProtocolStepOutput
  throw new Error('PROTOCOL_ENGINE_RESPONSE_FORMAT')
}
