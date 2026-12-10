import { equalBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'

export const CONTINUATION_DESCRIPTOR_FORMAT = 'chronolog-continuation-descriptor/v1'
export const CONTINUATION_PROFILE = 'wasm-continuation-v1'

/** One public, bounded program. Its implementation must be independently installed on this device. */
export interface ContinuationDescriptor {
  readonly format: typeof CONTINUATION_DESCRIPTOR_FORMAT
  readonly profile: typeof CONTINUATION_PROFILE
  readonly program: string
  readonly maxMemoryBytes: number
  readonly maxFuel: number
}

/**
 * Trusted local code implementing one pinned program. The adapter must authenticate seed
 * authority, validate the complete state and enforce the descriptor's limits before running.
 * It receives only a canonical continuation request, including its exact work and time cut.
 */
export type ContinuationRunner = (
  cas: ContentAddressedStore, descriptor: ContinuationDescriptor, inputs: JsonValue,
) => Promise<JsonValue>
export type ContinuationRunners = Readonly<Record<string, ContinuationRunner>>

const REF = /^cas:sha256-[0-9a-f]{64}$/u
const FIELDS = ['format', 'profile', 'program', 'maxMemoryBytes', 'maxFuel']

export function validateContinuationDescriptor(value: unknown): ContinuationDescriptor {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('CONTINUATION_DESCRIPTOR_INVALID')
  const fields = Object.getOwnPropertyDescriptors(value)
  if (Reflect.ownKeys(fields).length !== FIELDS.length || FIELDS.some(key =>
    !Object.hasOwn(fields, key) || !Object.hasOwn(fields[key]!, 'value') || !fields[key]!.enumerable)) {
    throw new Error('CONTINUATION_DESCRIPTOR_INVALID')
  }
  const { format, profile, program, maxMemoryBytes, maxFuel } = value as Record<string, unknown>
  if (format !== CONTINUATION_DESCRIPTOR_FORMAT || profile !== CONTINUATION_PROFILE ||
      typeof program !== 'string' || !REF.test(program)) throw new Error('CONTINUATION_DESCRIPTOR_INVALID')
  if (typeof maxMemoryBytes !== 'number' || !Number.isSafeInteger(maxMemoryBytes) || maxMemoryBytes < 65_536 ||
      typeof maxFuel !== 'number' || !Number.isSafeInteger(maxFuel) || maxFuel < 1) throw new Error('CONTINUATION_DESCRIPTOR_LIMITS_INVALID')
  return Object.freeze({ format, profile, program, maxMemoryBytes, maxFuel })
}

async function requireProgram(cas: ContentAddressedStore, descriptor: ContinuationDescriptor): Promise<string> {
  const hash = parseCasRef(descriptor.program)
  if (await cas.get(hash, 'public') === null) throw new MissingDependencyError(hash, 'cas')
  return hash
}

export async function putContinuationDescriptor(
  cas: ContentAddressedStore, value: ContinuationDescriptor, partition: CasPartition = 'public',
): Promise<string> {
  if (partition !== 'public') throw new Error('CONTINUATION_PUBLIC_SCOPE_REQUIRED')
  const descriptor = validateContinuationDescriptor(value)
  const program = await requireProgram(cas, descriptor)
  return casRef(await cas.put(utf8(canonicalJson(descriptor as unknown as JsonValue)), [program], 'public'))
}

export async function readContinuationDescriptor(
  cas: ContentAddressedStore, ref: string, partition: CasPartition = 'public',
): Promise<ContinuationDescriptor> {
  if (partition !== 'public') throw new Error('CONTINUATION_PUBLIC_SCOPE_REQUIRED')
  if (!REF.test(ref)) throw new Error('CONTINUATION_DESCRIPTOR_REF_INVALID')
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, 'public')
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  if (node.bytes.length > 512 || node.links.length !== 1) throw new Error('CONTINUATION_DESCRIPTOR_ENCODING_INVALID')
  const descriptor = validateContinuationDescriptor(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)))
  if (node.links[0] !== parseCasRef(descriptor.program) ||
      !equalBytes(node.bytes, utf8(canonicalJson(descriptor as unknown as JsonValue)))) throw new Error('CONTINUATION_DESCRIPTOR_ENCODING_INVALID')
  await requireProgram(cas, descriptor)
  return descriptor
}
