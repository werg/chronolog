import { equalBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import type { WasiProcessResultNode } from './wasi-process-runner.js'

/** A grant to execute one pinned bounded WASI command from `chronolog:derive`. */
export const WASI_PROCESS_DESCRIPTOR_FORMAT = 'chronolog-wasi-process-descriptor/v1'
export const WASI_PROCESS_PROFILE = 'wasi-proc-v1'

export interface WasiProcessDescriptor {
  readonly format: typeof WASI_PROCESS_DESCRIPTOR_FORMAT
  readonly profile: typeof WASI_PROCESS_PROFILE
  /** Raw Wasm leaf or canonical blob DAG; no host paths, packages, jets or ambient inputs. */
  readonly program: string
  readonly maxMemoryBytes: number
  readonly maxFuel: number
}

/** The result's original standard derivation can also be replayed outside the reducer. */
export interface WasiProcessDerivationOutput extends WasiProcessResultNode {
  readonly derivationRef: string
  readonly resultRef: string
}

const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
const DESCRIPTOR_KEYS = ['format', 'profile', 'program', 'maxMemoryBytes', 'maxFuel']
const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

export function validateWasiProcessDescriptor(value: unknown): WasiProcessDescriptor {
  if (!isRecord(value) || Object.keys(value).length !== DESCRIPTOR_KEYS.length ||
      Object.keys(value).some(k => !DESCRIPTOR_KEYS.includes(k)) ||
      value.format !== WASI_PROCESS_DESCRIPTOR_FORMAT || value.profile !== WASI_PROCESS_PROFILE) {
    throw new Error('WASI_PROCESS_DESCRIPTOR_INVALID')
  }
  if (typeof value.program !== 'string' || !CAS_REF.test(value.program)) throw new Error('WASI_PROCESS_DESCRIPTOR_PROGRAM_INVALID')
  if (!Number.isSafeInteger(value.maxMemoryBytes) || (value.maxMemoryBytes as number) < 65_536 ||
      !Number.isSafeInteger(value.maxFuel) || (value.maxFuel as number) < 1) throw new Error('WASI_PROCESS_DESCRIPTOR_LIMITS_INVALID')
  return {
    format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: value.program,
    maxMemoryBytes: value.maxMemoryBytes as number, maxFuel: value.maxFuel as number,
  }
}

export async function putWasiProcessDescriptor(
  cas: ContentAddressedStore, descriptor: WasiProcessDescriptor, partition: CasPartition = 'public',
): Promise<string> {
  const d = validateWasiProcessDescriptor(descriptor)
  return casRef(await cas.put(utf8(canonicalJson(d as unknown as JsonValue)), [parseCasRef(d.program)], partition))
}

/** A descriptor must retain the exact program it grants. Its bytes and graph are canonical. */
export async function readWasiProcessDescriptor(
  cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any' = 'public',
): Promise<WasiProcessDescriptor> {
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, partition)
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const d = validateWasiProcessDescriptor(JSON.parse(new TextDecoder().decode(node.bytes)))
  if (!equalBytes(node.bytes, utf8(canonicalJson(d as unknown as JsonValue))) ||
      node.links.length !== 1 || node.links[0] !== parseCasRef(d.program)) throw new Error('WASI_PROCESS_DESCRIPTOR_LINKS_INVALID')
  return d
}
