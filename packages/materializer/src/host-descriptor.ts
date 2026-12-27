import { utf8 } from '@chronolog/canonical'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { QUICKJS_INTERPRETER_REF } from './quickjs-interpreter-artifact.js'
import { MissingDependencyError } from './sandbox-errors.js'

/**
 * `esm-quickjs`: a JavaScript program as a derivation.
 *
 * A descriptor (content in the CAS; its hash is the derivation's `fn`) pins everything the run is:
 * the host (a `chronolog-pkg/v1` package whose `derive(inputs)` computes the output) with the import
 * map it resolves through (the standard modules it reads the drive with), the interpreter that runs
 * it, and the fuel ceiling. Every executor runs the same descriptor the same way, so a run's output
 * is a function of the descriptor and the inputs.
 */
export const HOST_DESCRIPTOR_FORMAT = 'chronolog-host-descriptor/v1'
export const HOST_PROFILE = 'esm-quickjs'
/** The interpreter's memory ceiling for a host's run. */
export const HOST_MAX_MEMORY_BYTES = 256 * 1024 * 1024

export interface HostDescriptor {
  readonly format: typeof HOST_DESCRIPTOR_FORMAT
  readonly profile: typeof HOST_PROFILE
  /**
   * The host: its package (`cas:sha256-`), the import map it resolves through, and the interpreter that runs it
   * (docs/SOVEREIGN_DOMAINS.md §4). That one is named, not linked: a device built with it needs no copy, any other waits until the log has it.
   */
  readonly host: { readonly module: string; readonly imports: Readonly<Record<string, string>>; readonly interpreter: string }
  /** Fuel ceiling of one run. */
  readonly maxFuel: number
  /**
   * The host queries the log (`ctx.query`) as the asking reducer sees it. Its runs then depend on
   * what those queries answered, which its `valid` query checks against a reducer's view, and an
   * answer is used only in a view it was checked in. Absent: its host sees no topics.
   */
  readonly queriesLog?: true
}

const CAS_REF = /^cas:sha256-([0-9a-f]{64})$/u

function refHash(ref: string, what: string): string {
  const m = CAS_REF.exec(ref)
  if (m === null) throw new Error(`HOST_DESCRIPTOR_${what}_INVALID`)
  return m[1]!
}

/** Check a descriptor's shape; throws `HOST_DESCRIPTOR_*` on anything else. */
export function validateHostDescriptor(d: unknown): HostDescriptor {
  const r = d as Record<string, unknown> | null
  if (r === null || typeof r !== 'object' || r['format'] !== HOST_DESCRIPTOR_FORMAT || r['profile'] !== HOST_PROFILE) {
    throw new Error('HOST_DESCRIPTOR_FORMAT_INVALID')
  }
  const host = r['host'] as Record<string, unknown> | null
  if (host === null || typeof host !== 'object') throw new Error('HOST_DESCRIPTOR_HOST_INVALID')
  refHash(String(host['module']), 'HOST')
  refHash(String(host['interpreter']), 'INTERPRETER')
  const imports = host['imports'] as Record<string, unknown> | null
  if (imports === null || typeof imports !== 'object') throw new Error('HOST_DESCRIPTOR_IMPORTS_INVALID')
  for (const v of Object.values(imports)) refHash(String(v), 'IMPORT')
  if (r['queriesLog'] !== undefined && r['queriesLog'] !== true) throw new Error('HOST_DESCRIPTOR_QUERIES_LOG_INVALID')
  const fuel = r['maxFuel']
  if (typeof fuel !== 'number' || !Number.isSafeInteger(fuel) || fuel <= 0) throw new Error('HOST_DESCRIPTOR_MAXFUEL_INVALID')
  return r as unknown as HostDescriptor
}

/** A descriptor to store: without an interpreter it names the one this device was built with. */
export type NewHostDescriptor = Omit<HostDescriptor, 'host'> & { readonly host: Omit<HostDescriptor['host'], 'interpreter'> & { readonly interpreter?: string } }

/** Store a descriptor; its reference is the derivation's `fn`. */
export async function putHostDescriptor(cas: ContentAddressedStore, made: NewHostDescriptor, partition: CasPartition = 'public'): Promise<string> {
  const d = validateHostDescriptor({ ...made, host: { interpreter: QUICKJS_INTERPRETER_REF, ...made.host } })
  const links = [d.host.module, ...Object.values(d.host.imports)].map(r => refHash(r, 'LINK'))
  return `cas:sha256-${await cas.put(utf8(canonicalJson(d as unknown as JsonValue)), [...new Set(links)], partition)}`
}

export async function readHostDescriptor(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any' = 'any'): Promise<HostDescriptor> {
  const node = await cas.get(refHash(ref, 'REF'), partition)
  if (node === null) throw new MissingDependencyError(refHash(ref, 'REF'), 'cas')
  return validateHostDescriptor(JSON.parse(new TextDecoder().decode(node.bytes)))
}
