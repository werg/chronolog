import { utf8 } from '@chronolog/canonical'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { MACHINE_BUILTIN_ID } from './machine-name.js'
import { QUICKJS_INTERPRETER_REF } from './quickjs-interpreter-artifact.js'
import { MissingDependencyError } from './sandbox-errors.js'

/**
 * `riscv-linux-v1`: a machine command as a derivation.
 *
 * A descriptor (content in the CAS; its hash is the derivation's `fn`) pins everything the run is:
 * the emulator (a machine reactor module), the device host (a `chronolog-pkg/v1` package whose
 * `derive(inputs)` runs one command, granted `chronolog:machine`) with the import map it resolves
 * through (the standard modules it reads the drive with), the interpreter that runs it, the
 * `chronolog:machine` builtin it was written against, and the RAM and fuel ceilings. Every executor runs the same descriptor the same
 * way, so a run's output is a function of the descriptor and the inputs.
 */
export const MACHINE_DESCRIPTOR_FORMAT = 'chronolog-machine-descriptor/v1'
export const MACHINE_PROFILE = 'riscv-linux-v1'

export interface MachineDescriptor {
  readonly format: typeof MACHINE_DESCRIPTOR_FORMAT
  readonly profile: typeof MACHINE_PROFILE
  /** The emulator module (`cas:sha256-`). */
  readonly emulator: string
  /** The `chronolog:machine` builtin id the host was written against. */
  readonly builtin: string
  /**
   * The device host: its package (`cas:sha256-`), the import map it resolves through, and the interpreter that runs it
   * (docs/SOVEREIGN_DOMAINS.md §4). That one is named, not linked: a device built with it needs no copy, any other waits until the log has it.
   */
  readonly host: { readonly module: string; readonly imports: Readonly<Record<string, string>>; readonly interpreter: string }
  readonly maxRamBytes: number
  /** Fuel ceiling of one command (guest cycles are charged at `MACHINE_CYCLES_PER_FUEL`). */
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
  if (m === null) throw new Error(`MACHINE_DESCRIPTOR_${what}_INVALID`)
  return m[1]!
}

/** Check a descriptor's shape; throws `MACHINE_DESCRIPTOR_*` on anything else. */
export function validateMachineDescriptor(d: unknown): MachineDescriptor {
  const r = d as Record<string, unknown> | null
  if (r === null || typeof r !== 'object' || r['format'] !== MACHINE_DESCRIPTOR_FORMAT || r['profile'] !== MACHINE_PROFILE) {
    throw new Error('MACHINE_DESCRIPTOR_FORMAT_INVALID')
  }
  refHash(String(r['emulator']), 'EMULATOR')
  if (r['builtin'] !== MACHINE_BUILTIN_ID) throw new Error('MACHINE_DESCRIPTOR_BUILTIN_UNSUPPORTED')
  const host = r['host'] as Record<string, unknown> | null
  if (host === null || typeof host !== 'object') throw new Error('MACHINE_DESCRIPTOR_HOST_INVALID')
  refHash(String(host['module']), 'HOST')
  refHash(String(host['interpreter']), 'INTERPRETER')
  const imports = host['imports'] as Record<string, unknown> | null
  if (imports === null || typeof imports !== 'object') throw new Error('MACHINE_DESCRIPTOR_IMPORTS_INVALID')
  for (const v of Object.values(imports)) refHash(String(v), 'IMPORT')
  if (r['queriesLog'] !== undefined && r['queriesLog'] !== true) throw new Error('MACHINE_DESCRIPTOR_QUERIES_LOG_INVALID')
  for (const k of ['maxRamBytes', 'maxFuel'] as const) {
    const v = r[k]
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v <= 0) throw new Error(`MACHINE_DESCRIPTOR_${k.toUpperCase()}_INVALID`)
  }
  return r as unknown as MachineDescriptor
}

/** A descriptor to store: without an interpreter it names the one this device was built with. */
export type NewMachineDescriptor = Omit<MachineDescriptor, 'host'> & { readonly host: Omit<MachineDescriptor['host'], 'interpreter'> & { readonly interpreter?: string } }

/** Store a descriptor; its reference is the derivation's `fn`. */
export async function putMachineDescriptor(cas: ContentAddressedStore, made: NewMachineDescriptor, partition: CasPartition = 'public'): Promise<string> {
  const d = validateMachineDescriptor({ ...made, host: { interpreter: QUICKJS_INTERPRETER_REF, ...made.host } })
  const links = [d.emulator, d.host.module, ...Object.values(d.host.imports)].map(r => refHash(r, 'LINK'))
  return `cas:sha256-${await cas.put(utf8(canonicalJson(d as unknown as JsonValue)), [...new Set(links)], partition)}`
}

export async function readMachineDescriptor(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any' = 'any'): Promise<MachineDescriptor> {
  const node = await cas.get(refHash(ref, 'REF'), partition)
  if (node === null) throw new MissingDependencyError(refHash(ref, 'REF'), 'cas')
  return validateMachineDescriptor(JSON.parse(new TextDecoder().decode(node.bytes)))
}
