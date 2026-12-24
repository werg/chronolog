/** What a program's descriptor holds of content, field by field. Apart from the program's own code, for whoever only keeps or copies content. */
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { parseCasRef } from '@chronolog/records'
import type { WasiProcV3Descriptor } from './wasi-proc-v3.js'

export const WASI_PROC_V3_DESCRIPTOR_FORMAT = 'chronolog-wasi-process-descriptor/v4' as const

/**
 * The fields of a descriptor, and how each holds content: `linked` is stored and copied with the
 * descriptor, `named` is not (`WasiProcV3Descriptor.image`), null is none.
 */
export const DESCRIPTOR_CONTENT = {
  format: null, profile: null, program: 'linked', packages: 'linked', image: 'named',
  queriesLog: null, processes: null, maxMemoryBytes: null, maxFuel: null,
} as const satisfies Readonly<Record<keyof WasiProcV3Descriptor, 'linked' | 'named' | null>>

/** Canonical JSON has its keys in order, and this is the first. */
const BEGINS = utf8(`{"format":"${WASI_PROC_V3_DESCRIPTOR_FORMAT}"`)
const MAX_DESCRIPTOR_BYTES = 65_536
const REF = /^cas:sha256-[0-9a-f]{64}$/u

/** The hashes of content that a node only names, without linking it: whoever keeps the node keeps that too. None where it is no program's descriptor. */
export function contentNamedIn(bytes: Uint8Array): readonly string[] {
  if (bytes.length < BEGINS.length || bytes.length > MAX_DESCRIPTOR_BYTES || !BEGINS.every((byte, i) => bytes[i] === byte)) return []
  let fields: Readonly<Record<string, unknown>>
  try { fields = JSON.parse(decodeUtf8(bytes)) as typeof fields } catch { return [] }
  const named = Object.entries(DESCRIPTOR_CONTENT).flatMap(([field, holds]) => (holds === 'named' ? [fields[field]] : []))
  return named.flatMap(ref => (typeof ref === 'string' && REF.test(ref) ? [parseCasRef(ref)] : []))
}
