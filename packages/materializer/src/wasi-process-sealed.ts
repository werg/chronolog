import { base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, hexToBytes, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { WASI_PROC_V3_PROFILE, type WasiProcV3Reads } from './wasi-proc-v3.js'
import {
  domainHash, domainHashBytes, executablesDoc, HEX64, isRecord, jsCompare, limitsDoc, outcomeOf, readsJson, stableJson, wasiProcessEnvList,
  WASI_PROCESS_IO_PROFILE, type WasiProcessInvocation,
} from './wasi-process-statement.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { WASM_RULES_VERSION } from './wasm-rules.js'

/**
 * Sealed statements: what a proof of a run with a salt commits (docs/WASI_PROCESS_PROOFS.md, "Sealed runs").
 *
 * The journal has a commitment for each field of the run and shows none of them: not the program, not how the run ended, not what
 * it took. Each commitment has a key of its own, made from the salt, so whoever has the salt opens the fields they choose, and the
 * others stay hidden. `purpose` is in the open. It says what the proof is for, and a checker expects one of its own.
 *
 * `reference` is in the open too: the image of the reference guest, by which the run took other proofs as true, if it checked any
 * (`chronolog_proc.zk_verify`). A guest doesn't know its own image, so its journal says which one it was told, and the receipt
 * checker takes only a journal that names the image that it has itself.
 */
export const WASI_PROCESS_SEALED_FORMAT = 'chronolog-wasi-process-sealed/v1' as const

/** The fields of a sealed run, in the journal's order. */
export const WASI_PROCESS_SEALED_FIELDS = [
  'args', 'context', 'effects', 'environment', 'fuel', 'input', 'limits', 'module', 'outcome', 'programs', 'reads', 'stderr', 'stdout',
] as const
export type WasiProcessSealedField = typeof WASI_PROCESS_SEALED_FIELDS[number]

export interface WasiProcessSealedStatement {
  readonly format: typeof WASI_PROCESS_SEALED_FORMAT
  /** 32 bytes of hex: the reference image that the run goes by where it checks other proofs. */
  readonly reference: string
  readonly profile: typeof WASI_PROC_V3_PROFILE
  readonly io: typeof WASI_PROCESS_IO_PROFILE
  readonly rules: typeof WASM_RULES_VERSION
  /** 32 bytes of hex: a digest of what the proof is for. */
  readonly purpose: string
  readonly sealed: Readonly<Record<WasiProcessSealedField, string>>
}

/** One field shown: the key of its commitment, and its value. */
export interface WasiProcessOpening {
  readonly field: WasiProcessSealedField
  readonly key: string
  readonly valueBase64: string
}

const sealKey = (salt: Uint8Array, field: WasiProcessSealedField): Uint8Array => domainHashBytes('chronolog-wasi-seal-key/v1', salt, utf8(field))
const seal = (key: Uint8Array, value: Uint8Array): string => domainHash('chronolog-wasi-seal/v1', key, value)

/** The value of every field of a run: `input`, `stdout` and `stderr` as they are, the others as stable JSON. */
export function wasiProcessSealedValues(run: {
  readonly module: string
  readonly invocation: WasiProcessInvocation
  readonly reads: WasiProcV3Reads
  readonly output: JsonValue
  readonly fuelUsed: number
}): Readonly<Record<WasiProcessSealedField, Uint8Array>> {
  const { invocation: inv } = run, { outcome, exitCode } = outcomeOf(run.output)
  // A run that did not exit has no streams and no effects.
  const out = outcome === 'exit' && isRecord(run.output) ? run.output as Record<string, JsonValue> : {}
  const programLimits = limitsDoc(inv.programLimits)
  const json = (value: JsonValue): Uint8Array => utf8(stableJson(value))
  const stream = (value: JsonValue | undefined): Uint8Array => utf8(typeof value === 'string' ? value : '')
  return {
    args: json([...inv.args]),
    context: json({
      intentId: inv.intentId, packageInodes: inv.packageInodes, ...(inv.processes === undefined ? {} : { processes: inv.processes }),
      queriesLog: inv.queriesLog, timeMs: inv.timeMs, writes: [...new Set(inv.writes)].sort(jsCompare),
    }),
    effects: json({ commands: out.commands ?? [], ...(typeof out.cwd === 'string' ? { cwd: out.cwd } : {}), writes: out.writes ?? {} }),
    environment: json({ cwd: inv.cwd, env: wasiProcessEnvList(inv) }),
    fuel: json({ used: run.fuelUsed }),
    input: inv.stdin,
    limits: json({ maxFuel: inv.maxFuel, maxMemoryBytes: inv.maxMemoryBytes }),
    module: json(run.module),
    outcome: json({ exitCode, outcome, ...(typeof out.signal === 'number' ? { signal: out.signal } : {}) }),
    programs: json({ executables: executablesDoc(inv), packages: { ...inv.packages }, ...(programLimits === undefined ? {} : { programLimits: { ...programLimits } }) }),
    reads: json(readsJson(run.reads)),
    stderr: stream(out.stderr),
    stdout: stream(out.stdout),
  }
}

function sealedJournalText(reference: string, purpose: string, sealed: Readonly<Record<WasiProcessSealedField, string>>): string {
  return `{"format":"${WASI_PROCESS_SEALED_FORMAT}","reference":"${reference}","profile":"${WASI_PROC_V3_PROFILE}","io":"${WASI_PROCESS_IO_PROFILE}","rules":"${WASM_RULES_VERSION}",` +
    `"purpose":"${purpose}","sealed":{${WASI_PROCESS_SEALED_FIELDS.map(f => `"${f}":"${sealed[f]}"`).join(',')}}}`
}

/** The exact journal a guest commits for a run with this salt. */
export function wasiProcessSealedJournal(
  salt: Uint8Array, purpose: Uint8Array, values: Readonly<Record<WasiProcessSealedField, Uint8Array>>, reference: Uint8Array = hexToBytes(WASI_PROCESS_REFERENCE_IMAGE_ID),
): string {
  if (salt.length !== 32 || salt.every(b => b === 0)) throw new Error('WASI_PROCESS_SALT_INVALID')
  if (purpose.length !== 32) throw new Error('WASI_PROCESS_PURPOSE_INVALID')
  if (reference.length !== 32) throw new Error('WASI_PROCESS_REFERENCE_INVALID')
  const sealed = Object.fromEntries(WASI_PROCESS_SEALED_FIELDS.map(f => [f, seal(sealKey(salt, f), values[f])])) as Record<WasiProcessSealedField, string>
  return sealedJournalText(bytesToHex(reference), bytesToHex(purpose), sealed)
}

/** Parse a sealed journal; any other text of the same content is refused. */
export function parseWasiProcessSealedJournal(bytes: Uint8Array | string): WasiProcessSealedStatement {
  const text = typeof bytes === 'string' ? bytes : decodeUtf8(bytes)
  let raw: unknown
  try { raw = JSON.parse(text) } catch { throw new Error('WASI_PROCESS_JOURNAL_INVALID') }
  if (!isRecord(raw) || raw.format !== WASI_PROCESS_SEALED_FORMAT || typeof raw.reference !== 'string' || !HEX64.test(raw.reference) || typeof raw.purpose !== 'string' || !HEX64.test(raw.purpose) || !isRecord(raw.sealed)) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  const sealed = raw.sealed as Record<WasiProcessSealedField, string>
  if (!WASI_PROCESS_SEALED_FIELDS.every(f => typeof sealed[f] === 'string' && HEX64.test(sealed[f]))) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  if (sealedJournalText(raw.reference, raw.purpose, sealed) !== text) throw new Error('WASI_PROCESS_JOURNAL_NOT_CANONICAL')
  return raw as unknown as WasiProcessSealedStatement
}

/** Open some fields of a sealed run. An opening shows its field's whole value, and nothing of another field. */
export function openWasiProcessFields(
  salt: Uint8Array, values: Readonly<Record<WasiProcessSealedField, Uint8Array>>, fields: readonly WasiProcessSealedField[],
): WasiProcessOpening[] {
  return [...new Set(fields)].map(field => ({ field, key: bytesToHex(sealKey(salt, field)), valueBase64: bytesToBase64(values[field]) }))
}

/** The values that openings show of a sealed statement. Throws when one of them is not what the statement commits. */
export function readWasiProcessOpenings(statement: WasiProcessSealedStatement, openings: readonly WasiProcessOpening[]): Partial<Record<WasiProcessSealedField, Uint8Array>> {
  const shown: Partial<Record<WasiProcessSealedField, Uint8Array>> = {}
  for (const o of openings) {
    if (!WASI_PROCESS_SEALED_FIELDS.includes(o.field) || shown[o.field] !== undefined || typeof o.key !== 'string' || !HEX64.test(o.key) || typeof o.valueBase64 !== 'string') {
      throw new Error('WASI_PROCESS_OPENING_INVALID')
    }
    const value = base64ToBytes(o.valueBase64)
    if (seal(hexToBytes(o.key), value) !== statement.sealed[o.field]) throw new Error('WASI_PROCESS_OPENING_MISMATCH')
    shown[o.field] = value
  }
  return shown
}
