import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import {
  computeCasHash,
  putPackageDag,
  type ChronologBuiltinName,
  type ContentAddressedStore,
} from '@chronolog/records'
import { STANDARD_PROGRAM_BUILTINS, STANDARD_PROGRAM_SOURCES } from './std-programs.generated.js'

/** Every standard `chronolog/*` program source (compiled from `std/programs`, see its manifest). */
export const STANDARD_MODULE_SOURCES: Readonly<Record<string, string>> = STANDARD_PROGRAM_SOURCES

/** The exact builtins each standard program may import. */
export const STANDARD_MODULE_BUILTINS: Readonly<Record<string, readonly ChronologBuiltinName[]>> = STANDARD_PROGRAM_BUILTINS

/** The pinned source of one standard program. */
export function standardProgramSource(name: string): string {
  const source = STANDARD_PROGRAM_SOURCES[name]
  if (source === undefined) throw new Error(`STANDARD_PROGRAM_UNKNOWN:${name}`)
  return source
}

export const STANDARD_MODULE_IMPORTS: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(
    Object.entries(STANDARD_MODULE_SOURCES).map(([spec, src]) => [spec, `cas:sha256-${computeCasHash(utf8(src))}`]),
  ),
)

// Exact standard-module refs which resolve no imports through the ambient map.
const BUILTIN_ONLY_STD_REFS = new Set(
  Object.entries(STANDARD_MODULE_SOURCES)
    .filter(([, source]) => [...source.matchAll(/\bfrom\s+['"]([^'"]+)['"]|\bimport\s+['"]([^'"]+)['"]/gu)]
      .every(match => (match[1] ?? match[2]!).startsWith('chronolog:')))
    .map(([specifier]) => STANDARD_MODULE_IMPORTS[specifier]!),
)

/** Whether this exact shipped standard module is independent of the ambient import map. */
export function isBuiltinOnlyStandardModule(ref: string): boolean {
  return BUILTIN_ONLY_STD_REFS.has(ref)
}

const STANDARD_ADMISSION_REF = STANDARD_MODULE_IMPORTS['chronolog/admission']!
const STANDARD_ADMISSION_EXPORTS = new Set(['attestedAdmission', 'openAdmission', 'multisigAdmission'])

/**
 * True when `(moduleSpecifier, exportName)` resolves directly to the exact pinned standard
 * `chronolog/admission` module (`attestedAdmission`, `openAdmission`, or `multisigAdmission`)
 * without `closedImports` (which changes module resolution).
 */
export function isStandardAdmissionModule(
  imports: Readonly<Record<string, string>>,
  moduleSpecifier: string,
  exportName: string,
  closedImports?: boolean,
): boolean {
  if (closedImports === true || !STANDARD_ADMISSION_EXPORTS.has(exportName)) return false
  const resolved = moduleSpecifier.startsWith('cas:sha256-') ? moduleSpecifier : imports[moduleSpecifier]
  return resolved === STANDARD_ADMISSION_REF
}

/**
 * True when the standard `chronolog/admission` `can` query for `actor` against `state` (without an
 * attestation) cannot depend on its `atMs`: no record of `actor` carries `expiresAtMs`, in any shape
 * the module reads (`membersMap`: two-level, one-level bucketed or flat keyed map, or the array form
 * of older logs).
 * Conservative: any record naming `actor` with an expiry, wherever it sits, counts. The nested
 * query memo replaces `atMs` by its digit length only when this holds (`quickjs-sandbox.ts`).
 */
export function admissionActorIsTimeIndependent(state: JsonValue, actor: string): boolean {
  if (state === null || typeof state !== 'object' || Array.isArray(state)) return true
  const obj = state as Readonly<Record<string, JsonValue>>
  const expiring = (rec: JsonValue | undefined): boolean =>
    rec !== undefined && rec !== null && typeof rec === 'object' && !Array.isArray(rec) &&
    Object.hasOwn(rec, 'expiresAtMs') && (rec as Readonly<Record<string, JsonValue>>).expiresAtMs !== null
  for (const field of ['members', 'administrators'] as const) {
    const map = obj[field]
    if (map === undefined || map === null || typeof map !== 'object') continue
    if (Array.isArray(map)) {
      for (const rec of map as readonly JsonValue[]) {
        if (rec !== null && typeof rec === 'object' && !Array.isArray(rec) && (rec as Readonly<Record<string, JsonValue>>).publicKey === actor && expiring(rec)) return false
      }
      continue
    }
    const m = map as Readonly<Record<string, JsonValue>>
    if (Object.hasOwn(m, actor) && expiring(m[actor])) return false
    const bucket = actor.length >= 2 && Object.hasOwn(m, actor.slice(0, 2)) ? m[actor.slice(0, 2)] : undefined
    if (bucket !== undefined && bucket !== null && typeof bucket === 'object' && !Array.isArray(bucket) &&
        Object.hasOwn(bucket, actor) && expiring((bucket as Readonly<Record<string, JsonValue>>)[actor])) return false
    const node = actor.length >= 2 && Object.hasOwn(m, actor[0]!) ? m[actor[0]!] : undefined
    const leaf = node !== undefined && node !== null && typeof node === 'object' && !Array.isArray(node) && Object.hasOwn(node, actor[1]!)
      ? (node as Readonly<Record<string, JsonValue>>)[actor[1]!] : undefined
    if (leaf !== undefined && leaf !== null && typeof leaf === 'object' && !Array.isArray(leaf) &&
        Object.hasOwn(leaf, actor) && expiring((leaf as Readonly<Record<string, JsonValue>>)[actor])) return false
  }
  return true
}

/** Seed all standard audited ES modules into CAS (public partition) and return their pinned import map entries. */
export async function seedStandardModules(cas: ContentAddressedStore): Promise<Record<string, string>> {
  const imports: Record<string, string> = {}
  for (const [spec, src] of Object.entries(STANDARD_MODULE_SOURCES)) {
    const hash = await cas.put(utf8(src), [], 'public')
    imports[spec] = `cas:sha256-${hash}`
  }
  return imports
}

/** Seed all standard audited modules as capability-attenuated chronolog-pkg/v1 DAG packages in public CAS. */
export async function seedStandardPackages(cas: ContentAddressedStore): Promise<Record<string, string>> {
  const imports: Record<string, string> = {}
  for (const [spec, src] of Object.entries(STANDARD_MODULE_SOURCES)) {
    const pkg = await putPackageDag(cas, {
      name: spec,
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.js': src },
      exports: { '.': 'index.js' },
      builtins: STANDARD_MODULE_BUILTINS[spec] ?? [],
    }, 'public')
    imports[spec] = pkg.ref
  }
  return imports
}
