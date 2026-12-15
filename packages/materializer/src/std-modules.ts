import { utf8 } from '@chronolog/canonical'
import {
  computeCasHash,
  putPackageDag,
  type ChronologBuiltinName,
  type ContentAddressedStore,
} from '@chronolog/records'
import { STANDARD_PROGRAM_BUILTINS, STANDARD_PROGRAM_SOURCES, STANDARD_PROGRAM_SUPERSEDED } from './std-programs.generated.js'

/** Every standard `chronolog/*` program source (compiled from `std/programs`, see its manifest). */
export const STANDARD_MODULE_SOURCES: Readonly<Record<string, string>> = STANDARD_PROGRAM_SOURCES

/** The exact builtins each standard program may import. */
export const STANDARD_MODULE_BUILTINS: Readonly<Record<string, readonly ChronologBuiltinName[]>> = STANDARD_PROGRAM_BUILTINS

/**
 * Each standard program's former refs, oldest first (`std/programs/history.json`, which only
 * grows): a binding that imports one runs a program this build replaced.
 */
export const STANDARD_MODULE_SUPERSEDED: Readonly<Record<string, readonly string[]>> = STANDARD_PROGRAM_SUPERSEDED

/**
 * Whether `ref` is a standard program `specifier` shipped under before this build's: a page may move
 * a binding at it to this build's ref. A ref this build does not know (a newer build's, or any
 * other program) is not: an older build never moves a page back.
 */
export function supersededStandardModule(specifier: string, ref: string): boolean {
  return STANDARD_PROGRAM_SUPERSEDED[specifier]?.includes(ref) === true && STANDARD_MODULE_IMPORTS[specifier] !== ref
}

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

/** Seed all standard audited ES modules into CAS (public partition) and return their pinned import map entries. */
export async function seedStandardModules(cas: ContentAddressedStore): Promise<Record<string, string>> {
  // Persist the public leaves together. Even a warm seed must check
  // the retention revision, but it need only do that once for the set.
  await cas.putManyVerified(Object.entries(STANDARD_MODULE_SOURCES).map(([name, source]) => ({
    hash: STANDARD_MODULE_IMPORTS[name]!.slice('cas:sha256-'.length),
    bytes: utf8(source),
    partition: 'public',
  })))
  return { ...STANDARD_MODULE_IMPORTS }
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
