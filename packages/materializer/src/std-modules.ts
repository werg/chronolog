import { utf8 } from '@chronolog/canonical'
import {
  computeCasHash,
  parseCasRef,
  putPackageDag,
  type ChronologBuiltinName,
  type ContentAddressedStore,
} from '@chronolog/records'
import { STANDARD_PROGRAM_BUILTINS, STANDARD_PROGRAM_SOURCES } from './std-programs.generated.js'
import { standardProgramRelease } from './std-release.js'

export { releaseStandardProgram } from './std-release.js'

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

/**
 * How a program a topic is bound to under a standard specifier stands to this build's:
 * - `current`: the same program.
 * - `older`, `newer`: the same standard program with a lower or higher release. Only an `older` one
 *   may be moved to this build's, so a device never moves a log back.
 * - `differs`: the same release with other text (two unreleased builds). Left alone and reported.
 * - `foreign`: not that standard program: one of the log's own, a changed copy of a standard one, or a
 *   specifier this build does not ship.
 * - `unread`: its content could not be had now.
 */
export type StandardProgramStanding = 'current' | 'older' | 'newer' | 'differs' | 'foreign' | 'unread'

/** Where a bound program is read: an application session has this shape. */
export interface StandardProgramHost {
  readonly cas: { get(hash: string, partition: 'public'): Promise<{ readonly bytes: Uint8Array } | null> }
  readonly session?: { fetchContent(hashes: readonly string[]): Promise<unknown> }
}

/** Compare the program at `ref`, bound as standard program `specifier`, with this build's. */
export async function standardProgramStanding(host: StandardProgramHost, specifier: string, ref: string): Promise<StandardProgramStanding> {
  const own = STANDARD_PROGRAM_SOURCES[specifier]
  if (own === undefined) return 'foreign'
  if (STANDARD_MODULE_IMPORTS[specifier] === ref) return 'current'
  const hash = parseCasRef(ref)
  let node = await host.cas.get(hash, 'public')
  if (node === null && host.session !== undefined) {
    try { await host.session.fetchContent([hash]) } catch { return 'unread' }
    node = await host.cas.get(hash, 'public')
  }
  if (node === null) return 'unread'
  const bound = standardProgramRelease(specifier, node.bytes)
  if (bound === null) return 'foreign'
  const release = standardProgramRelease(specifier, utf8(own))!
  return bound < release ? 'older' : bound > release ? 'newer' : 'differs'
}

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
