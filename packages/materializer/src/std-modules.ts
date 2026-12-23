import { utf8 } from '@chronolog/canonical'
import {
  parseCasRef,
  putPackageDag,
  type CasPartition,
  type ChronologBuiltinName,
  type ContentAddressedStore,
} from '@chronolog/records'
import { STANDARD_PROGRAMS } from './std-programs.generated.js'
import { standardProgramRelease } from './std-release.js'

export { releaseStandardProgram } from './std-release.js'
export { STANDARD_PROGRAMS }

/** A standard `chronolog/*` program (`std/programs`, see its manifest). Its text loads on demand. */
export interface StandardProgram {
  readonly ref: string
  /** `null`: a pinned program, but no module other programs import. */
  readonly release: number | null
  /** The standard programs its text imports. */
  readonly imports: readonly string[]
  /** The exact builtins it may import. */
  readonly builtins: readonly ChronologBuiltinName[]
  readonly load: () => Promise<{ readonly default: string }>
}

/** Every standard module's ref under the name it is imported by, without loading any. */
export const STANDARD_MODULE_IMPORTS: Readonly<Record<string, string>> = Object.freeze(Object.fromEntries(
  Object.entries(STANDARD_PROGRAMS).filter(([, program]) => program.release !== null).map(([name, { ref }]) => [name, ref])))

/** Load the pinned text of one standard program. */
export async function standardProgramSource(name: string): Promise<string> {
  if (!Object.hasOwn(STANDARD_PROGRAMS, name)) throw new Error(`STANDARD_PROGRAM_UNKNOWN:${name}`)
  return (await STANDARD_PROGRAMS[name]!.load()).default
}

/** The standard modules a program's text names in quotes: all it imports, and at most a few more. */
export function standardModulesIn(source: string): string[] {
  return [...new Set([...source.matchAll(/['"`](chronolog\/[a-z0-9-]+)['"`]/gu)].map(match => match[1]!))]
    .filter(name => Object.hasOwn(STANDARD_MODULE_IMPORTS, name))
}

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
  if (!Object.hasOwn(STANDARD_MODULE_IMPORTS, specifier)) return 'foreign'
  const own = STANDARD_PROGRAMS[specifier]!
  if (own.ref === ref) return 'current'
  const hash = parseCasRef(ref)
  let node = await host.cas.get(hash, 'public')
  if (node === null && host.session !== undefined) {
    try { await host.session.fetchContent([hash]) } catch { return 'unread' }
    node = await host.cas.get(hash, 'public')
  }
  if (node === null) return 'unread'
  const bound = standardProgramRelease(specifier, node.bytes)
  if (bound === null) return 'foreign'
  return bound < own.release! ? 'older' : bound > own.release! ? 'newer' : 'differs'
}

/**
 * Put standard programs with all they import into a content store and return the import map that reaches
 * them. It loads only their texts; without `names` those of every standard module.
 */
export async function seedStandardModules(cas: ContentAddressedStore, names: Iterable<string> = Object.keys(STANDARD_MODULE_IMPORTS), partition: CasPartition = 'public'): Promise<Record<string, string>> {
  const wanted = new Set(names)
  // A set also visits what is added while it is walked
  for (const name of wanted) for (const imported of STANDARD_PROGRAMS[name]?.imports ?? []) wanted.add(imported)
  const sources = await Promise.all([...wanted].map(standardProgramSource))
  const imports = Object.fromEntries([...wanted].map(name => [name, STANDARD_PROGRAMS[name]!.ref]))
  // Persist the leaves together. Even a warm seed must check the retention revision, but it need only
  // do that once for the set.
  await cas.putManyVerified(Object.values(imports).map((ref, i) => ({ hash: parseCasRef(ref), bytes: utf8(sources[i]!), partition })))
  return imports
}

/** Seed all standard modules as capability-attenuated chronolog-pkg/v1 DAG packages in public CAS. */
export async function seedStandardPackages(cas: ContentAddressedStore): Promise<Record<string, string>> {
  const imports: Record<string, string> = {}
  for (const name of Object.keys(STANDARD_MODULE_IMPORTS)) {
    const pkg = await putPackageDag(cas, {
      name,
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.js': await standardProgramSource(name) },
      exports: { '.': 'index.js' },
      builtins: STANDARD_PROGRAMS[name]!.builtins,
    }, 'public')
    imports[name] = pkg.ref
  }
  return imports
}
