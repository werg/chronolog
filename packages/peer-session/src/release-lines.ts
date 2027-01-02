/**
 * Bindings that follow a release line (docs/SHOWN.md §3): at one place of another log's state stands which release is out. Whoever may write to a
 * topic puts in the released program for the one that runs there, and shows the row. Everything else about the binding stays as it was.
 */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { ShownValues } from './authority-sources.js'
import type { MigrationProgramSpec } from './binding-sync.js'
import type { BindRegister } from './authority-registers.js'

/** The line a binding follows, and where in it the binding stands. */
export interface FollowedLine {
  /** The name of the other log here (`source`). */
  readonly source: string
  /** Where the release stands in its state, such as `['topic', 'releases', 'streams', 'channel/production', 'std/notes']`. */
  readonly path: readonly (string | number)[]
  /** The number of the release that runs here: only a higher one comes in. */
  readonly seq: number
  /** In which form the topics' state is; null: the line knows only one. */
  readonly stateSchemaVersion: string | null
  /** Why the line took back what runs here. */
  readonly withdrawn?: string
}

/** What a `rebind` says of the release it puts in, beside the code. The names are those of the row. */
export interface SaidRelease {
  readonly seq: number
  /** Not null: the line took back what runs here, and this only says so, with the reason the line gives. */
  readonly withdrawn: string | null
  readonly builtins: Readonly<Record<string, string>>
  readonly requiredInterpreter: string | null
  readonly stateSchemaVersion: string | null
  /** Forms of the state that it takes as they are. */
  readonly compatibleSchemaVersions: readonly string[]
  readonly migrationProgram: MigrationProgramSpec | null
}
export type ReleaseCode = Pick<BindRegister, 'module' | 'exportName' | 'imports'>

/** The hash of all that a binding takes from a release, as the release's row has it (`code`; std/release-channel makes the same). */
export function releaseCode({ module, exportName, imports }: ReleaseCode, r: SaidRelease): string {
  const { builtins, requiredInterpreter, stateSchemaVersion, compatibleSchemaVersions, migrationProgram } = r
  return bytesToHex(sha256Sync(utf8(canonicalJson({
    pkgRef: module, exportName, imports, builtins, requiredInterpreter, stateSchemaVersion, compatibleSchemaVersions, migrationProgram,
  } as unknown as JsonValue))))
}

/** What a release needs that only an administrator gives. Empty: whoever may write may put it in. */
export function releaseNeeds({ builtins, interpreterRef, follows }: Pick<BindRegister, 'builtins' | 'interpreterRef' | 'follows'>, r: Omit<SaidRelease, 'seq' | 'withdrawn'>): readonly string[] {
  const { stateSchemaVersion: to } = r, from = follows!.stateSchemaVersion
  return [
    ...Object.entries(r.builtins).filter(([name, what]) => !Object.hasOwn(builtins, name) || builtins[name] !== what).map(([name]) => `builtin ${name}`),
    ...(r.requiredInterpreter === null || r.requiredInterpreter === interpreterRef ? [] : [`interpreter ${r.requiredInterpreter}`]),
    ...(from === to || r.compatibleSchemaVersions.includes(from!) || r.migrationProgram?.fromSchemaVersions.includes(from!) === true ? [] : [`a way from state ${from} to ${to}`]),
  ]
}

/** What stands against `a`, as far as the row that was shown decides it. */
export function notReleased(a: ReleaseCode, release: SaidRelease, line: FollowedLine, shown: ReadonlyMap<string, ShownValues> | undefined): string | null {
  const row = (field: string): unknown => shown?.get(line.source)?.get(JSON.stringify([...line.path, field]))
  if (release.seq <= line.seq) return `release ${release.seq} is not newer than ${line.seq}`
  if (row('seq') !== release.seq || row('code') !== releaseCode(a, release) || row('revoked') !== (release.withdrawn !== null)) return `the line ${line.source} does not show this release`
  return release.withdrawn === null || (row('reason') ?? '') === release.withdrawn ? null : 'the line gives another reason'
}
