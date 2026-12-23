import { bytesToHex, concatBytes, sha256Sync, utf8 } from '@chronolog/canonical'

/**
 * The release number of a standard program: `release` in `std/programs/manifest.mjs`. The first line
 * of a program's pinned source names the program, its release and a hash of the two with the rest of
 * the source. The number only goes up: the generator refuses a changed program that kept it
 * (`checkStandardReleases`). So a device knows from a bound program alone whether it is older or
 * newer than its own, and a copy somebody changed is no standard program, whatever its first line says.
 */

const HEADER = /^\/\/ (chronolog\/[a-z0-9-]+) release (0|[1-9][0-9]{0,8}) ([0-9a-f]{64})$/u
/** Longer than any first line. */
const MAX_HEADER_BYTES = 256

const title = (name: string, release: number): string => `// ${name} release ${release}`
const digest = (name: string, release: number, body: Uint8Array): string => bytesToHex(sha256Sync(concatBytes(utf8(title(name, release) + '\n'), body)))

/** The pinned source of standard program `name`: `body` under the line that states its release. */
export function releaseStandardProgram(name: string, release: number, body: string): string {
  const header = `${title(name, release)} ${digest(name, release, utf8(body))}`
  if (!HEADER.test(header)) throw new Error(`STANDARD_RELEASE_INVALID:${name}:${release}`)
  return `${header}\n${body}`
}

/** The release `source` was made under as standard program `name`; `null` when it is not that program, or a changed copy. */
export function standardProgramRelease(name: string, source: Uint8Array): number | null {
  const end = source.subarray(0, MAX_HEADER_BYTES).indexOf(0x0a)
  if (end < 0) return null
  const match = HEADER.exec(String.fromCharCode(...source.subarray(0, end)))
  if (match === null || match[1] !== name) return null
  const release = Number(match[2])
  return match[3] === digest(name, release, source.subarray(end + 1)) ? release : null
}

/**
 * Refuses `next` (specifier -> source) when a program differs from the one in `previous` and its
 * release is not higher. A program without a counterpart in `previous` is new.
 */
export function checkStandardReleases(previous: Readonly<Record<string, string>>, next: Readonly<Record<string, string>>): void {
  for (const [name, source] of Object.entries(next)) {
    const before = previous[name]
    if (before === undefined || before === source) continue
    const had = standardProgramRelease(name, utf8(before)) ?? 0
    if ((standardProgramRelease(name, utf8(source)) ?? 0) <= had) throw new Error(`STANDARD_RELEASE_UNCHANGED:${name}: it changed since release ${had}; set release ${had + 1} in std/programs/manifest.mjs`)
  }
}
