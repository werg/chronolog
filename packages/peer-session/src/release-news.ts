/**
 * What the lines that this log's bindings follow have out (docs/SHOWN.md §3), for a device that has both logs open. It loads with the first binding
 * that follows one.
 */
import { NO_STEP } from '@chronolog/canonical'
import type { Given, ShownRow } from '@chronolog/kernel'
import type { SourceRecord } from '@chronolog/state-tree/shown'
import { contentResourceHashes } from '@chronolog/records'
import { logOf } from './authority-sources.js'
import { bindingProgramHash } from './named-bytes.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { AuthorityRegisters, BindRegister } from './authority-registers.js'
import type { LogApplicationSession } from './log-application.js'
import type { ShownWithKeys } from './log-session-types.js'
import { releaseCode, releaseNeeds, type SaidRelease } from './release-lines.js'
import { shownCheck } from './shown-check.js'

/** One release for one binding: what to say and show, and the content that has to be here first. Or what it needs that only an administrator gives. */
export interface ReleaseNews {
  readonly binding: BindRegister
  readonly seq: number
  readonly needs: readonly string[]
  readonly says: AuthorityAssertion | null
  /** Null: the line hasn't signed it yet. */
  readonly shown: ShownWithKeys | null
  readonly content: readonly string[]
}

const FIELDS = ['seq', 'code', 'revoked', 'reason']

/** The bindings of `here` that follow a line in the log `logId`. */
export const followersOf = (here: AuthorityRegisters, logId: string): readonly BindRegister[] =>
  [...here.bindings.values()].filter(({ follows }) => follows !== undefined && here.sources.has(follows.source) && logOf(here.sources.get(follows.source)!.record).startsWith(`${logId}/`))

/** The release row that stands in `there` now. A maintainer's program wrote it: whatever isn't of its form is none. */
function rowAt(there: LogApplicationSession, [kind, topic, ...path]: readonly (string | number)[]): Readonly<Record<string, unknown>> | null {
  let at: unknown = kind === 'topic' && typeof topic === 'string' ? there.topic(topic) : undefined
  for (const step of path) at = at !== null && typeof at === 'object' && Object.hasOwn(at, step) ? (at as Record<string | number, unknown>)[step] : undefined
  return at !== null && typeof at === 'object' ? at as Readonly<Record<string, unknown>> : null
}

export async function releaseNews(here: AuthorityRegisters, there: LogApplicationSession): Promise<readonly ReleaseNews[]> {
  const out: ReleaseNews[] = []
  for (const binding of followersOf(here, there.session.logId)) {
    const line = binding.follows!, row = rowAt(there, line.path), seq = row?.['seq']
    if (row === null || !Number.isSafeInteger(seq) || (seq as number) <= line.seq || typeof row['pkgRef'] !== 'string') continue
    const { reason } = row, withdrawn = row['revoked'] === true ? typeof reason === 'string' ? reason : '' : null
    const code = { module: row['pkgRef'], exportName: row['exportName'] as string, imports: row['imports'] as BindRegister['imports'] }
    const { builtins, requiredInterpreter, stateSchemaVersion, compatibleSchemaVersions, migrationProgram } = row as unknown as SaidRelease
    const release: SaidRelease = { seq: seq as number, withdrawn, builtins, requiredInterpreter, stateSchemaVersion, compatibleSchemaVersions, migrationProgram }
    if (row['code'] !== releaseCode(code, release)) continue
    // It was taken back, and something else runs here
    if (withdrawn !== null && bindingProgramHash({ ...binding, ...code }) !== binding.programHash) continue
    const needs = withdrawn === null ? releaseNeeds(binding, release) : [], base = { binding, seq: release.seq, needs }
    if (needs.length > 0) { out.push({ ...base, says: null, shown: null, content: [] }); continue }
    const says = {
      relation: 'rebind', topics: binding.topics, ...code, builtins: binding.builtins, ...(binding.config === undefined ? {} : { config: binding.config }), interpreter: binding.interpreter,
      // With the words that it is bound with: a release that declares others is for an administrator to bind
      ...(binding.words === undefined ? {} : { words: binding.words }),
      from: { programHash: binding.programHash, revision: binding.revision }, release,
    } satisfies AuthorityAssertion
    const { record } = here.sources.get(line.source)!, content = contentResourceHashes([code.module, code.imports, migrationProgram])
    out.push({ ...base, says, shown: await shownNow(there, line.source, record as SourceRecord, FIELDS.map(field => ({ path: [...line.path, field], taker: null })), release.seq), content })
  }
  return out
}

/** The rows under the newest signed state of the line, if that has this release already. */
async function shownNow(there: LogApplicationSession, source: string, record: SourceRecord, rows: readonly ShownRow[], seq: number): Promise<ShownWithKeys | null> {
  const [, domain] = record.rule.of, steps = there.session.authority!.latest().registers.signerSteps
  // The last step both know: the other log may have gone back over some
  const from = record.steps.findLast(s => steps.get(String(s.number))?.hash === s.hash) ?? NO_STEP
  const shown = await there.show(domain, rows, { as: source, from: { number: from.number, hash: from.hash } })
  if (shown === null) return null
  const taken = shownCheck(there.session.keyOf).take(shown.rows[0]!, record, Number.MAX_SAFE_INTEGER)
  const given: Given | null = 'refused' in taken ? null : taken.given
  return given?.rows.some(({ path, value }) => path.at(-1) === 'seq' && value === seq) === true ? shown : null
}
