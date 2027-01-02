/**
 * How a log's rights follow another log's (docs/SHOWN.md §1): people are in here because they are in an audience there.
 *
 *     source  home  { of: [<Home>, "authority"], … }        the authority says that it goes by Home, under this name
 *     group   grp:staff  { log: 'home', audience: 'admins' }   and that whoever is in Home's audience `admins` fills a group
 *     power   { who: 'grp:staff', may, at }                 what they may do here, as for any other group
 *     seated  home/admins  { device, seat, cohort, … }      somebody shows their seat there: they are in
 *
 * The group is one like any other, only that nobody is put into it by name. A member keeps the seat's record as it was
 * shown last. When the audience's `lost` moves, everybody's seat is shown again, or the entry is refused: so nobody is left out by whoever
 * brings the news. A seat that is written anew puts its person out until they show it, which their own device does by itself.
 *
 * Whoever takes a right away there need not be one of those who sign roots, and none of those need be there. So the other log's word may come early, by one
 * key (`earlySays`): it only puts out and shortens, and the next root of enough signers puts right whatever it said wrongly.
 *
 * Here stands what every page's authority holds of it. What judges an entry that shows other logs is in `source-rules.ts`.
 */
import type { Place } from '@chronolog/authority'
import type { PrincipalId } from '@chronolog/canonical'
import type { ShownCheck } from '@chronolog/kernel'
import type { AuthorityRegisters } from './authority-registers.js'
import { personOf } from './authority-members.js'
import type * as SourceRules from './source-rules.js'
import type * as Decides from './authority-decides.js'
import type { LawProofCheck } from './laws.js'

/** How a member of a followed audience was seen there last. */
export interface SeenSeat {
  readonly seat: number
  /** The seat's 64 bytes. */
  readonly record: Uint8Array
  readonly cohort: number
  /** Until when they are in that cohort, in minutes, as their seat has it. */
  readonly until: number
  /** The closed time of the root it stood under. */
  readonly atMs: number
}
export interface SourceRegister {
  /** What the signers' rule goes by (`SourceRecord` of `@chronolog/state-tree/shown`). */
  readonly record: unknown
  /** By audience: the last time anybody lost the right there, as far as it was shown here. */
  readonly lost: Readonly<Record<string, number>>
  /** Seats of people who were removed here: only somebody who lets people in brings them back. */
  readonly out: readonly number[]
  /** By audience: when somebody lost the right there, as an early word has it. Until enough signers said more, nobody comes in by a state from before. */
  readonly early: Readonly<Record<string, number>>
  /** Devices that sign for the source and that one of its owner's proofs put out: what they sign counts for nothing here until a step that two of the owner's keys made. */
  readonly barred: Readonly<Record<string, BarredDevice>>
}
export interface BarredDevice {
  /** The time of that word. Nobody comes in by a root from before, which may be this device's. */
  readonly atMs: number
  /** Its person's seat there, null where it was in nowhere here. */
  readonly seat: number | null
  /** By audience, until when it was in (null: for good): what one other device in that seat has in its place, by the same word. */
  readonly held: Readonly<Record<string, number | null>>
  readonly place: string | null
}
/** By these a source is set: by itself, or in a proposal, which any later voice may carry out. */
const SETS: ReadonlySet<string> = new Set(['source', 'propose', 'voice', 'carry_out'])
/** Whether judging an entry can take the code for sources (`AuthorityCheck`): it shows something of another log, or may set a source. */
export const needsSources = ({ shown, says }: { readonly shown: readonly unknown[]; readonly says: readonly { readonly relation: string }[] }): boolean =>
  shown.length > 0 || says.some(({ relation }) => SETS.has(relation))
/** Whether an entry carries a `law_show` (`by: 'proof'`) that requires deterministic proof verification (`AuthorityCheck.lawProof`). */
export const needsLawProof = ({ says }: { readonly says: readonly { readonly relation: string; readonly value?: unknown }[] }): boolean =>
  says.some(s => s.relation === 'law_show' && s.value !== null && typeof s.value === 'object' && (s.value as { readonly by?: unknown }).by === 'proof')
export interface SourceAssertion {
  readonly relation: 'source'
  /** Where the name stands. */
  readonly at: Place
  readonly name: string
  /** The domain whose programs get rows of it. Without one it is for people's rights and for releases. */
  readonly domain?: string
  /** What `sourceValue` makes of a rule, without the name. Null: the log goes by this source no longer. */
  readonly rule: Readonly<Record<string, unknown>> | null
}
/** A device shows its person's seat, or somebody shows it for a device that is here. The rows stand in the entry's `shown` parts. */
export interface SeatedAssertion {
  readonly relation: 'seated'
  /** The full name of the source here, and that of the audience in its own log. */
  readonly source: string
  readonly audience: string
  readonly people: readonly SeatShown[]
}
export interface SeatShown {
  readonly deviceHex: PrincipalId
  readonly seat: number
  readonly cohort: number
  readonly until: number
  /** The two slots of the seat, opened. */
  readonly slots: Uint8Array
}

/** What checks an entry of the authority that shows other logs. It loads with the first such entry: until then the fold waits. */
export interface AuthorityCheck extends ShownCheck {
  readonly rules: Pick<typeof SourceRules, 'readSources' | 'settleSources'>
  /** Who counts for a rule that asks for agreement, and what came of it (`needsMore`): it loads with the first such rule. */
  readonly decides?: typeof Decides
  /** Deterministic proof-checker verification for `law_show` (`by: 'proof'`). */
  readonly lawProof?: LawProofCheck
}
/** What was shown of a topic's state, by path (`JSON.stringify`): the value there, null for nothing. A map or a list is no value. */
export type ShownValues = ReadonlyMap<string, unknown>
/** How old the newest root of a source may be. Whoever is in by it is out so long after the last one that showed them. */
export const ageOf = (record: unknown): number | null => (record as { readonly rule: { readonly age: number | null } }).rule.age
/** The time of the newest root of a source that an entry here has shown; null: none has. */
export const heardOf = (record: unknown): number | null => (record as { readonly roots: readonly { readonly throughMs: number }[] }).roots[0]?.throughMs ?? null
/** Whether a device's person is in by a seat in another log, and their time by it was over at `at`. */
export function seatOver(regs: AuthorityRegisters, device: PrincipalId, at: number): boolean {
  if (regs.sources.size === 0) return false
  const person = personOf(regs, `pid:${device}`)
  return [...regs.groupMembers.values()].some(m => m.member === person && m.seen !== undefined && (m.until ?? at) < at)
}
/** Which log and domain a source's record is of. */
export const logOf = (record: unknown): string => (record as { readonly rule: { readonly of: readonly string[] } }).rule.of.join('/')
