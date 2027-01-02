/**
 * Who counts where enough of them have to agree (docs/POWERS.md §5, §6), and for whom a key speaks there. The rights module decides it (`voters.rs`): here it is asked
 * about a rule of the log, or one that isn't in force, and its answers get the names that the log has. Whether enough agree is counted in `authority-counts.ts`.
 */
import { accountSubject, agreesOf, type Enough, type RowId, type RuleRow } from '@chronolog/authority'
import { keyParty, Rights, type Poll } from '@chronolog/authority/rights'
import type { PrincipalId } from '@chronolog/canonical'
import type { Said } from './authority-relations.js'
import { actsFor, type AuthorityState } from './authority-rights.js'
import { nameOf, pollOf, RegisterRows } from './authority-rows.js'
import { deviceSubjectOf } from './authority-values.js'
import { isJoined } from './authority-asked.js'
import { sameValue, type AuthorityRegisters } from './authority-registers.js'

/** As whom a key acts here, or null: it was not let in, or is out, or its person is. A keyring acts as the person it is kept for. */
export function bodyOf(regs: AuthorityRegisters, key: PrincipalId): string | null {
  const own = deviceSubjectOf(key), body = isJoined(regs, key) ? actsFor(regs, own) : null, owner = regs.keyringOwners.get(key)?.accountId
  return body === own && owner !== undefined ? actsFor(regs, accountSubject(owner)) : body
}

/** The place of a rule and what it holds back, and its name where the log has it. */
type Asking = Pick<RuleRow, 'at' | 'may'> & { readonly id?: RowId }
/** What a rule that isn't in force goes by. No rule of a log has it. */
const NOT_IN_FORCE = 'f'.repeat(64)
/** Rows in which whom such a rule names are in its sets, by whom it names. */
const SEATED = new WeakMap<RegisterRows, Map<string, Rights>>()
/** What to ask about one `agree` of a rule, and by which rows. */
function asked({ genesis, regs, rows, rights }: AuthorityState, { id, at, may }: Asking, enough: Enough, atMs: number): readonly [Rights, Poll] {
  const row = id === undefined ? undefined : regs.rules.get(id), n = row === undefined ? -1 : agreesOf(row).indexOf(enough)
  if (n >= 0) return [rights, pollOf(regs, row!, n, atMs)]
  const rule: RuleRow = { id: NOT_IN_FORCE, made: { key: genesis.creator, atMs: 0, by: [] }, at, may, ways: [{ agree: enough }] }, names = JSON.stringify([enough.of, enough.stop, enough.fallback])
  let some = SEATED.get(rows)
  if (some === undefined) SEATED.set(rows, some = new Map<string, Rights>())
  let seated = some.get(names)
  if (seated === undefined) some.set(names, seated = new Rights(new RegisterRows(genesis, regs, rows.atMs, rows, [rule])))
  return [seated, pollOf(regs, rule, 0, atMs)]
}
/** A key as the module has it. */
const keyOf = (key: PrincipalId): string => keyParty(key).slice(1)

/** Everybody who counts by this `agree` of a rule now, each once: people, and agents that it names or counts by the head. `by` is who proposes it. */
export function votersOf(state: AuthorityState, rule: Asking, enough: Enough, atMs: number, by?: PrincipalId): readonly string[] {
  const [rights, poll] = asked(state, rule, enough, atMs)
  return rights.voters(poll, by === undefined ? undefined : keyOf(by)).map(nameOf).sort()
}
/** Whether all that is said is to let in a device that signed in as `account`, with no more than it asked for: what somebody comes back with when no device of theirs is left. */
function letsBack(regs: AuthorityRegisters, account: string, [a, ...more]: readonly Said[]): boolean {
  if (a?.relation !== 'answer_join' || !a.yes || more.length > 0) return false
  const request = regs.joinRequests.get(a.key)
  return request?.accountId === account && request.agent === undefined && (a.gives === undefined || sameValue(a.gives, request.gives))
}
/** For whom a key speaks by this `agree` about what is said: itself or its person, if they count by it now. Null: for nobody. */
export function speaksFor(state: AuthorityState, rule: Asking, enough: Enough, key: PrincipalId, said: readonly Said[], atMs: number): string | null {
  const [rights, poll] = asked(state, rule, enough, atMs), owner = state.regs.keyringOwners.get(key)?.accountId
  const who = rights.speaks(poll, keyOf(key), owner !== undefined && letsBack(state.regs, owner, said))
  return who === null ? null : nameOf(who)
}
