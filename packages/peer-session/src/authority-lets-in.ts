/** What is said to let a key in and give it something in the same entry (docs/POWERS.md §3), and the token of an invitation. */
import { accountSubject, conditionOrder, isUses, type Condition, type Place, type Power, type RowId, placeOfTarget, roleMay } from '@chronolog/authority'
import { bytesToHex, hexToBytes, principalOf } from '@chronolog/canonical'
import type { AdmittedAs, AuthorityAssertion } from './authority-statements.js'
import { deviceSubjectOf } from './authority-values.js'

/** A power for whoever is let in: of an account where the key is a device of one, else of the key itself. */
export type Gift = Omit<Power, 'who'>

/** What the log takes as a set: in order, each once. */
export const sorted = (of: readonly string[]): readonly string[] => [...new Set(of)].sort()
/** The same of conditions, and of the values of each narrowing. */
const sortedOnly = (only: readonly Condition[]): readonly Condition[] =>
  only.map(c => (isUses(c) ? c : { of: c.of, any: sorted(c.any) })).sort(conditionOrder).filter((c, i, all) => i === 0 || conditionOrder(all[i - 1]!, c) !== 0)
/** A power as the log takes it, whatever order its words come in. */
export const powerSaid = <P extends Gift>(power: P): P =>
  // `at` may be given as `lacks` and `can` name it (`topic:crm`, `branch:main`), so that what was missing is given as it was said
  ({ ...power, ...(power.at !== undefined && /^(topic|branch|keys):/u.test(power.at) ? { at: placeOfTarget(power.at) } : {}), may: sorted(power.may), ...(power.except === undefined ? {} : { except: sorted(power.except) }), ...(power.laws === undefined ? {} : { laws: sorted(power.laws) }), ...(power.only === undefined ? {} : { only: sortedOnly(power.only) }) })

/** What whoever is invited gets to come in by: which invitation it is, and its secret seed, in hex. */
export const inviteToken = (inviteId: RowId, seed: Uint8Array): string => inviteId + bytesToHex(seed)
/** The same read back; null: it is none. */
export const readInviteToken = (token: string): { readonly inviteId: RowId; readonly seed: Uint8Array } | null =>
  (/^[0-9a-f]{128}$/u.test(token) ? { inviteId: token.slice(0, 64), seed: hexToBytes(token.slice(64)) } : null)

/**
 * What whoever is let in on purpose gets where nothing else is said: `role:admin`, or as much of that as `can` says of whoever lets them in. They give less by naming it, and nothing by `[]`.
 */
export function usualGift(admin: readonly string[], can: (word: string) => boolean, at: Place = '/'): readonly Gift[] {
  const may = admin.filter(can)
  return may.length === 0 ? [] : [{ may: may.length === admin.length ? [roleMay('admin')] : may, at }]
}

export function lettingIn(key: string, gives: readonly Gift[], as?: AdmittedAs, at: Place = '/'): readonly AuthorityAssertion[] {
  const who = as !== undefined && 'account' in as ? accountSubject(as.account) : deviceSubjectOf(key)
  return [
    { relation: 'admit', key: principalOf(key), at, ...(as === undefined ? {} : { as }) },
    ...gives.map((gift): AuthorityAssertion => ({ relation: 'power', who, ...gift })),
  ]
}
