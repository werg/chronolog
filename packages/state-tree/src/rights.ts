/**
 * What a key may do, shown by paths (docs/LOGS_AND_POSTGRES.md §2). A right climbs from a topic to its domain and the page,
 * and a cut stops it. So nobody climbs by hand: the kernel's own `can` runs over rows that paths have shown, and a row that
 * nobody showed is an error, neither a yes nor a no.
 *
 *     held/<subject>       target → capability → until when, where it was granted, or `{ gone: true }` for a removed key
 *     target/<target>      { domain?, cut?, private? }
 */
import { type AuthorityState, can, type Until } from '@chronolog/authority/evaluator'
import { accountSubject, domainTarget, NEVER, PAGE, SIGNED_IN, targetKind, targetName } from '@chronolog/authority/model'

export interface TargetRow { readonly domain?: string; readonly cut?: true; readonly private?: true }
export type HeldRow = { readonly gone: true } | Readonly<Record<string, Readonly<Record<string, number>>>>

export const RIGHTS = { held: 'held', target: 'target' } as const

/** The row of `subject`: all it has through itself, its account, groups and keyring, but not what everybody has. */
export function heldRow(state: AuthorityState, subject: string): HeldRow {
  const account = state.accountOf(subject)
  if (state.isRevoked(subject) || state.isBanned(subject) || (account !== undefined && state.isBanned(accountSubject(account)))) return { gone: true }
  const base: Until[] = [[subject, NEVER]]
  if (account !== undefined) base.push([accountSubject(account), NEVER], [SIGNED_IN, NEVER], ...state.attestedGroupsOf(subject))
  const scope = state.keyringScopeOf(subject)
  if (scope !== undefined) base.push([`keyring:${scope}`, NEVER])
  const row: Record<string, Record<string, number>> = {}
  const put = (as: string, until: number): void => {
    for (const [cap, target, end] of state.subjectCapsOf(as)) {
      const caps = row[target] ??= {}
      caps[cap] = Math.max(caps[cap] ?? 0, Math.min(until, end))
    }
  }
  for (const [as, until] of base) {
    put(as, until)
    for (const [group, end] of state.groupsOf(as)) put(group, Math.min(until, end))
  }
  return row
}

/** The row of a topic or a domain. */
export function targetRow(state: AuthorityState, target: string): TargetRow {
  const kind = targetKind(target)
  const domain = kind === 'topic' ? state.domainOfTopic(targetName(target)) : undefined
  return {
    ...(domain !== undefined && { domain }), ...(state.isCut(target) && { cut: true as const }),
    ...(kind === 'domain' && state.isPrivateDomain(targetName(target)) && { private: true as const }),
  }
}

/** Reads one value by a checked path: undefined when it is shown that there is none. Throws when nobody showed the path. */
export type ShownRow = (path: readonly string[]) => unknown

/** Whether `subject` may do `cap` on `target` at `at`, by the rows `shown` gives. */
export function canByPaths(shown: ShownRow, subject: string, cap: string, target: string, at: number): boolean {
  const none = (): readonly never[] => []
  const row = (name: string, field: keyof TargetRow): unknown => (name === PAGE ? undefined : shown([RIGHTS.target, name, field]))
  const state: AuthorityState = {
    subjectCap: (s, c, t) => { const until = shown([RIGHTS.held, s, t, c]); return typeof until === 'number' ? [until] : [] },
    isRevoked: s => shown([RIGHTS.held, s, 'gone']) !== undefined,
    isCut: t => row(t, 'cut') === true,
    domainOfTopic: t => row(`topic:${t}`, 'domain') as string | undefined,
    isPrivateDomain: d => row(domainTarget(d), 'private') === true,
    // All of these are in the subject's own row already
    accountOf: () => undefined, keyringScopeOf: () => undefined, isBanned: () => false,
    devicesOf: none, keyringsOf: none, attestedGroupsOf: none, membersOf: none, groupsOf: none, subjectCapsOn: none, subjectCapsOf: none, holdersOf: none,
    roleCaps: () => undefined,
  }
  return can(state, subject, cap, target, at)
}

