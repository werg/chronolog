/**
 * What a key may do, shown by paths (docs/LOGS_AND_POSTGRES.md §2). A right climbs from a topic to its domain and the page,
 * and a cut stops it. So nobody climbs by hand: the kernel's own `can` runs over rows that paths have shown, and a row that
 * nobody showed is an error, neither a yes nor a no.
 *
 *     held/<subject>       { gone, and per target: capability → until when, where it was granted }. Nothing but `gone: true` for who was removed or banned
 *     target/<target>      { domain, cut, private }
 *
 * The named fields are always written, so that asking for one never shows what stands beside it.
 */
import { type AuthorityState, can, namedOnPage, type Until } from '@chronolog/authority/evaluator'
import { templateOf } from '@chronolog/canonical'
import { accountSubject, ANYONE, domainTarget, keyringSubject, NEVER, PAGE, SIGNED_IN, subjectKind, targetKind, targetName } from '@chronolog/authority/model'

export interface TargetRow { readonly domain: string | null; readonly cut: boolean; readonly private: boolean }
export interface HeldRow { readonly gone: boolean; readonly [target: string]: boolean | Readonly<Record<string, number>> }

export const RIGHTS = { held: 'held', target: 'target' } as const

/**
 * The row of `subject`: all it has through itself, its account, groups and keyring, but not what everybody has. It has to follow the kernel's `subjectsOf`:
 * only a device is revoked, only a device or an account is banned.
 */
export function heldRow(state: AuthorityState, subject: string): HeldRow {
  const kind = subjectKind(subject)
  const account = kind === 'device' ? state.accountOf(subject) : undefined
  const banned = (s: string): boolean => state.isBanned(s)
  if (kind === 'device' && (state.isRevoked(subject) || banned(subject) || (account !== undefined && banned(accountSubject(account))))) return { gone: true }
  if (kind === 'account' && banned(subject)) return { gone: true }
  const base: Until[] = [[subject, NEVER]]
  if (account !== undefined) base.push([accountSubject(account), NEVER], ...state.attestedGroupsOf(subject))
  if (account !== undefined || kind === 'account') base.push([SIGNED_IN, NEVER])
  const scope = kind === 'device' ? state.keyringScopeOf(subject) : undefined
  if (scope !== undefined) base.push([keyringSubject(scope), NEVER])
  const row: Record<string, Record<string, number>> = {}
  // What every account has on the page is not for one that the page names
  const own = account !== undefined ? accountSubject(account) : kind === 'account' ? subject : undefined
  const named = own !== undefined && namedOnPage(state, own)
  const put = (as: string, until: number): void => {
    for (const [cap, target, end] of state.subjectCapsOf(as)) {
      if (named && as === SIGNED_IN && target === PAGE) continue
      const caps = row[target] ??= {}
      caps[cap] = Math.max(caps[cap] ?? 0, Math.min(until, end))
    }
  }
  for (const [as, until] of base) {
    put(as, until)
    for (const [group, end] of state.groupsOf(as)) put(group, Math.min(until, end))
  }
  return { ...row, gone: false }
}

/** The row of a topic, a domain or another target. */
export function targetRow(state: AuthorityState, target: string): TargetRow {
  const [kind, name] = [targetKind(target), targetName(target)]
  return {
    domain: (kind === 'topic' ? state.domainOfTopic(name) : undefined) ?? null,
    cut: state.isCut(target),
    private: kind === 'domain' && state.isPrivateDomain(name),
  }
}

/** Reads one value by a checked path: undefined when it is shown that there is none. Throws when nobody showed the path. */
export type ShownRow = (path: readonly string[]) => unknown

/**
 * Whether `subject` may do `cap` on `target` at `at`, by the rows `shown` gives. What everybody may do is looked at first: then a subject's own row matters only
 * if it can take that away, and somebody without a row shows no more than that there is none.
 */
export function canByPaths(shown: ShownRow, subject: string, cap: string, target: string, at: number): boolean {
  const known = new Map<string, unknown>()
  const once: ShownRow = path => {
    const name = path.join('\0')
    if (!known.has(name)) known.set(name, shown(path))
    return known.get(name)
  }
  const none = (): readonly never[] => []
  const row = (name: string, field: keyof TargetRow): unknown => (name === PAGE ? undefined : once([RIGHTS.target, name, field]))
  const gone = (s: string): boolean => once([RIGHTS.held, s, 'gone']) === true
  const state: AuthorityState = {
    subjectCap: (s, c, t) => {
      // An account's own row has what every account has, as far as that counts for it. Only one without a row goes by the row for all
      if (s === SIGNED_IN && s !== subject && once([RIGHTS.held, subject, 'gone']) !== undefined) return []
      const until = once([RIGHTS.held, s, t, c])
      return typeof until === 'number' ? [until] : []
    },
    // The kernel asks the first for a device only. A device's own ban, and its account's, are in the same field
    isRevoked: gone,
    isBanned: s => subjectKind(s) === 'account' && gone(s),
    isCut: t => row(t, 'cut') === true,
    // A topic that a command made has no row unless somebody has a right on just that one: it is where its template is
    domainOfTopic: t => {
      const template = templateOf(t)
      return (row(`topic:${t}`, 'domain') ?? (template === undefined ? undefined : row(`topic:${template}`, 'domain')) ?? undefined) as string | undefined
    },
    isPrivateDomain: d => row(domainTarget(d), 'private') === true,
    // All of these are in the subject's own row already
    accountOf: () => undefined, keyringScopeOf: () => undefined,
    devicesOf: none, keyringsOf: none, attestedGroupsOf: none, membersOf: none, groupsOf: none, subjectCapsOn: none, subjectCapsOf: none, holdersOf: none,
    roleCaps: () => undefined,
  }
  const kind = subjectKind(subject)
  // A group does not act as everybody
  if (kind !== null && kind !== 'group' && can(state, ANYONE, cap, target, at)) return !((kind === 'device' || kind === 'account') && gone(subject))
  return can(state, subject, cap, target, at)
}
