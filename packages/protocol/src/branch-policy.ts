/**
 * Who reads, gets and writes a branch of `$publications` and `chronolog/source`: the one implementation. The log's powers say it, at `branch:<name>` (docs/POWERS.md
 * §2): whoever has `read` there reads the branch, and whoever may `bind`, there or where the program runs, writes it. A branch for some of the page's readers has a
 * rule `{ may: ['read'], ways: ['here'] }` at its place and powers for those. The `chronolog/publications` and `chronolog/source` programs bundle this file
 * (`tools/compile-std-programs.ts`); a blind host imports it to answer hot asset reads without QuickJS. Both decide here, so they cannot drift: they differ
 * only in how they ask the log (`BranchReads`).
 * Import nothing here but dependency-free protocol modules: reducers bundle this file as is.
 */

/** Somebody who asks for a branch, as whoever serves them knows them. Nobody is any of it by their own word. */
export interface BranchReader {
  readonly accountId?: string | null
  /** Their devices, by the ids of their keys. */
  readonly keys?: readonly string[]
  /** The link that they came by. */
  readonly linkId?: string | null
  /** Invitations that they took. They choose the branch (a route): what an invitation lets somebody read, it gives them as powers. */
  readonly inviteIds?: readonly string[]
}

/** Somebody who came by a link: they are in each group that it fills (`{ link }`, docs/POWERS.md §2.5). */
export interface ByLink { readonly link: string }
/**
 * Whether `who` has `read` at `branch:<branch>`. `who` is somebody as powers name them, `pid:<key id>` or `acct:<account>`, `@anyone` for somebody of whom nothing is known, or whoever
 * came by a link. A host answers from the rights of the log it serves (for a link, those of the set that `setOf({ link })` of `@chronolog/authority` gives). Only it can tell who has one.
 */
export type BranchReads = (who: string | ByLink, branch: string) => boolean

export interface BranchStateLike {
  readonly defaultBranch?: string
  readonly branches?: Readonly<Record<string, object | undefined>>
  readonly routes?: Readonly<Record<string, string | undefined>>
}

/** What a program is asked about rights with (`ctx.can`). */
export interface BranchContext {
  can(word: string, asking?: { readonly at?: string; readonly who?: string }): boolean
}

/** What a program knows of who reads: it can ask about keys, and about nobody else. So it says no to somebody who reads a branch by a link or without having joined, where a host says yes. */
export const branchReadsOf = (ctx: BranchContext): BranchReads => (who, branch) =>
  typeof who === 'string' && who.startsWith('pid:') && ctx.can('read', { who: who.slice('pid:'.length), at: `branch:${branch}` })

const own = <T>(obj: unknown, key: string): T | undefined =>
  obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key) ? (obj as Record<string, T>)[key] : undefined
const strings = (value: unknown): string[] => Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string' && v.length > 0) : []
const nonEmpty = (value: unknown): string | null => typeof value === 'string' && value.length > 0 ? value : null
const objectOr = <T>(value: unknown, fallback: T): T => value !== null && typeof value === 'object' && !Array.isArray(value) ? value as T : fallback

/** Everything that `reader` can have something by. What is given to everybody is theirs too. */
function subjectsOf({ accountId, keys, linkId }: BranchReader): readonly (string | ByLink)[] {
  const account = nonEmpty(accountId), link = nonEmpty(linkId)
  return [...strings(keys).map(id => `pid:${id}`), ...(account === null ? [] : [`acct:${account}`]), ...(link === null ? [] : [{ link }]), '@anyone']
}

/** May `reader` read `branch`? No says the same of a branch that isn't there and of one that is kept from them: nobody is told which. */
export function mayReadBranch(state: BranchStateLike, branch: string, reader: BranchReader | null | undefined, reads: BranchReads): boolean {
  return objectOr<object | null>(own(state.branches, branch), null) !== null && subjectsOf(objectOr<BranchReader>(reader, {})).some(who => reads(who, branch))
}

export interface ResolvedBranch {
  /** Null: the default branch is there, and they may not read it. */
  readonly branch: string | null
  readonly defaultBranch: string
  readonly personalized: boolean
  readonly readable: readonly string[]
}

/**
 * The branch that `reader` gets (`$publications` `query({ kind: 'resolveBranch' })`): that of the first route which names them and leads to one that they may read,
 * by `acct:<id>`, `pid:<key id>`, `invite:<id>` and `link:<id>` in this order, or else `defaultBranch`. Somebody's own branch is theirs by such a route.
 */
export function resolveBranch(state: BranchStateLike, reader: BranchReader | null | undefined, reads: BranchReads, availableBranches?: Iterable<string> | null): ResolvedBranch {
  const defaultBranch = nonEmpty(state.defaultBranch) ?? 'main'
  const branches = objectOr<NonNullable<BranchStateLike['branches']>>(state.branches, {})
  const routes = objectOr<NonNullable<BranchStateLike['routes']>>(state.routes, {})
  const { accountId, keys, inviteIds, linkId } = objectOr<BranchReader>(reader, {})
  const available = availableBranches ? new Set(availableBranches) : null
  const readable = Object.keys(branches).filter(name => mayReadBranch(state, name, reader, reads))
    .sort((a, b) => (a === defaultBranch ? -1 : b === defaultBranch ? 1 : (a < b ? -1 : a > b ? 1 : 0)))
  const account = nonEmpty(accountId), link = nonEmpty(linkId)
  for (const route of [
    ...(account === null ? [] : [`acct:${account}`]), ...strings(keys).map(id => `pid:${id}`), ...strings(inviteIds).map(id => `invite:${id}`), ...(link === null ? [] : [`link:${link}`]),
  ]) {
    const branch = nonEmpty(own(routes, route))
    if (branch !== null && readable.includes(branch) && available?.has(branch) !== false) return { branch, defaultBranch, personalized: branch !== defaultBranch, readable }
  }
  const kept = own(branches, defaultBranch) !== undefined && !readable.includes(defaultBranch)
  return { branch: kept ? null : defaultBranch, defaultBranch, personalized: false, readable }
}

/** May the author of a command write `branch`? Whether guests may is asked by the program, before this. */
export const mayWriteBranch = (ctx: BranchContext, branch: string): boolean => ctx.can('bind') || ctx.can('bind', { at: `branch:${branch}` })
