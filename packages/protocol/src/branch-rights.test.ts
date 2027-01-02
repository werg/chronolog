import { describe, expect, it } from 'vitest'
import { branchReadsOf, mayReadBranch, mayWriteBranch, resolveBranch, type BranchReads } from './branch-policy.js'

/** Who reads, gets and writes a branch, by the log's powers at `branch:<name>` (docs/POWERS.md §2). */
const ANN = 'a'.repeat(64), BOB = 'b'.repeat(64)
const state = { defaultBranch: 'main', branches: { main: {}, next: {}, ann: {} }, routes: { 'acct:ann': 'ann', [`pid:${BOB}`]: 'next', 'link:l1': 'next', 'invite:i1': 'ann' } }
/** `main` is everybody's, `next` is for a link and a key, `ann` for an account. */
const given: Readonly<Record<string, readonly string[]>> = { main: ['@anyone'], next: [`pid:${BOB}`], ann: ['acct:ann'] }
const reads: BranchReads = (who, branch) => typeof who === 'string' ? given[branch]?.includes(who) === true : who.link === 'l1' && branch === 'next'

describe('reading a branch', () => {
  it('takes `read` at the branch, by any of what its reader is', () => {
    expect([null, {}, { accountId: 'ann' }].map(who => mayReadBranch(state, 'main', who, reads))).toEqual([true, true, true])
    expect([{}, { accountId: 'ann' }, { linkId: 'l1' }, { keys: [ANN] }, { keys: [ANN, BOB] }].map(who => mayReadBranch(state, 'next', who, reads))).toEqual([false, false, true, false, true])
  })

  it('says the same no of a branch that isn\'t there, whatever it is called', () => {
    for (const name of ['gone', 'constructor', '__proto__']) expect(mayReadBranch(state, name, {}, () => true)).toBe(false)
  })

  it('a program answers for keys alone', () => {
    const asked: unknown[] = [], its = branchReadsOf({ can: (word, asking) => { asked.push([word, asking]); return true } })
    expect([its(`pid:${ANN}`, 'next'), its('acct:ann', 'next'), its({ link: 'l1' }, 'next'), its('@anyone', 'next')]).toEqual([true, false, false, false])
    expect(asked).toEqual([['read', { who: ANN, at: 'branch:next' }]])
  })
})

describe('the branch that somebody gets', () => {
  const got = (who: Parameters<typeof resolveBranch>[1], available?: readonly string[]) => resolveBranch(state, who, reads, available)

  it('is that of a route to one that they may read, or else the default one', () => {
    expect(got({ accountId: 'ann' })).toEqual({ branch: 'ann', defaultBranch: 'main', personalized: true, readable: ['main', 'ann'] })
    expect(got({ keys: [BOB] })).toMatchObject({ branch: 'next', personalized: true })
    expect(got({ linkId: 'l1' })).toMatchObject({ branch: 'next' })
    // An invitation is no right by itself
    expect(got({ inviteIds: ['i1'] })).toEqual({ branch: 'main', defaultBranch: 'main', personalized: false, readable: ['main'] })
    expect(got({ accountId: 'ann' }, ['main'])).toMatchObject({ branch: 'main', personalized: false })
  })

  it('is none where the default one is kept from them', () => {
    expect(resolveBranch(state, {}, () => false)).toEqual({ branch: null, defaultBranch: 'main', personalized: false, readable: [] })
    expect(resolveBranch({ branches: {} }, {}, () => false)).toMatchObject({ branch: 'main' })
  })
})

it('whoever may bind, where the program runs or at the branch, writes it', () => {
  const at = (place: string | undefined) => ({ can: (word: string, asking?: { readonly at?: string }) => word === 'bind' && asking?.at === place })
  expect([at(undefined), at('branch:next'), at('branch:main')].map(ctx => mayWriteBranch(ctx, 'next'))).toEqual([true, true, false])
})
