import { bytesToHex, NO_STEP, sha256Sync, utf8 } from '@chronolog/canonical'
import { expect } from 'vitest'
import { decideVotes, VoteChains, type HeldCopy, type Listing, type VoteQuestion } from './vote-decision.js'
import { VoteBook, type Vote } from './vote-book.js'

export const id = (n: number) => n.toString(16).padStart(64, '0')
export const [alice, bob, carol] = [id(0xa), id(0xb), id(0xc)]
/** Voters here close `SLACK` before their own time, as one that signs by the clock does. */
export const SLACK = 10
const idOf = (v: Omit<Vote, 'id'>) => bytesToHex(sha256Sync(utf8(JSON.stringify([v.by, v.after, v.atMs, v.under, v.lists, v.also, v.closed, v.root]))))
export const vote = (by: string, after: Vote | null, atMs: number, lists: readonly Listing[] = [], closed: number | null = atMs < SLACK ? null : atMs - SLACK, also: readonly Vote[] = [], more: Partial<Pick<Vote, 'under' | 'root'>> = {}): Vote => {
  const v = { by, after: after?.id ?? null, atMs, lists: [...lists].sort((a, b) => (a[0] < b[0] ? -1 : 1)), also: also.map(a => a.id).sort(), closed, under: NO_STEP, root: null, ...more }
  return { id: idOf(v), ...v }
}
/** A voter's history, vote by vote. */
export function history(by: string) {
  const out: Vote[] = []
  return { out, next: (atMs: number, lists?: readonly Listing[], closed?: number | null, also?: readonly Vote[]) => { const v = vote(by, out.at(-1) ?? null, atMs, lists, closed, also); out.push(v); return v } }
}
export const filled = (votes: Iterable<Vote>, book = new VoteBook()) => { for (const v of votes) book.add(v); return book }

export const fact = (n: number, t: number): HeldCopy => ({ id: id(n), t })
export const one = (signers: readonly string[]) => [{ from: Number.NEGATIVE_INFINITY, signers }]
/** Decided over a book, and over the deciding program's state fed what the book says: both alike. */
export function decide(q: Omit<VoteQuestion, 'votes'> & { readonly votes: VoteBook }): ReturnType<typeof decideVotes> {
  const r = decideVotes(q)
  expect(decideVotes({ ...q, votes: VoteChains.of(q.votes.evidence()) })).toEqual(r)
  return r
}
