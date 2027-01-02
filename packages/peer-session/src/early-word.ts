/**
 * What one key says of its log's authority before enough signers do (docs/SHOWN.md §1): a device that took somebody's right away, or one of the
 * owner's proofs. It is an ordinary vote on the authority. The logs that go by this one act on it at once. Loads with first use.
 */
import { bytesToHex, hexToBytes, type PrincipalId, sameStep, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { MAX_OUT, readVoteRoot, voteParts, type RootVote, type VoteOut } from '@chronolog/kernel'
import { personOf } from './authority-members.js'
import type { AuthorityRoots } from './authority-roots.js'
import { ASKED_ANEW_MS, type AuthorityRegisters } from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { AuthoredEntry } from './authority-fold.js'
import { deviceSubjectOf } from './authority-values.js'
import { type EntryLogs, votesDomain } from './entry-log.js'
import { keysChanged } from './layered-map.js'
import type { Approver } from './log-approver.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { AuthorityFactResult } from './log-session-types.js'
import { signVote } from './own-votes.js'
import { earlyGrounds } from './seat-news.js'
import type { EarlyAuthority, SignedAuthority } from './seats-between-logs.js'
import type { ShowRowsAccess } from './show-rows.js'
import type { SignerList } from '@chronolog/authority/signers'
import { rootsList, showEarly } from './signed-root.js'
import type { VoteBook } from './vote-book.js'

export interface EarlyAccess {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  readonly view: LogAuthorityView | null
  readonly roots: AuthorityRoots
  readonly entries: Pick<EntryLogs, 'of' | 'opened' | 'give' | 'anyUnsent'>
  /** The votes on the authority. */
  readonly book: VoteBook | undefined
  /** Whether the log has a service. */
  readonly served: boolean
  readonly now: () => number
  /** Up to when enough signers signed the authority. */
  readonly signedMs: () => Promise<number>
  /** This device's next vote on the authority. */
  readonly vote: (root: { readonly through: number; readonly authority: number; readonly root: Uint8Array }) => Promise<boolean>
  readonly passKey: (key: Uint8Array) => void
  /** Something of now for the authority that changes nothing. */
  readonly refresh: () => Promise<boolean>
  readonly sendVotes: () => Promise<void>
}

/** A change of rights is signed for the logs that go by this one once nothing has followed it for so long, or after the second time at the latest. */
const RIGHTS_GATHER_MS = 1_000, RIGHTS_LATEST_MS = 5_000, RIGHTS_AGAIN_MS = 60_000

/** `LogSession.signRights`, where other logs go by this one. `final`: up to when the authority is; `since`: when this device first knew of a change that isn't signed. */
export async function signRights({ identity, view, book, roots, refresh, now: clock }: EarlyAccess, { final, waitMs, lists, since, signed: newest, sign }: {
  readonly final: number
  readonly waitMs: number
  readonly lists: ReadonlyMap<string, SignerList>
  readonly since: { ms: number | null }
  readonly signed: () => Promise<SignedAuthority | null>
  readonly sign: (root: { readonly through: number; readonly authority: number; readonly root: Uint8Array }) => Promise<unknown>
}): Promise<number | null> {
  const latest = view!.latest().registers
  // A quiet log closes nothing, and what it signed would seem older each day
  if (clock() >= latest.askedMs + ASKED_ANEW_MS + waitMs) {
    await refresh()
    return null
  }
  const now = view!.atTime(final).registers
  const other = <V>(before: Map<string, V>, after: Map<string, V>): boolean => before !== after && [...keysChanged(before, after)].some(key => before.get(key) !== after.get(key))
  // What isn't final yet is looked at again by itself, and less often the longer that takes: no sync may come when it is
  const comes = (): number | null => {
    if (now.askedMs === latest.askedMs && !other(now.seats, latest.seats) && !other(now.audiences, latest.audiences)) { since.ms = null; return null }
    return waitMs + Math.min(RIGHTS_AGAIN_MS, Math.max(RIGHTS_GATHER_MS, clock() - (since.ms ??= clock())))
  }
  // Once it is final that others go by this log
  if (now.askedMs === 0) return comes()
  const signed = await newest(), { step } = now.signers
  if (signed !== null && sameStep(signed.registers.signers.step, step) && !other(signed.registers.seats, now.seats) && !other(signed.registers.audiences, now.audiences) && now.askedMs <= signed.throughMs) return comes()
  const at0 = clock(), left = Math.min(now.timeMs + RIGHTS_GATHER_MS, (since.ms ??= at0) + RIGHTS_LATEST_MS) + waitMs - at0
  if (left > 0) return left
  // Where it takes several, they sign the same state: the latest that one of them signed already
  const theirs = Object.keys(lists.get(rootsList(lists, AUTHORITY_DOMAIN))!.signers).flatMap(by => [...book?.rootsBy(by) ?? []])
    .filter(r => sameStep(r.under, step) && r.through === r.authority && r.through <= final && r.through >= now.timeMs)
  const at = theirs.reduce((most, r) => Math.max(most, r.through), Number.NEGATIVE_INFINITY), through = Number.isFinite(at) ? at : final
  const { registers } = view!.atTime(through), root = theirs.find(r => r.through === through && r.root === roots.rootOf(registers))?.root ?? roots.rootOf(registers)
  // This key gave the same cut another root, which nobody here can use. Once the authority has an entry from now, there is a later cut
  if (theirs.some(r => r.through === through && r.root !== root && [...book?.rootsBy(identity.id) ?? []].some(own => own.vote === r.vote))) {
    if (latest.timeMs === now.timeMs) await refresh()
    return comes()
  }
  await sign({ through, authority: through, root: hexToBytes(root) })
  // What comes next is gathered anew
  since.ms = null
  return comes()
}

/** So many keys' words are looked at. */
const MAX_EARLY = 4

/** What single keys said of the authority since `signedMs` that this device finds to be so, the owner's proofs first. */
export async function earlyAuthority({ view, book, roots, entries }: EarlyAccess, signedMs: number): Promise<readonly EarlyAuthority[]> {
  if (view === null || book === undefined) return []
  const { step, proofs } = view.latest().registers.signers, said = [...book.gaveRoots].flatMap(by => {
    const last = [...book.rootsBy(by)].filter(r => sameStep(r.under, step) && r.through === r.authority && r.through > signedMs && r.through >= view.startsAtMs).sort((a, b) => b.through - a.through)[0]
    return last === undefined ? [] : [{ ...last, by: by as PrincipalId }]
  }).sort((a, b) => Number(b.by in proofs) - Number(a.by in proofs) || b.through - a.through).slice(0, MAX_EARLY)
  const out: EarlyAuthority[] = []
  for (const { by, through, root, vote } of said) {
    const { registers } = view.atTime(through)
    if (roots.rootOf(registers) !== root) continue
    const [shown] = (await entries.opened(votesDomain(AUTHORITY_DOMAIN), new Set([vote]))).map(v => showEarly(v, proofs))
    if (shown != null) out.push({ throughMs: through, by, ...shown, registers })
  }
  return out
}

/** Whom a proof's word names: these devices, and `by` in the place of one among them that signs, where that one is of the same person. */
export function putsOut({ signers, accounts }: Pick<AuthorityRegisters, 'signers' | 'accounts'>, gone: readonly PrincipalId[], by: PrincipalId): VoteOut {
  const signs = gone.filter(id => id in signers.devices), mine = accounts.get(by)
  const place = mine !== undefined && !(by in signers.devices) && signs.some(id => accounts.get(id) === mine) ? hexToBytes(by) : null
  return { devices: [...signs, ...gone.filter(id => !signs.includes(id))].slice(0, MAX_OUT).sort().map(hexToBytes), place }
}
/** Whether what was said is enough. */
const covers = (said: VoteOut | undefined, { devices, place }: VoteOut): boolean => {
  const named = new Set(said?.devices.map(bytesToHex)), at = (id: Uint8Array | null | undefined) => id == null ? null : bytesToHex(id)
  return devices.every(d => named.has(bytesToHex(d))) && (place === null || at(said?.place) === at(place))
}

/** What a vote of `by` for the authority as it is now says; `said`: it stands already; null: nobody would take it. `out`: whom it names, for a proof. */
export async function earlyVote(access: () => EarlyAccess, by: string, out?: VoteOut, again = true): Promise<RootVote | 'said' | null> {
  const { view, book, roots, entries, refresh } = access()
  if (view === null) return null
  const { registers } = view.latest(), { step } = registers.signers, through = registers.timeMs
  const last = [...book?.rootsBy(by) ?? []].filter(r => sameStep(r.under, step)).sort((a, b) => b.through - a.through)[0]
  if (last !== undefined && last.through >= through) {
    const stands = roots.rootOf(view.atTime(last.through).registers) === last.root
    if (stands && (out === undefined || covers(readVoteRoot(entries.of(votesDomain(AUTHORITY_DOMAIN)).find(v => v.id === last.vote || v.copy === last.vote)?.parts ?? [])?.out, out))) return 'said'
    // Something dated before has come since, or it names others now, and of one time a key says one thing
    return again && await refresh() ? earlyVote(access, by, out, false) : null
  }
  return {
    after: lastVote(entries, by)?.id ?? null, under: { number: step.number, hash: step.hash },
    root: { through, authority: through, root: hexToBytes(roots.rootOf(view.atTime(through).registers)) },
    ...(out === undefined ? {} : { out }),
  }
}

/** The newest vote of `by` that this device has. */
function lastVote(entries: Pick<EntryLogs, 'of'>, by: string): { readonly id: Uint8Array; readonly at: number } | null {
  const last = entries.of(votesDomain(AUTHORITY_DOMAIN)).filter(v => bytesToHex(v.head.by) === by).sort((a, b) => b.head.at! - a.head.at!)[0]
  return last === undefined ? null : { id: hexToBytes(last.id), at: last.head.at! }
}

/** The date of `by`'s next vote. */
export const earlyVoteAt = ({ entries, now }: Pick<EarlyAccess, 'entries' | 'now'>, by: string): number => Math.max(now(), (lastVote(entries, by)?.at ?? 0) + 1)

/** `LogSession.signEarly`. `tookMs`: when this device last took a right away that nobody has lost since. */
export async function signEarly(access: () => EarlyAccess, tookMs: number, proof?: { readonly key: LogPrincipalIdentity; readonly gone: readonly PrincipalId[] }): Promise<boolean> {
  const held = access(), { logId, identity, view, entries, served, signedMs, vote, passKey, sendVotes } = held
  // The service takes such a word for a change it has. A proof is at hand now and not later: its word waits here with the change
  if (view === null || (proof === undefined && served && entries.anyUnsent(AUTHORITY_DOMAIN))) return false
  const { registers } = view.latest(), by = proof?.key.id ?? identity.id
  if (proof === undefined ? !registers.devices.has(by) || registers.revoked.has(by) : !(by in registers.signers.proofs)) return false
  if (proof === undefined && tookMs <= await signedMs()) return false
  const says = await earlyVote(access, by, proof && putsOut(registers, proof.gone, identity.id))
  if (says === null || says === 'said') return says === 'said'
  if (proof === undefined) {
    if (!await vote(says.root)) return false
  } else {
    const domain = votesDomain(AUTHORITY_DOMAIN), head = { log: hexToBytes(logId), domain, by: hexToBytes(by), at: earlyVoteAt(held, by) }
    passKey(proof.key.publicKey)
    await entries.give(domain, (await signVote(proof.key, head, [['after', says.after], ...voteParts(says)])).entry)
  }
  await sendVotes()
  return true
}

/** What `askForRemoval` needs besides. `votes`: this device has read its votes. `change`: puts an entry of the authority out, dated now. */
export interface RemovalDesk {
  readonly approver: Approver
  readonly creator: PrincipalId
  readonly votes: boolean
  readonly change: (made: (atMs: number) => Promise<AuthoredEntry>) => Promise<AuthorityFactResult>
}

/** `LogSession.askForRemoval`. */
export async function askForRemoval(access: () => EarlyAccess, { approver, creator, votes, change }: RemovalDesk, gone: readonly PrincipalId[], says: readonly AuthorityAssertion[], by: PrincipalId | null): Promise<{ readonly vote: () => Promise<void>; readonly fact: () => Promise<AuthorityFactResult | null> }> {
  const approvals = await import(/*! @chronolog-lazy */ './session-approvals.js')
  const { logId, identity, view } = access(), registers = view?.latest().registers
  const vote = by !== null && registers !== undefined && registers.askedMs !== 0 && votes ? await earlyVote(access, by, putsOut(registers, gone, identity.id)) : null
  const word = vote === null || vote === 'said' ? null : { says: vote, by: by! }
  const made = word === null && says.length === 0 ? {} : await approvals.askForRemoval({ logId, creator, approver: approvals.withDevice(approver, registers, identity) }, word, says)
  return {
    vote: async () => {
      if (made.vote === undefined) return
      const { entries, passKey, sendVotes } = access(), { entry, keys } = await made.vote(earlyVoteAt(access(), by!))
      for (const [, key] of keys) passKey(key)
      await entries.give(votesDomain(AUTHORITY_DOMAIN), entry)
      await sendVotes()
    },
    fact: async () => (made.fact === undefined ? null : change(made.fact)),
  }
}

/** How far a removal goes. `here`: only on this log, until one of `waitsFor` is open again, enough of whom sign for it, or one of the owner's proofs says it: none are named where only a proof can. */
export interface RemovalStands { readonly in: 'here' | 'everywhere'; readonly waitsFor: readonly PrincipalId[] }

/** Whether the logs that go by this one are told, or can be, that these devices were removed here. */
export async function removalStands(access: EarlyAccess, there: ShowRowsAccess, signed: SignedAuthority | null, gone: readonly PrincipalId[]): Promise<RemovalStands> {
  const { entries, served, identity } = access
  // The service has to have it first
  if (served && [AUTHORITY_DOMAIN, votesDomain(AUTHORITY_DOMAIN)].some(domain => entries.anyUnsent(domain))) return { in: 'here', waitsFor: [identity.id] }
  const now = there.registers(), everywhere: RemovalStands = { in: 'everywhere', waitsFor: [] }, says = ({ registers }: { readonly registers: AuthorityRegisters }) => gone.every(id => registers.revoked.has(id))
  if (now.askedMs === 0 || (signed !== null && says(signed))) return everywhere
  for (const word of await earlyAuthority(access, signed?.throughMs ?? 0)) if (says(word)) {
    if (word.by in now.signers.proofs) {
      if (gone.every(id => word.out!.devices.some(d => bytesToHex(d) === id))) return everywhere
      continue
    }
    if (signed === null) continue
    const tree = there.treeOf(signed.registers), grounds = earlyGrounds(tree, word.by, Object.keys(now.signers.devices).sort(), word.throughMs)
    const seats = gone.map(id => signed.registers.seats.get(personOf(signed.registers, deviceSubjectOf(id)))?.seat)
    if (grounds !== null && seats.every(seat => seat === undefined || grounds.mayTake(seat, gone))) return everywhere
  }
  return { in: 'here', waitsFor: Object.keys(now.signerLists.get(rootsList(now.signerLists, AUTHORITY_DOMAIN))?.signers ?? {}).filter(id => !now.revoked.has(id as PrincipalId)).sort() as PrincipalId[] }
}
