/** One entry of the authority while it is judged: what the judges (`judge-*.ts`) and the fold (`authority-fold.ts`) share. */
import {
  accountSubject, agreesOf, directGrant, isOwnCohort, lowestAbove, NEVER, orgSubject, PAGE, sealed, subjectKind, type Place, type RowId, type RuleRow,
} from '@chronolog/authority'
import { NOT_HELD } from '@chronolog/authority/rights'
import { bytesToHex, hexToBytes, principalOf, type PrincipalId } from '@chronolog/canonical'
import { FoldInterruptedError, historyAfter, type LogEntry } from '@chronolog/kernel'
import { isCircle } from '@chronolog/protocol'
import { takenBy, type Taken } from './authority-acts.js'
import { approvedAccount, approverKey, entersNamed, ordersDomain, ownerOfKey } from './authority-asked.js'
import { personOf } from './authority-members.js'
import {
  displayNameKey, grantKey, groupMemberKey, memberIndex, reject, withheldFrom, type AuthorityRegisters, type AuthorityRejected, type ProposalBallot,
  type ProposalRegister,
} from './authority-registers.js'
import type { Said } from './authority-relations.js'
import { actsAs, authorityStateOf, bossOf, can, lacksOf, mayTake, rightUntil, rulesFor, type AuthorityState, type Evidence } from './authority-rights.js'
import type { AudienceQuestion, SeatDigests } from './authority-seats.js'
import type { AuthorityCheck } from './authority-sources.js'
import type { AuthorityGenesis, KeyLimit } from './authority-statements.js'
import { deviceSubjectOf, isProposable, principalOfSubject } from './authority-values.js'

interface PendingJoin {
  readonly device: string
  readonly account: string
  readonly issuer: string
  readonly signatureHex: string
  readonly issuedAt: number
  readonly expires: number
  readonly groups: readonly string[]
  readonly limit?: KeyLimit
}

/** What the authority goes by of an entry: its signatures and its log were checked when it was taken. */
export type Stated = Pick<LogEntry, 'id' | 'by' | 'says' | 'along' | 'shown'> & Partial<Pick<LogEntry, 'approved' | 'askedFrom'>>

export const decidesOf = (check: AuthorityCheck | undefined): NonNullable<AuthorityCheck['decides']> => {
  if (check?.decides === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'DECIDES_NOT_LOADED' })
  return check.decides
}

/** With what the statements of a proposal are judged: an entry's own have none of it. */
export interface Decided {
  /** The proposal: the rows that it makes go by its name, so that whoever votes knows them. */
  readonly proposal: string
  /** The rules of its ballots, as far as they passed. */
  readonly met: readonly RowId[]
  /** Whose people are to be asked first, where several could be. */
  readonly from?: Place
  /** It is being opened: a rule that whoever makes it meets by using a word gets its ballot too, in which their voice counts. So an app that proposes does it whatever a rule asks for. */
  readonly opens?: true
  /** The keyring of the person whom it lets in again, where that one agreed. */
  readonly keyring?: PrincipalId
}
export type Applied = AuthorityRejected | {
  readonly ok: true
  readonly registers: AuthorityRegisters
  /** The rules that have to be met besides those that are, from `/` down and then by id. */
  readonly asks: readonly RowId[]
  /** The rules that it made. */
  readonly made: readonly RowId[]
}
/** A proposal as it is opened, with the voice of whoever makes it where that counts. */
export function proposed(genesis: AuthorityGenesis, regs: AuthorityRegisters, by: PrincipalId, ballots: readonly ProposalBallot[], of: Pick<ProposalRegister, 'assertions' | 'nonce' | 'expiresAtMs' | 'fallback'>, nowMs: number, check: AuthorityCheck | undefined): ProposalRegister {
  const who = approverKey(regs, by), p: ProposalRegister = { ...of, proposer: by, proposerKey: who, at: lowestAbove(ballots.map(ballot => ballot.at)), proposedAtMs: nowMs, ballots, voices: {} }
  const state = authorityStateOf(genesis, regs), guest = decidesOf(check).isGuest(state, p, by), says = decidesOf(check).voiceRefused(state, p, by, nowMs) === null
  return { ...p, ...(guest ? { guest: true } : {}), voices: says ? { [who]: { by: [by], says: 'yes' } } : {} }
}
/** The refusal of something that takes these rules, and what to propose for it. */
export function asksFor(regs: AuthorityRegisters, rules: readonly RowId[], assertions: readonly Said[]): AuthorityRejected {
  const rows = rules.map(id => regs.rules.get(id)!), together = rows.every(row => agreesOf(row).some(enough => enough.together === true))
  return {
    ...reject('AUTHORITY_RULE_ASKS', `this takes the agreement that the rules at ${[...new Set(rows.map(row => row.at))].join(', ')} ask for: ${together ? 'have it approved in the same entry' : 'propose it'}`),
    rules, assertions: assertions.filter(isProposable), ...(together ? { together } : {}),
  }
}

/** Judge what is proposed as if `by` said it (`authority-fold.ts`). */
export type JudgeProposed = (genesis: AuthorityGenesis, regs: AuthorityRegisters, by: PrincipalId, assertions: readonly Said[], decided: Decided, entry: Stated, nowMs: number, check: AuthorityCheck | undefined) => Applied
/** How an entry lets its own author in, if it does. */
export interface Joining {
  /** Its statements without the key, the secret and the name that a join carries. */
  readonly joinParts: readonly Said[]
  /** A join, a redemption or a seat elsewhere, alone. */
  readonly selfAdmission: boolean
  /** A join together with an invitation or with seats elsewhere. */
  readonly boundRedemption: boolean
}

/** What one entry does as it is judged: what its statements have made of the registers so far, and what its author may do. Each judge goes by it, and the fold (`authority-fold.ts`) settles what is left in it. */
export class Acting {
  readonly genesis: AuthorityGenesis
  /** The registers before the entry. */
  readonly regs: AuthorityRegisters
  readonly entry: Stated
  /** The statements that are judged: all of them, but for the name and the secret that a join carries. */
  readonly ruled: readonly Said[]
  readonly nowMs: number
  readonly check: AuthorityCheck | undefined
  readonly decided: Decided | undefined
  readonly judgeProposed: JudgeProposed
  readonly joinParts: Joining['joinParts']
  readonly selfAdmission: boolean
  readonly boundRedemption: boolean
  readonly author: PrincipalId
  readonly me: string
  readonly at: number
  readonly before: AuthorityState
  readonly next: AuthorityRegisters
  readonly creatorKey: PrincipalId
  /** The rules that are met, those that it takes besides, and the rules that it made and ended. */
  readonly agreed: readonly RowId[]
  readonly asks = new Set<RowId>()
  readonly made: RowId[] = []
  readonly ended: RuleRow[] = []
  /** What the entry shows of whoever it lets in. */
  readonly evidence: Evidence[] = []
  /** The parts of it whose rights are judged: what guardians, signers and issuers decide goes by a rule of their own, between two of them. */
  readonly parts: (readonly [AuthorityRegisters, AuthorityRegisters])[] = []
  part: AuthorityRegisters
  // Key groups this fact starts an epoch of (their keys go only to members entitled now)
  /** The groups that get a new key, and who had left each as far as its author knew (`GroupEpochRegister.left`). */
  readonly rotated = new Map<string, string>()
  narrowed = false
  pendingJoin: PendingJoin | undefined
  /** An invitation redeemed together with the join before it: decided with that join, below. `given`: it gave the account its role before. */
  redeemed: { readonly inviteId: string; readonly role: string; readonly given: boolean } | undefined
  // What this fact says of seats and audiences: secrets by person (those of joins only where none counts), seats to write anew, questions
  readonly secrets = new Map<string, SeatDigests>()
  readonly offered = new Map<string, SeatDigests>()
  readonly anew = new Set<string>()
  readonly again = new Set<string>()
  readonly declared = new Map<string, AudienceQuestion | undefined>()
  // Which keys came in by this fact, and whether it changed a finality: no key that orders may be among them
  readonly enrolled = new Set<string>()
  refinalized = false
  /** Who was given something by this fact so far, by a grant or into a group. */
  readonly given = new Set<string>()
  /** Keys that this fact let in to work for somebody, and those that jobs took: no other way leads to either. */
  readonly lent = new Set<string>()
  readonly seated = new Set<PrincipalId>()
  readonly withheld: ReadonlySet<string> | null
  /** The keyrings that this entry puts in the place of one of the same scope that it takes back: new here (whose each is, the rights law looks at). */
  readonly heirs: readonly PrincipalId[]

  constructor(
    genesis: AuthorityGenesis, regs: AuthorityRegisters, entry: Stated, ruled: readonly Said[], nowMs: number, check: AuthorityCheck | undefined, decided: Decided | undefined,
    { joinParts, selfAdmission, boundRedemption }: Joining, judgeProposed: JudgeProposed,
  ) {
    this.genesis = genesis
    this.regs = regs
    this.entry = entry
    this.ruled = ruled
    this.nowMs = nowMs
    this.check = check
    this.decided = decided
    this.judgeProposed = judgeProposed
    this.joinParts = joinParts
    this.selfAdmission = selfAdmission
    this.boundRedemption = boundRedemption
    this.author = entry.by
    this.me = deviceSubjectOf(this.author)
    this.at = nowMs
    this.before = authorityStateOf(genesis, regs)
    this.next = regs.clone()
    this.next.timeMs = nowMs
    if (decided === undefined) this.next.history = bytesToHex(historyAfter(hexToBytes(regs.history), hexToBytes(entry.id)))
    this.creatorKey = genesis.creator
    this.agreed = decided?.met ?? []
    this.part = regs
    this.withheld = withheldFrom(regs, this.me)
    const replacing = new Set(ruled.flatMap(a => (a.relation === 'revoke_keyring' ? [regs.keyringScopes.get(a.principalHex)] : [])))
    this.heirs = ruled.flatMap(a => (a.relation === 'admit' && a.keyringScope !== undefined && replacing.has(a.keyringScope) && !regs.devices.has(a.principalHex) && !regs.revoked.has(a.principalHex) ? [a.principalHex] : []))
  }

  enrol(device: PrincipalId): void {
    this.next.devices.add(device)
    this.enrolled.add(deviceSubjectOf(device))
  }
  /** Take somebody's own grants and memberships. */
  takeAll(who: string): void {
    for (const [set] of memberIndex(this.next).memberOf.get(who) ?? []) {
      const direct = directGrant(set)
      if (direct !== null) this.next.grants.delete(grantKey(who, direct.role, direct.target))
      else this.next.groupMembers.delete(groupMemberKey(set, who))
    }
  }
  /** Who has what is given to `subject`: a key that acts for an account has nothing beside it, so all its person's devices have the same. */
  holderOf(subject: string): string { return subjectKind(subject) === 'device' ? personOf(this.next, subject) : subject }
  /** Whoever was removed is back once they are granted something, or put into a group, by name. */
  welcome(subject: string): void { if (subjectKind(subject) === 'account') this.next.removedPeople.delete(subject.slice('acct:'.length)) }
  /** The person whose confirmed device, or own keyring, this key is. */
  ownerOf(key: PrincipalId): string | undefined { return ownerOfKey(this.next, key) }
  /** The account whose devices the author is one of, as far as the page takes anybody's word for that. */
  accountOfAuthor(): string | undefined {
    return this.next.revoked.has(this.author) ? undefined : entersNamed(this.next) ? this.next.accounts.get(this.author) : approvedAccount(this.next, this.author)
  }
  /** Whether this log has met a key: one that is to work for somebody was never anything else here. */
  met(key: PrincipalId): boolean {
    return [this.next.devices, this.next.revoked, this.next.accounts, this.next.keyringScopes, this.next.keyringOwners, this.next.recoveryRequests].some(r => r.has(key)) || this.next.worksFor.has(deviceSubjectOf(key)) ||
    key === this.creatorKey || key === this.next.guardians?.keyringHex || this.next.guardians?.guardians.some(g => principalOf(g.principalHex) === key) === true || key in this.next.signers.proofs || ordersDomain(this.next, deviceSubjectOf(key))
  }
  /** Let `device` act for `account`. What it held itself is its person's from then on, as it would be had it been given after. */
  bind(device: PrincipalId, account: string): void {
    const [key, person] = [deviceSubjectOf(device), accountSubject(account)]
    // The usual device comes with nothing: then the index of members is not needed in the middle of the fact
    const held = this.given.has(key) || memberIndex(this.regs).memberOf.has(key) ? memberIndex(this.next).memberOf.get(key) ?? [] : []
    const seenBefore = new Map(held.flatMap(([set]) => { const m = this.next.groupMembers.get(groupMemberKey(set, key)); return m?.seen === undefined ? [] : [[set, m] as const] }))
    if (held.length > 0) this.takeAll(key)
    this.next.accounts.set(device, account)
    const later = (a: number, b: number): { readonly untilMs?: number } => (Math.max(a, b) === NEVER ? {} : { untilMs: Math.max(a, b) })
    for (const [set, until] of held) {
      const direct = directGrant(set)
      if (direct !== null) {
        const grant = { subject: person, role: direct.role, target: direct.target }, k = grantKey(person, direct.role, direct.target), own = this.next.grants.get(k)
        this.next.grants.set(k, { ...grant, ...later(until, own === undefined ? 0 : own.untilMs ?? NEVER) })
      } else if (!isOwnCohort(set)) {
        const k = groupMemberKey(set, person), own = this.next.groupMembers.get(k)
        // Of a source's group the one that lasts longer stands, with how it was seen
        const seen = seenBefore.get(set)
        if (seen !== undefined) { if (own === undefined || until > (own.untilMs ?? NEVER)) this.next.groupMembers.set(k, { ...seen, member: person }) }
        else this.next.groupMembers.set(k, { group: set, member: person, ...later(until, own === undefined ? 0 : own.untilMs ?? NEVER) })
      }
    }
  }
  /** Put out somebody who was there before the takeover of this step: what they have stays on the log, since they can still take the page back. */
  putOut(step: string, device: PrincipalId): void {
    const taken = this.next.takeovers.get(step)!
    this.next.revoked.set(device, { byHex: this.author, atMs: this.nowMs, keys: 0 })
    this.next.takeovers.set(step, { ...taken, out: [...new Set([...taken.out, device])].sort() })
  }
  removeDevice(device: PrincipalId): void {
    const subject = deviceSubjectOf(device)
    for (const [step, taken] of this.next.takeovers) if (taken.older.includes(device)) {
      if (!taken.older.includes(this.author)) { this.putOut(step, device); return }
      this.next.takeovers.set(step, { ...taken, older: taken.older.filter(key => key !== device), out: taken.out.filter(key => key !== device) })
    }
    // A removed key counts as one that was a device, so a key that orders cannot be removed this way: its rule is replaced
    this.enrol(device)
    this.next.revoked.set(device, { byHex: this.author, atMs: this.nowMs, keys: 1 })
    const owner = this.next.keyringOwners.get(device), scope = this.next.keyringScopes.get(device)
    if (owner?.accountId !== undefined && scope !== undefined) {
      this.next.removedKeyrings.set(device, { ...owner, accountId: owner.accountId, scope, removedByHex: this.author, removedAtMs: this.nowMs })
    }
    this.next.wrapKeys.delete(device)
    this.next.hostKeys.delete(device)
    this.next.keyringScopes.delete(device)
    this.next.keyringOwners.delete(device)
    this.next.settledJoins.delete(device)
    this.next.confirmedBy.delete(device)
    // What came in through a removed keyring counts from then on as come in through the one that let the keyring in
    const via = this.next.returned.get(device)
    this.next.returned.delete(device)
    if (via !== undefined) for (const [k, r] of this.next.returned) if (r.keyringHex === device) this.next.returned.set(k, { ...r, keyringHex: via.keyringHex })
    this.next.joinRequests.delete(device)
    this.next.recoveryRequests.delete(device)
    this.next.displayNames.delete(displayNameKey(device, undefined))
    // A removed key keeps no grant and no membership: re-admitting it starts from nothing
    this.takeAll(subject)
  }
  /** The devices of an account that weren't removed, in the order of their ids. */
  devicesOf(who: string): PrincipalId[] {
    return [...(memberIndex(this.next).devices.get(who)?.keys() ?? [])].map(principalOfSubject).filter(d => !this.next.revoked.has(d)).sort()
  }
  isKeyring(device: PrincipalId): boolean { return this.next.guardians?.keyringHex === device }
  // An organization is its account's, on all its devices: the latest sign-in says which it is in
  setOrganizations(account: string, groups: readonly string[]): void {
    if (groups.length > 0) this.next.joinGroups.set(account, groups)
    else this.next.joinGroups.delete(account)
  }
  putGrant(subject: string, role: string, target: string, untilMs?: number): void {
    const k = grantKey(subject, role, target)
    this.given.add(subject)
    this.next.grants.set(k, { subject, role, target, ...(untilMs !== undefined ? { untilMs } : {}) })
    // What an account gets here replaces what every signed-in account may do: without `read` it reads no more
    if (target === PAGE && subjectKind(subject) === 'account' && this.next.roleDefs.get(role)?.caps.includes('read') !== true) this.narrowed = true
  }
  signedInWith(account: string, groups: readonly string[]): void { for (const g of new Set([...groups, ...this.regs.joinGroups.get(account) ?? []])) this.evidence.push({ kind: 'in', subject: accountSubject(account), set: orgSubject(g) }) }
  /** Why the author can't do what a statement takes: `AUTHORITY_UNCONFIRMED` where only a host's word says whose key it is, and that person may. */
  refusal(key: PrincipalId, cap: string, target: string): 'AUTHORITY_UNCONFIRMED' | 'AUTHORITY_UNAUTHORIZED' {
    const subject = deviceSubjectOf(key), person = actsAs(this.before, subject)
    return withheldFrom(this.regs, subject)?.has(cap) === true && person !== null && person !== subject && can(this.before, person, cap, target, this.at) ? 'AUTHORITY_UNCONFIRMED' : 'AUTHORITY_UNAUTHORIZED'
  }
  /** Until when the author may do this by the rules that are met, and which others it takes. What is asked of a key group goes by all that it opens, and of a circle by who is in it. */
  allowed(taken: Taken): { readonly until: number; readonly asks: readonly RowId[] } {
    const { word, target } = taken, group = target.startsWith('keys:') ? target.slice('keys:'.length) : null
    if (group !== null && (isCircle(group) || bossOf(this.before, this.me) !== undefined) && !can(this.before, this.me, word, target, this.at)) return { until: NOT_HELD, asks: [] }
    return group !== null && isCircle(group) ? { until: NEVER, asks: [] } : mayTake(this.before, this.me, taken, this.at, this.agreed, this.decided?.from, this.decided?.opens)
  }
  /** Whether the author has this without anybody else. */
  holds(word: string, target: string = PAGE): boolean { const { until, asks } = this.allowed({ word, target, acts: [] }); return asks.length === 0 && until !== NOT_HELD && this.at <= until }
  /** Null: the author may do this, or may once the rules agree that are noted for it. */
  need(word: string, target: string, what: string, acts: readonly string[] = []): AuthorityRejected | null {
    const { until, asks: takes } = this.allowed({ word, target, acts })
    for (const id of takes) this.asks.add(id)
    if (takes.length > 0 || (until !== NOT_HELD && this.at <= until)) return null
    const sealing = rulesFor(this.before, { word, target, acts }).find(sealed)
    return sealing !== undefined ? reject('AUTHORITY_SEALED', `${what}: ${[word, ...acts].find(name => sealing.may.includes(name)) ?? word} at ${sealing.at} is sealed`)
      : reject(this.refusal(this.author, word, target), `${what} needs ${word}${target === PAGE ? '' : ` on ${target}`}`)
  }
  /** The same for all that a statement takes by the one table (`authority-acts.ts`). */
  takes(a: Said, what: string): AuthorityRejected | null {
    for (const { word, target, acts } of takenBy(a, this.next, this.regs)!) {
      const refused = this.need(word, target, what, acts)
      if (refused !== null) return refused
    }
    return null
  }
  /** A rule holds no longer. What was proposed under it, or to end it, goes, and nothing else does. */
  endRule(id: RowId): boolean {
    const row = this.next.rules.get(id)
    if (row === undefined) return false
    this.next.endRule(id)
    this.ended.push(row)
    for (const [key, p] of [...this.next.proposals]) if (p.ballots.some(ballot => ballot.rule === id) || p.assertions.some(a => (a.relation === 'rule' && a.instead === id) || (a.relation === 'end' && a.id === id))) this.next.proposals.delete(key)
    return true
  }
  /** Whether the author has all that somebody has, for good or for now. */
  equals(subject: string, forGood = false): boolean {
    return lacksOf(this.before, subject, this.at, (cap, target) => (can(this.before, this.me, cap, target, this.at) || this.holds(cap, target)) && (!forGood || rightUntil(this.before, this.me, cap, target) === NEVER)) === null
  }
  /** Whether the author may let in `key`. Who puts a keyring of their own in the place of another lets nobody in: the rights law looks at that alone (act `renew`). */
  letting(key: PrincipalId, what: string): AuthorityRejected | null { return this.heirs.includes(key) ? null : this.need('admit', PAGE, what) }
  agrees(keyring: PrincipalId): void {
    const owner = this.next.keyringOwners.get(keyring)
    if (owner !== undefined && owner.agreed !== true) this.next.keyringOwners.set(keyring, { ...owner, agreed: true })
  }
  decides(): NonNullable<AuthorityCheck['decides']> { return decidesOf(this.check) }
}
