/** One entry of the authority while it is judged: what the judges (`judge-*.ts`) and the fold (`authority-fold.ts`) share. */
import {
  accountSubject, agreesOf, ANY_ORG, ANYONE, kindOf, lowestAbove, MAX_MADE, MEMBERS, MORE_ROWS, nearestName, NEVER, orgSet, OWNER, PAGE, roleMay,
  roleOf, rowIdOf, sealed, SIGNED_IN, subjectKind, type Condition, type Filled, type Made, type Place, type Power, type PowerRow, type RowId, type RuleRow, type Who,
} from '@chronolog/authority'
import { NOT_HELD, type Via } from '@chronolog/authority/rights'
import { bytesToHex, hexToBytes, principalOf, type PrincipalId } from '@chronolog/canonical'
import { FoldInterruptedError, historyAfter, type LogEntry } from '@chronolog/kernel'
import { isCircle } from '@chronolog/protocol'
import { rulesOnTheWay, takenBy, type Taken } from './authority-acts.js'
import { approvedAccount, approverKey, entersNamed, ordersDomain, ownerOfKey } from './authority-asked.js'
import { personOf } from './authority-members.js'
import {
  admissionKey, admissionOf, displayNameKey, domainPrivacyAt, givesWord, groupMemberKey, memberIndex, reject, whoAt, withheldFrom, type AuthorityRegisters, type AuthorityRejected,
  type JoinRequest, type ProposalBallot, type ProposalRegister,
} from './authority-registers.js'
import type { Said } from './authority-relations.js'
import { actsAs, authorityStateOf, can, goingBy, keepsTo, lacksOf, mayTake, rightUntil, rulesFor, viaOf, type AuthorityState, type Evidence } from './authority-rights.js'
import type { AudienceRegister, SeatDigests } from './authority-seats.js'
import type { AuthorityCheck } from './authority-sources.js'
import type { AuthorityGenesis } from './authority-statements.js'
import { deviceSubjectOf, isProposable, principalOfSubject } from './authority-values.js'

interface PendingJoin {
  readonly device: string
  readonly account: string
  readonly issuer: string
  readonly signatureHex: string
  readonly issuedAt: number
  readonly expires: number
  readonly groups: readonly string[]
}

/** What the authority goes by of an entry: its signatures and its log were checked when it was taken. */
export type Stated = Pick<LogEntry, 'id' | 'by' | 'says' | 'along' | 'shown'> & Partial<Pick<LogEntry, 'approved' | 'askedFrom'>> & {
  /** The powers that its author goes by, as its note `by` says (docs/POWERS.md §4.2). None: by any that they have. */
  readonly powers?: readonly RowId[]
}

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
  /** The keyring of the person whom it lets in again, where that one agreed. */
  readonly keyring?: PrincipalId
}
export type Applied = AuthorityRejected | {
  readonly ok: true
  readonly registers: AuthorityRegisters
  /** The rules that have to be met besides those that are, from `/` down and then by id. */
  readonly asks: readonly RowId[]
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
  /** The agent that the person makes by this sign-in, whose key is the author's: what its `agent` and its `rekey` say, which are judged with the join. */
  readonly agent?: NonNullable<JoinRequest['agent']>
}
/** An audience as it is declared: a question and where its name stands. */
export type Declared = Pick<AudienceRegister, 'may' | 'at'>
/** Sets that somebody can be in without the log having a row that puts them there. */
const OPEN_SETS: readonly string[] = [ANYONE, SIGNED_IN, MEMBERS, OWNER]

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
  readonly agentJoin: Joining['agent']
  readonly author: PrincipalId
  readonly me: string
  readonly at: number
  readonly before: AuthorityState
  readonly next: AuthorityRegisters
  readonly creatorKey: PrincipalId
  /** The rules that are met, those that it takes besides, and what it ended. */
  readonly agreed: readonly RowId[]
  readonly asks = new Set<RowId>()
  readonly ended: RuleRow[] = []
  /** How each row came about that it writes: one object, whose `by` is known once the whole entry is judged (`madeBy`). */
  readonly made: Made
  readonly #by: RowId[] = []
  /** The ids of rows that no statement of its own writes: what an invitation, an answer or a sign-in gives (`MORE_ROWS`). */
  #more = MORE_ROWS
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
  /** An invitation redeemed together with the join before it: decided with that join, below. `given`: the account had what it gives before. */
  redeemed: { readonly inviteId: RowId; readonly gives: readonly Power[]; readonly given: boolean } | undefined
  // What this fact says of seats and audiences: secrets by person (those of joins only where none counts), seats to write anew, questions
  readonly secrets = new Map<string, SeatDigests>()
  readonly offered = new Map<string, SeatDigests>()
  readonly anew = new Set<string>()
  readonly again = new Set<string>()
  /** Audiences by full name (undefined: taken back). */
  readonly declared = new Map<string, Declared | undefined>()
  // Which keys came in by this fact, and whether it changed a finality: no key that orders may be among them
  readonly enrolled = new Set<string>()
  refinalized = false
  /** Who was given something by this fact so far, by a power or into a group. */
  readonly given = new Set<string>()
  /** Keys that this fact made an agent's or a loan's device: no other way leads to either. */
  readonly seated = new Set<PrincipalId>()
  readonly withheld: ReadonlySet<string> | null
  /** The keyrings that this entry puts in the place of one of the same scope that it takes back: new here (whose each is, the rights law looks at). */
  readonly heirs: readonly PrincipalId[]

  constructor(
    genesis: AuthorityGenesis, regs: AuthorityRegisters, entry: Stated, ruled: readonly Said[], nowMs: number, check: AuthorityCheck | undefined, decided: Decided | undefined,
    { joinParts, selfAdmission, boundRedemption, agent }: Joining, judgeProposed: JudgeProposed,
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
    this.agentJoin = agent
    this.author = entry.by
    this.me = deviceSubjectOf(this.author)
    this.at = nowMs
    this.before = goingBy(authorityStateOf(genesis, regs), this.me, entry.powers ?? [])
    this.made = { key: this.author, atMs: nowMs, by: this.#by }
    this.next = regs.clone()
    this.next.timeMs = nowMs
    if (decided === undefined) this.next.history = bytesToHex(historyAfter(hexToBytes(regs.history), hexToBytes(entry.id)))
    this.creatorKey = genesis.creator
    this.agreed = decided?.met ?? []
    this.part = regs
    this.withheld = withheldFrom(regs, this.me)
    const replacing = new Set(ruled.flatMap(a => (a.relation === 'revoke_keyring' ? [regs.keyringScopes.get(a.principalHex)] : [])))
    this.heirs = ruled.flatMap(a => (a.relation === 'admit' && a.as !== undefined && 'keyring' in a.as && replacing.has(a.as.keyring) && !regs.devices.has(a.key) && !regs.revoked.has(a.key) ? [a.key] : []))
  }

  enrol(device: PrincipalId): void {
    // (one that is let in again came about anew)
    if (!this.next.devices.has(device) || this.next.revoked.has(device)) this.next.devices.set(device, { made: this.made })
    this.enrolled.add(deviceSubjectOf(device))
  }
  /**
   * Somebody here says now whose a device is that came on a sign-in's word. So it and where that sign-in let its person in came about anew, and stay when what the service did is
   * ended (`madeSince`).
   */
  confirms(device: PrincipalId): void {
    const was = this.next.devices.get(device)?.made, person = this.holderOf(deviceSubjectOf(device))
    if (was === undefined) return
    this.next.devices.set(device, { made: this.made })
    for (const at of this.admittedAt(person)) {
      const key = admissionKey(person, at), had = this.next.admissions.get(key)!
      if (had.made.key === was.key && had.made.atMs === was.atMs) this.next.admissions.set(key, { ...had, made: this.made })
    }
  }
  /** The name of the next row that no statement writes by itself. */
  nextRow(): RowId { return rowIdOf(this.decided?.proposal ?? this.entry.id, this.#more++) }
  /** Note by which powers all of this was done, as the rights module says: the whole line of each. */
  madeBy(used: Iterable<RowId>): void { this.#by.splice(0, this.#by.length, ...[...new Set([...this.#by, ...used])].sort().slice(0, MAX_MADE)) }
  /** By which lines of powers the author may do this there, best first. None: they have the word by a rule alone, or not at all. `only`: lines with these conditions count too, and with no others. */
  via(word: string, target: string, only: readonly Condition[] = []): readonly Via[] { return viaOf(this.before, this.me, word, target, this.at, only.map(kindOf)).filter(line => keepsTo(line, only)) }

  // Names

  /** The full name of whom a statement means at a place (`whoAt`). */
  whoAt(who: Who, at: Place): Who { return whoAt(this.next, who, at) }
  /** What fills a group at a place, with the full name of the log that it means. */
  filledAt(filled: Filled, at: Place): Filled {
    return typeof filled !== 'object' || !('log' in filled) ? filled : { ...filled, log: nearestName(name => this.next.sources.has(name), filled.log, at) ?? filled.log }
  }
  /** Whether people come into a group, or into one that is in it, by a sign-in or a link alone, so that nobody here has a say over who they are. */
  #isOpen(group: Who): boolean {
    const open = new Set([group])
    for (const one of open) {
      const filled = this.next.fills.get(one)?.filled
      if (filled !== undefined && !('log' in filled)) return true
      for (const inner of memberIndex(this.next).members.get(one)?.keys() ?? []) if (subjectKind(inner) === 'group') open.add(inner)
    }
    return false
  }
  /** A power with all its names in full, or why it can't be: a role that isn't there. */
  inFull(power: Power): Power | AuthorityRejected {
    const may = new Set<string>()
    for (const one of power.may) {
      const role = roleOf(one), full = role === null ? null : nearestName(name => this.next.words.has(name), role, power.at)
      if (role !== null && full === null) return reject('AUTHORITY_MALFORMED', `there is no role ${role} at ${power.at} or above it`)
      may.add(full === null ? one : roleMay(full))
    }
    return { ...power, who: this.whoAt(power.who, power.at), may: [...may].sort() }
  }

  // Powers

  /** Whose a loan of the author is: their person's, or the key's own where nothing but a sign-in, a loan or a secret stands behind it, which has less than they have. */
  lender(): Who {
    const account = this.next.accounts.get(this.author)
    return account === undefined || this.withheld !== null || this.regs.deputies.has(this.author) || this.regs.keyringScopes.has(this.author) ? this.me : accountSubject(account)
  }
  /** Why this can't go to whom it names, by how people come into that group. */
  unfit(power: Power): AuthorityRejected | null {
    const { who } = power
    if (givesWord(this.next.words, power, 'anchor') && (who === ANYONE || who === MEMBERS || this.#isOpen(who))) return reject('AUTHORITY_ANCHOR_UNBOUNDED', `anchor goes only to keys, accounts, @owner and groups that somebody here or in another log fills, not ${who}`)
    return null
  }
  /** Why nobody can have this, whoever gives it, or null. */
  #wrong(power: Power): AuthorityRejected | null {
    const { who, at, may } = power, unfit = this.unfit(power)
    if (unfit !== null) return unfit
    if (power.endsWithPerson === true && !this.next.agents.has(who.slice('acct:'.length))) return reject('AUTHORITY_MALFORMED', `${who} is no agent, so nobody answers for it with whom this could end`)
    // Only a power that gives nothing but `read` is a read limit: one with more is what a rule without those above is for (in a public domain its read comes from above anyway)
    const reads = may.every(one => { const role = roleOf(one); return one === 'read' || (role !== null && this.next.words.get(role)!.may.join() === 'read') })
    if (reads && at !== '/' && !at.includes(' ')) {
      const limited = rulesOnTheWay(this.next, at).some(rule => rule.at !== '/' && rule.to === undefined && rule.ways.includes('here') && (rule.may.includes('*') || rule.may.includes('read')))
      if (limited && (domainPrivacyAt(this.next, this.next.domainOf(at), this.next.timeMs)?.content ?? 'public') === 'public') return reject('AUTHORITY_READ_NOT_PRIVATE', 'Make this private to limit who can read it')
    }
    return null
  }
  /**
   * Write a power, whose names are in full (`inFull`). Whether it is its author's to give or to lend is judged once the whole entry is said. `instead`: the one in whose
   * place it is put, which has ended by now. `lender`: whose loan it is, if not the author's (`lender()`).
   */
  givePower(power: Power, id: RowId, { instead, lender = this.lender() }: { readonly instead?: PowerRow; readonly lender?: Who } = {}): AuthorityRejected | null {
    const who = this.holderOf(power.who), { from } = power, of = from === undefined || from === 'me' ? undefined : this.next.powerNamed(from)
    if (from !== undefined && from !== 'me' && of === undefined) return reject('AUTHORITY_ROW_UNKNOWN', `there is no power ${from} that this could be lent from`)
    // Loans name the first of those that stood in one place: it is the name that every one after it goes by
    const row: PowerRow = {
      ...power, who, id, made: this.made, ...(of === undefined ? {} : { from: of.instead ?? of.id }), ...(from === undefined ? {} : { lender }), ...(instead === undefined ? {} : { instead: instead.instead ?? instead.id }),
    }
    const wrong = this.#wrong(row)
    if (wrong !== null) return wrong
    this.next.setPower(row)
    if (from === undefined) this.welcome(who)
    this.given.add(who)
    // What somebody is given by name takes the place of what those without anything have there: without `read` they read no more
    if (subjectKind(who) === 'account' && !givesWord(this.next.words, row, 'read')) this.narrowed = true
    return null
  }
  /** Give whoever comes in what an invitation (`invite`) or an answer says, with names in full: each a power of theirs, and where it stands they are in. */
  giveGuest(gives: readonly Power[], who: Who, invite?: RowId): AuthorityRejected | null {
    // So what came by an invitation goes with it, and with what that was written by (`madeSince`)
    if (invite !== undefined) this.madeBy([invite, ...this.next.invites.get(invite)?.made.by ?? []])
    for (const power of gives) { const wrong = this.givePower({ ...power, who }, this.nextRow()); if (wrong !== null) return wrong }
    return null
  }
  /** A power holds no longer. What was lent from it has nothing any more, and nobody is told: those rows stay. What was proposed to end it goes. */
  endPower(id: RowId): boolean {
    if (!this.next.powers.has(id)) return false
    this.next.endPower(id)
    this.#dropProposals(id, () => false)
    return true
  }
  /**
   * Whether `power` would hang on `old`, in whose place it is put, and on nothing else: by the one that it is lent from, or by all that its lender has. Worked out
   * over what was there before the entry.
   */
  hangsOn(power: Power, old: RowId): boolean {
    if (power.from === undefined) return false
    const { regs } = this, seen = new Set<RowId>()
    const waiting: PowerRow[] = [], above = ({ from }: Pick<Power, 'from'>, lender: Who | undefined): void => {
      if (from !== 'me') { const of = regs.powerNamed(from!); if (of !== undefined) waiting.push(of); return }
      // (a proof can fill a group, and a group can be in another)
      const orgs = regs.joinGroups.get(lender!.slice('acct:'.length)) ?? [], sets = new Set<string>([lender!, ...OPEN_SETS, ...orgs.map(orgSet), ...(orgs.length > 0 ? [ANY_ORG] : [])])
      for (const set of sets) for (const [into] of memberIndex(regs).memberOf.get(set) ?? []) sets.add(into)
      for (const who of sets) waiting.push(...regs.powersOf(who))
    }
    let met = false
    above(power, this.lender())
    for (let row = waiting.pop(); row !== undefined; row = waiting.pop()) {
      if (row.id === old) { met = true; continue }
      if (seen.has(row.id)) continue
      seen.add(row.id)
      if (row.from === undefined) return false
      above(row, row.lender)
    }
    return met
  }

  // Who is in

  /** Somebody is let in at a place. `tie`: by this loan, and for as long as it lets them (`Power.tied`). */
  admitAt(who: Who, at: Place, tie?: RowId): void {
    const key = admissionKey(who, at), had = this.next.admissions.get(key)
    if (had === undefined || (had.tie !== undefined && tie === undefined)) this.next.admissions.set(key, { made: this.made, ...(tie === undefined ? {} : { tie }) })
  }
  /** The places where somebody was let in by a row of their own. */
  admittedAt(who: Who): readonly Place[] { return [...this.next.admissions.keys()].map(admissionOf).filter(a => a.who === who).map(a => a.at) }
  /** Take what somebody was given and lent by name, their memberships and where they were let in. */
  takeAll(who: string): void {
    for (const { id } of this.next.powersOf(who)) this.endPower(id)
    for (const [set] of memberIndex(this.next).memberOf.get(who) ?? []) if (this.next.groupMembers.has(groupMemberKey(set, who))) this.next.groupMembers.delete(groupMemberKey(set, who))
    for (const at of this.admittedAt(who)) this.next.admissions.delete(admissionKey(who, at))
  }
  /** Who has what is given to `subject`: a key that acts for an account has nothing beside it, so all its person's devices have the same. */
  holderOf(subject: string): string { return subjectKind(subject) === 'device' ? personOf(this.next, subject) : subject }
  /** Whoever was removed is back once they are given something, or put into a group, by name. */
  welcome(subject: string): void { if (subjectKind(subject) === 'account') this.next.removedPeople.delete(subject.slice('acct:'.length)) }
  /** The person whose confirmed device, or own keyring, this key is. */
  ownerOf(key: PrincipalId): string | undefined { return ownerOfKey(this.next, key) }
  /** The account whose devices the author is one of, as far as the page takes anybody's word for that. */
  accountOfAuthor(): string | undefined {
    return this.next.revoked.has(this.author) ? undefined : entersNamed(this.next) ? this.next.accounts.get(this.author) : approvedAccount(this.next, this.author)
  }
  /** Whether this log has met a key: an agent's, or one that a loan makes somebody's, was never anything else here. */
  met(key: PrincipalId): boolean {
    return [this.next.devices, this.next.revoked, this.next.accounts, this.next.keyringScopes, this.next.keyringOwners, this.next.recoveryRequests, this.next.deputies].some(r => r.has(key)) || [...this.next.agents.values()].some(agent => agent.key === key || agent.former?.includes(key) === true) ||
    key === this.creatorKey || key === this.next.guardians?.keyringHex || this.next.guardians?.guardians.some(g => principalOf(g.principalHex) === key) === true || key in this.next.signers.proofs || ordersDomain(this.next, deviceSubjectOf(key))
  }
  /** Let `device` act for `account`. What it had itself is its person's from then on, as it would be had it been given after: under the same ids, so what was lent from it goes on. */
  bind(device: PrincipalId, account: string): void {
    const [key, person] = [deviceSubjectOf(device), accountSubject(account)]
    this.next.accounts.set(device, account)
    for (const power of this.next.powersOf(key)) this.next.setPower({ ...power, who: person })
    // The usual device comes with nothing: then the index of members is not needed in the middle of the fact
    if (!this.given.has(key) && !this.regs.devices.has(device) && !memberIndex(this.regs).memberOf.has(key)) return
    for (const [set] of memberIndex(this.next).memberOf.get(key) ?? []) {
      const had = this.next.groupMembers.get(groupMemberKey(set, key)), own = this.next.groupMembers.get(groupMemberKey(set, person))
      if (had === undefined) continue
      this.next.groupMembers.delete(groupMemberKey(set, key))
      // Of the two the one that lasts longer stands, in a source's group with how it was seen
      if (own === undefined || (had.until ?? NEVER) > (own.until ?? NEVER)) this.next.groupMembers.set(groupMemberKey(set, person), { ...had, member: person })
    }
    // (and the invitations that it took)
    for (const [id, invite] of [...this.next.invites]) if (invite.redeemers.includes(key)) this.next.invites.set(id, { ...invite, redeemers: [...new Set(invite.redeemers.map(who => (who === key ? person : who)))] })
    for (const at of this.admittedAt(key)) {
      const { tie } = this.next.admissions.get(admissionKey(key, at))!
      this.next.admissions.delete(admissionKey(key, at))
      this.admitAt(person, at, tie)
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
    // (it has the keys of the groups that it read, by whatever statement it goes)
    this.narrowed = true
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
    this.next.deputies.delete(device)
    // An agent whose key is taken rests until it has another
    const id = this.next.accounts.get(device), agent = id === undefined ? undefined : this.next.agents.get(id)
    if (agent?.key === device) this.next.agents.set(id!, { ...agent, key: null, former: [...new Set([...agent.former ?? [], device])].sort() })
    // What came in through a removed keyring counts from then on as come in through the one that let the keyring in
    const via = this.next.returned.get(device)
    this.next.returned.delete(device)
    if (via !== undefined) for (const [k, r] of this.next.returned) if (r.keyringHex === device) this.next.returned.set(k, { ...r, keyringHex: via.keyringHex })
    this.next.joinRequests.delete(device)
    this.next.recoveryRequests.delete(device)
    this.next.displayNames.delete(displayNameKey(device, undefined))
    // A removed key keeps no power and no membership: re-admitting it starts from nothing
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
  signedInWith(account: string, groups: readonly string[]): void { for (const g of new Set([...groups, ...this.regs.joinGroups.get(account) ?? []])) this.evidence.push({ kind: 'in', subject: accountSubject(account), set: orgSet(g) }) }
  /** Why the author can't do what a statement takes: `AUTHORITY_UNCONFIRMED` where only a host's word says whose key it is, and that person may. */
  refusal(key: PrincipalId, cap: string, target: string): 'AUTHORITY_UNCONFIRMED' | 'AUTHORITY_UNAUTHORIZED' {
    const subject = deviceSubjectOf(key), person = actsAs(this.before, subject)
    return withheldFrom(this.regs, subject)?.has(cap) === true && person !== null && person !== subject && can(this.before, person, cap, target, this.at) ? 'AUTHORITY_UNCONFIRMED' : 'AUTHORITY_UNAUTHORIZED'
  }
  /** Until when the author may do this by the rules that are met, and which others it takes. What is asked of a key group goes by all that it opens, and of a circle by who is in it. */
  allowed(taken: Taken): { readonly until: number; readonly asks: readonly RowId[] } {
    const { word, target } = taken, group = target.startsWith('keys:') ? target.slice('keys:'.length) : null
    if (group !== null && isCircle(group) && !can(this.before, this.me, word, target, this.at)) return { until: NOT_HELD, asks: [] }
    return group !== null && isCircle(group) ? { until: NEVER, asks: [] } : mayTake(this.before, this.me, taken, this.at, this.agreed, this.decided?.from)
  }
  /**
   * The line by which the author does what a statement takes, where only some of theirs are good for it: the first of these that passes what is asked there, and else the one that takes
   * the fewest others to agree, whose rules are noted. A rule that another line of theirs meets is not met by that for this one. Null: none of these passes, whoever agrees.
   */
  lineFor(taken: Taken, lines: readonly Via[]): Via | null {
    if (this.regs.rules.size === 0) return lines[0] ?? null
    let best: { readonly line: Via; readonly asks: readonly RowId[] } | undefined
    for (const line of lines) {
      const { until, asks } = mayTake(this.before, this.me, taken, this.at, this.agreed, this.decided?.from, line.links)
      if (asks.length === 0 && until !== NOT_HELD && this.at <= until) return line
      if (asks.length > 0 && (best === undefined || asks.length < best.asks.length)) best = { line, asks }
    }
    for (const id of best?.asks ?? []) this.asks.add(id)
    return best?.line ?? null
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
      : reject(this.refusal(this.author, word, target), `${what} needs ${word}${target === PAGE ? '' : ` on ${target}`}`, { word, at: target })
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
    this.#dropProposals(id, p => p.ballots.some(ballot => ballot.rule === id))
    return true
  }
  #dropProposals(id: RowId, also: (p: ProposalRegister) => boolean): void {
    for (const [key, p] of [...this.next.proposals]) if (also(p) || p.assertions.some(a => ((a.relation === 'rule' || a.relation === 'power') && a.instead === id) || (a.relation === 'end' && 'id' in a && a.id === id))) this.next.proposals.delete(key)
  }
  /** Whether the author has all that somebody has, for good or for now. */
  equals(subject: string, forGood = false): boolean {
    return lacksOf(this.before, subject, this.at, (cap, target, only) => ((can(this.before, this.me, cap, target, this.at) || this.holds(cap, target)) && (!forGood || rightUntil(this.before, this.me, cap, target) === NEVER)) ||
      (only.length > 0 && this.via(cap, target, only).some(({ until }) => !forGood || until === NEVER))) === null
  }
  /** Whether the author may let in `key`. Who puts a keyring of their own in the place of another lets nobody in: the rights law looks at that alone (act `renew`). */
  letting(key: PrincipalId, what: string): AuthorityRejected | null { return this.heirs.includes(key) ? null : this.need('admit', PAGE, what) }
  agrees(keyring: PrincipalId): void {
    const owner = this.next.keyringOwners.get(keyring)
    if (owner !== undefined && owner.agreed !== true) this.next.keyringOwners.set(keyring, { ...owner, agreed: true })
  }
  decides(): NonNullable<AuthorityCheck['decides']> { return decidesOf(this.check) }
}
