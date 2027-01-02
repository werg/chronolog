import { askedRight, isInWith, mayBy, mayWithout, subjectOf, type AskingRight } from './asked-right.js'
import { personOf, workerOf } from './authority-members.js'
import type { AudienceRegister } from './authority-seats.js'
import { authorityPrincipals, isAgentAccount, isJoined, pageRoleOf } from './authority-asked.js'
import { deviceSubjectOf, principalOfSubject, validDisplayName } from './authority-values.js'
import { lettingIn, powerSaid, sorted, usualGift, type Gift } from './authority-lets-in.js'
import {
  displayNameKey, memberIndex, type AgentRegister, type AuthorityRegisters, type GroupMemberRegister, type InviteRegister, type KeyringOwner, type RemovedKeyring, type ReturnRegister,
} from './authority-registers.js'
import type { AdmittedAs, AuthorityAssertion } from './authority-statements.js'
import { madeSince } from './judge-powers.js'
import { InlineGroups, type SaidWho } from './inline-groups.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { LogAuthorityWriter } from './log-application-authority.js'
import type { LogDevices } from './log-application-devices.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { Approver } from './log-approver.js'
import { wordsKnown } from './authority-rights.js'
import { withApproval } from './log-session-changes.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { DomainLogGenesis, LogPrincipalIdentity, LogSession } from './log-session.js'
import { SessionError } from './operation-error.js'
import {
  accountSubject, isAtOrBelow, isKind, MAX_LOANS, NEVER, PAGE, fromOf, placeOfNamed, rowIdOf, setOf, subjectKind, type EndRow, type Filled, type Made, type May, type OnlyLines, type Place, type Power, type PowerRow, type RowId, type Who,
} from '@chronolog/authority'
import { principalOf, type PrincipalId } from '@chronolog/canonical'
import { PROGRAM_WORD } from '@chronolog/protocol'

/** Somebody by their seat in a log this one goes by: what this one calls that log, and the seat's number there. */
export type SeatOfPerson = readonly [source: string, seat: number]

export interface LogMember {
  readonly principalHex: PrincipalId
  /** The page role whose every capability it holds there (`pageRoleOf`), for display; null: none fits. */
  readonly role: string | null
  readonly accountId?: string
  /** A keyring's scope (`enrollKeyring`): what it is kept for. A keyring has no `accountId`. */
  readonly keyringScope?: string
  /** Who answers for it, where it is an agent's key (null: nobody does now) or one that a loan of `device` made. The latter has no `accountId`. */
  readonly worksFor?: Pick<AgentRegister, 'person' | 'page'>
  /** Whose a keyring is, from which device and when; without `accountId` it is nobody's (`KeyringOwner`). */
  readonly keyringOwner?: KeyringOwner
  /** Its account rests on the sign-in service's word alone: nobody approved it. */
  readonly attested?: true
  /** The keyring it came in through, and when its person came back with it (`ReturnRegister`). */
  readonly returned?: ReturnRegister
  /** The seats in other logs by which it is here (docs/SHOWN.md §1). */
  readonly seats?: readonly SeatOfPerson[]
  /** The same person's lost device whose place it took by a word of their passkey or recovery code: somebody replaced a device, and nobody new came. */
  readonly replaces?: string
  /** Its account is an agent's. */
  readonly agent?: true
  /** Its words on the page, sorted. At one topic it may have others (`LogApplicationSession.rights`). */
  readonly capabilities: readonly string[]
  /** Whether its wrap key is on-log, so members can seal group keys to it. */
  readonly wrapKey: boolean
  /** The name it gave itself (`setDisplayName`), its account's when it has one. */
  readonly displayName?: string
}

/** What `LogApplicationSession.give` takes. `instead`: the power in whose place this stands, whose loans go on under it. */
export type GivenPower = Omit<Power, 'who' | 'from' | 'tied'> & { readonly who: SaidWho; readonly instead?: RowId }
/** What `LogApplicationSession.lend` takes. Left out, `from` is `me`, `may` is all there is, and `at` the whole page. */
export interface LentPower extends Partial<Omit<Power, 'who' | 'endsWithPerson'>> { readonly to: SaidWho; readonly instead?: RowId }
/** A power that was written. */
export interface LogGiven {
  /** What `end`, `instead` and a loan's `from` take. */
  readonly id: RowId
  /** Whom it names: somebody, or a group, also the one that stands for a list of people. */
  readonly who: Who
  /** What may not be meant: words that no program here declares, or a loan that gives nothing more than another one does already. */
  readonly warnings: readonly string[]
}
/** Who signs along with a change of the rights where a rule is met `together` (`LogApplicationSession.decided`). */
interface Signed { readonly approved?: Approver }
/** What `end` leaves standing that was made by what ended: programs, and what topics set. It is undone by binding or setting something else. */
export type LeftStanding = { readonly topics: readonly string[]; readonly made: Made } | { readonly settings: string; readonly made: Made }

/** What `LogRights` works with. */
export interface LogRightsParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly delivery: Pick<LogKeyDelivery, 'handOnKeys_'>
  readonly devices: Pick<LogDevices, 'letSignToo_'>
  readonly groups: Pick<LogGroupKeys, 'rotateStale_'>
}

/** Who is on the page and what they may: members, powers, roles, groups, bans and invitations (docs/POWERS.md). */
export class LogRights {
  readonly #parts: LogRightsParts
  readonly #session: LogSession

  constructor(parts: LogRightsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /**
   * Whether somebody has `word` at a place: one of `LOG_WORDS`, one that the log declares (`<ns>.<name>`), or `do:<command>`. `at` is a topic by its name, `/`
   * for the whole page (the default), or `topic:`, `branch:`, `keys:` with a name; `who` a key or its id, `acct:<id>`, an agent or a group (default: this device). It is what the
   * log goes by when it takes a write there, and throws at a word that the log doesn't know (`capability:unknown`). What a command needs says `needOf`.
   *
   * Whoever has a word may still need others to agree each time (`whoDecides`). `why` says whether they can do it alone.
   */
  can(word: string, asking?: AskingRight): boolean {
    const asked = askedRight(asking, this.#parts.identity.id), may = this.#now()
    return may === undefined ? mayWithout(false, word) : mayBy(may, word, asked)
  }
  /** What anybody may now. Undefined: nobody has read the log's authority here. */
  #now(): ReturnType<LogAuthorityView['named']> | undefined {
    const view = this.#session.authority
    return view?.named(view.latest(), this.#session.nowMs())
  }

  /**
   * What somebody's `word` at a place is narrowed to, for whoever reads the kinds in `reads` and holds what is done to them: of each line by which they have it all its narrowings
   * (`Power.only`), for `isMeant`. An empty line is the word in full, and no line is no right. A power with a kind that isn't read counts for nothing, here as in `can`, which reads none.
   *
   *     isMeant(app.only('db.read', { at: 'crm', who, reads: ['table'] }), { table: 'orders' })
   */
  only(word: string, { reads = [], ...asking }: AskingRight & { readonly reads?: readonly string[] } = {}): OnlyLines {
    const { at, who } = askedRight(asking, this.#parts.identity.id), may = this.#now()
    if (!Array.isArray(reads) || !reads.every(isKind)) throw new SessionError('capability:asking', 'capability:asking: `reads` names kinds of narrowings')
    // A word that the log doesn't know is a mistake here too
    if (may === undefined) mayWithout(false, word)
    else mayBy(may, word, { at, who })
    return may?.only(who, word, at, reads) ?? []
  }

  /** All words of somebody at a place, sorted (`can`). */
  rights(asking?: AskingRight): readonly string[] {
    const { at, who } = askedRight(asking, this.#parts.identity.id)
    return this.#now()?.words(who, at) ?? []
  }

  /**
   * The word that `command` of `topic` needs besides `write`, as the topic's program declares it, or null. The log refuses the command without it, so with
   * `can(word, { at: topic })` a screen knows beforehand whether a button is of use.
   */
  needOf(topic: string, command: string): Promise<string | null> {
    return this.#session.needOf(topic, command)
  }

  /** Whether somebody is in: they have any word on the whole page besides `device`, which everybody with an account has for themselves. */
  isMember(who: string = this.#parts.identity.id): boolean {
    return isInWith(this.rights({ who }))
  }

  /** The log's members as this device folded its authority. */
  members(): readonly LogMember[] {
    const view = this.#session.authority, may = this.#now()
    if (view === null || may === undefined) return []
    const at = view.latest()
    const out: LogMember[] = [], seats = new Map<string, Map<string, SeatOfPerson>>(), places = new Map<string, string>()
    for (const { group, member, seen, replaces } of at.registers.groupMembers.values()) if (seen !== undefined) {
      if (replaces !== undefined) places.set(member, replaces)
      const { source } = fromOf(group)!
      seats.set(member, (seats.get(member) ?? new Map<string, SeatOfPerson>()).set(`${source}/${seen.seat}`, [source, seen.seat]))
    }
    for (const principalHex of [...authorityPrincipals(at.registers)].sort()) {
      const capabilities = may.words(deviceSubjectOf(principalHex), PAGE)
      if (!isInWith(capabilities)) continue
      const accountId = at.registers.accounts.get(principalHex)
      const keyringScope = at.registers.keyringScopes.get(principalHex)
      const displayName = at.registers.displayNames.get(displayNameKey(principalHex, accountId))
      const worksFor = workerOf(at.registers, principalHex), from = seats.get(personOf(at.registers, deviceSubjectOf(principalHex)))
      out.push({
        principalHex,
        role: pageRoleOf(this.authorityGenesis_, at.registers, principalHex),
        ...(accountId !== undefined ? { accountId } : {}),
        ...(keyringScope !== undefined ? { keyringScope } : {}),
        ...(worksFor !== undefined ? { worksFor: { person: worksFor.person, ...(worksFor.page === undefined ? {} : { page: worksFor.page }) } } : {}),
        ...(at.registers.keyringOwners.has(principalHex) ? { keyringOwner: at.registers.keyringOwners.get(principalHex)! } : {}),
        ...(at.registers.settledJoins.get(principalHex) === false ? { attested: true as const } : {}),
        ...(at.registers.returned.has(principalHex) ? { returned: at.registers.returned.get(principalHex)! } : {}),
        ...(from !== undefined ? { seats: [...from.values()] } : {}),
        ...(places.has(deviceSubjectOf(principalHex)) ? { replaces: places.get(deviceSubjectOf(principalHex))! } : {}),
        ...(accountId !== undefined && isAgentAccount(at.registers, accountId) ? { agent: true as const } : {}),
        capabilities,
        wrapKey: at.registers.wrapKeys.has(principalHex),
        ...(displayName !== undefined ? { displayName } : {}),
      })
    }
    return out
  }

  /** The keyrings among the members (`enrollKeyring`), only those kept for `scope`, or of the account `accountId`, when given. */
  keyrings(options: { readonly scope?: string; readonly accountId?: string } = {}): readonly LogMember[] {
    return this.members().filter(m => m.keyringScope !== undefined && (options.scope === undefined || m.keyringScope === options.scope) &&
      (options.accountId === undefined || m.keyringOwner?.accountId === options.accountId))
  }

  /** The keyrings of the account `accountId` that were removed: whose fact did it, and when. Enrolled again, one is a member once more. */
  removedKeyrings(accountId: string): readonly (RemovedKeyring & { readonly keyringHex: PrincipalId })[] {
    return [...this.#session.authority?.latest().registers.removedKeyrings ?? []].filter(([, k]) => k.accountId === accountId)
      .map(([keyringHex, k]) => ({ keyringHex, ...k })).sort((x, y) => y.removedAtMs - x.removedAtMs || (x.keyringHex < y.keyringHex ? -1 : 1))
  }

  /**
   * Name this member for the others (`members()[].displayName`): its account's name when it
   * signed in with one (every device of the account shows it), else its key's; `null` clears it.
   * Any member names itself, and only itself.
   */
  async setDisplayName(displayName: string | null): Promise<void> {
    if (displayName !== null && !validDisplayName(displayName)) {
      throw Object.assign(new Error('DISPLAY_NAME_INVALID'), { code: 'DISPLAY_NAME_INVALID' })
    }
    await this.#parts.authority.say_([{ relation: 'display_name', displayName }])
  }

  get authorityGenesis_(): ReturnType<typeof authorityGenesisOf> {
    return authorityGenesisOf(this.#parts.genesis)
  }

  /**
   * Say something of the rights and hand on what keys it gives. Where it may take some from somebody (`less`), the key groups that they read rotate first.
   * `id`: of the row that the last statement makes.
   */
  async #say(says: readonly AuthorityAssertion[], { less = false, approved }: Signed & { readonly less?: boolean } = {}): Promise<{ readonly id: RowId }> {
    const { factId } = await this.#parts.authority.say_(says, withApproval(approved === undefined ? {} : { approved }))
    if (less) await this.#parts.groups.rotateStale_()
    await this.#parts.delivery.handOnKeys_()
    return { id: rowIdOf(factId, says.length - 1) }
  }

  /** The powers in this log (docs/POWERS.md §2): all, or those that name `who` (a key, `acct:<id>`, a group), those that reach `at`, or those made `by` a power or a key, or lent from it. */
  powers({ who, at, by }: { readonly who?: Who; readonly at?: Place; readonly by?: RowId | PrincipalId } = {}): readonly PowerRow[] {
    const all = [...this.#session.authority?.latest().registers.powers.values() ?? []], whom = who === undefined ? undefined : subjectOf(who)
    return all.filter(p => (whom === undefined || p.who === whom) && (at === undefined || isAtOrBelow(at, p.at)) && (by === undefined || p.from === by || p.made.key === by || p.made.by.includes(by)))
  }

  /**
   * Let somebody do something at a place and below it: `who` is a key (`pid:<id>`, or the key or its id in hex), `acct:<id>`, an agent, a group (`grp:<name>`, whatever fills it:
   * `fillGroup`), or `@anyone`. `may`: words, `role:<name>`, or `*`. Needs `admit` there and each of them, by a power that was
   * given and not lent. Somebody who is named comes in by it. Where a rule asks others, `decided` asks them.
   *
   * `who` takes several people too, or what fills a group. Then the same entry makes the group, `who` in the answer is its name, and the same people are the same group each time.
   *
   *     await app.give({ who: 'acct:ann', may: ['role:writer'], at: 'games/7' })
   *     await app.give({ who: ['acct:ann', 'acct:bob'], may: ['moderate'], at: 'games/7' })
   *     await app.give({ who: { signIn: true, org: 'github-org:acme' }, may: ['role:writer'] , at: '/' })
   */
  async give({ instead, ...power }: GivenPower, options: Signed = {}): Promise<LogGiven> {
    return this.#write(power, instead, options)
  }

  /**
   * Lend somebody what one may do oneself: it ends or shrinks with that. `from` `me`: whatever one has there, now and later. Or the id of one power. They may lend it on, unless `lends`
   * says how often. All else is as with `give`, also that `to` takes several people, but words are named one by one or all (`*`), and no roles.
   */
  async lend({ to, from = 'me', may = ['*'], at = '/', instead, ...rest }: LentPower, options: Signed = {}): Promise<LogGiven> {
    return this.#write({ ...rest, who: to, may, at, from }, instead, options)
  }

  /** Let an agent, a device or a person do all that one may do oneself at a place, now and later, and lend it on. It is `lend` and nothing else: that takes what is to be left out. */
  delegate(agent: SaidWho, { at = '/', ...options }: Signed & { readonly at?: Place } = {}): Promise<LogGiven> { return this.lend({ to: agent, from: 'me', may: ['*'], at }, options) }

  async #write({ who, ...said }: Omit<Power, 'who'> & { readonly who: SaidWho }, instead: RowId | undefined, options: Signed): Promise<LogGiven> {
    const regs = this.#session.authority?.latest().registers, groups = new InlineGroups(regs), plain = powerSaid(said), power: Power = { ...plain, who: groups.name(who, plain.at, 'people') }
    const warnings = [...groups.warnings, ...(regs === undefined ? [] : this.#warnings(regs, power, instead))]
    const { id } = await this.#say([...groups.says, { relation: 'power', ...(instead === undefined ? {} : { instead }), ...power }], { ...options, less: instead !== undefined })
    return { id, who: power.who, warnings }
  }

  #warnings(regs: AuthorityRegisters, power: Power, instead: RowId | undefined): readonly string[] {
    const known = wordsKnown(regs), unknown = power.may.filter(word => PROGRAM_WORD.test(word) && !known.has(word)), me = this.#parts.identity.id, account = regs.accounts.get(me)
    // A loan with a limit changes nothing beside one without it
    const mine = (p: PowerRow): boolean => p.lender === deviceSubjectOf(me) || (account !== undefined && p.lender === accountSubject(account))
    const more = power.from === undefined ? undefined : regs.powersOf(power.who).find(p => p.id !== instead && p.from === power.from && mine(p) && isAtOrBelow(power.at, p.at) &&
      (p.until ?? NEVER) >= (power.until ?? NEVER) && p.except === undefined && p.laws === undefined && p.only === undefined && p.tied === undefined && (p.lends ?? MAX_LOANS) >= (power.lends ?? MAX_LOANS) && (p.may.includes('*') || power.may.every(word => p.may.includes(word))))
    return [
      ...unknown.map(word => `no program here declares \`${word}\` yet: it means nothing until one does`),
      ...(more === undefined ? [] : [`they have all of this already by ${more.id}, so this changes nothing: name that one in \`instead\``]),
    ]
  }

  /**
   * End a power, with all that was lent from it, a rule or an invitation, by its id. Or all that came about by a power or a key since a time, by whoever had it from there: for one that was
   * stolen. What a power needs to be given it also needs to be ended, and who has it may give it up. Programs and settings stay: the answer names those that what ended had made.
   */
  async end(what: RowId | Extract<EndRow, { readonly madeBy: unknown }>, options: Signed = {}): Promise<{ readonly left: readonly LeftStanding[] }> {
    const before = this.#session.authority?.latest().registers
    const by = new Set<string>([typeof what === 'string' ? what : what.madeBy]), since = typeof what === 'string' ? 0 : what.since
    if (typeof what !== 'string' && before !== undefined) {
      const { powers, invites, devices, agents } = madeSince(before, what)
      for (const id of [...powers, ...invites, ...devices, ...[...agents].flatMap(agent => before.agents.get(agent)?.key ?? [])]) by.add(id)
    }
    await this.#say([{ relation: 'end', ...(typeof what === 'string' ? { id: what } : what) }], { ...options, less: true })
    const regs = this.#session.authority?.latest().registers, left = ({ made }: { readonly made: Made }): boolean => made.atMs >= since && (by.has(made.key) || made.by.some(id => by.has(id)))
    return {
      left: regs === undefined ? [] : [
        ...[...regs.bindings.values()].flatMap(binding => (left(binding) ? [{ topics: binding.topics, made: binding.made }] : [])),
        ...[...regs.settings].flatMap(([settings, set]) => (left(set) ? [{ settings, made: set.made }] : [])),
      ],
    }
  }

  /** What each role stands for, by its full name (`writer`, `staff@games`): those that the log began with, as they are now, and any that were defined. */
  words(): ReadonlyMap<string, readonly May[]> {
    return new Map([...this.#session.authority?.latest().registers.words ?? []].map(([name, { may }]) => [name, may]))
  }

  /** Say what the role `name` stands for, at a place and below it (needs `govern` there, and each word as if it were given to all who have the role), or that it is gone (`null`, for one that no power names). */
  async defineWords(name: string, may: readonly May[] | null, { at = '/', ...options }: Signed & { readonly at?: Place } = {}): Promise<void> {
    await this.#say([{ relation: 'words', at, name, may: may === null ? null : sorted(may) }], { ...options, less: true })
  }

  /** Everybody who is in a group by a row of their own, each with its end if any: whoever was put there, and whoever showed a seat in the log that fills it. */
  groupMembers(): readonly GroupMemberRegister[] {
    const regs = this.#session.authority?.latest().registers
    if (regs === undefined) return []
    const filledBy = new Map<string, string[]>()
    for (const [group, { filled }] of regs.fills) { const set = setOf(filled)!; filledBy.set(set, [...filledBy.get(set) ?? [], group]) }
    return [...regs.groupMembers.values()].flatMap(m => (fromOf(m.group) === null ? [m] : (filledBy.get(m.group) ?? []).map(group => ({ ...m, group }))))
  }

  /** What fills each group of this log that somebody is in, that was given something, or that is filled by more than hand (docs/POWERS.md §2.5), by full names. */
  groups(): ReadonlyMap<string, Filled> {
    const regs = this.#session.authority?.latest().registers, out = new Map<string, Filled>()
    if (regs === undefined) return out
    for (const name of [...regs.powerOf.keys(), ...this.groupMembers().flatMap(m => [m.group, m.member])]) if (subjectKind(name) === 'group') out.set(name, 'by hand')
    for (const [name, { filled }] of regs.fills) out.set(name, filled)
    return out
  }

  /**
   * Say what fills a group, besides those who were put into it by name: whoever signs in (`{ signIn: true }`, or of one organization with `org`), whoever is in an audience of another
   * log (`{ log, audience }`), or whoever has a link. `'by hand'`: nothing any more. Needs `admit` where the group stands, and the right to give all that it has. Powers and rules that name it stay as they are.
   *
   *     await app.fillGroup('grp:staff', { signIn: true, org: 'github-org:acme' })
   */
  async fillGroup(group: string, filled: Filled, { at, ...options }: Signed & { readonly at?: Place } = {}): Promise<void> {
    await this.#say([{ relation: 'group', ...groupAt(group, at), filled }], { ...options, less: true })
  }

  /** Add `member` (a subject, or a group) to `group` (needs `admit` where the group stands, and the right to give all that it has). `at`: where that is, if its name doesn't say it (`grp:staff@games`). */
  async addGroupMember(group: string, member: Who, { at, until, ...options }: Signed & { readonly at?: Place; readonly until?: number } = {}): Promise<void> {
    await this.#say([{ relation: 'group_member', ...groupAt(group, at), member: subjectOf(member), ...(until !== undefined ? { until } : {}) }], options)
  }

  /** Take `member` out of `group`; key groups it read through the group rotate. */
  async removeGroupMember(group: string, member: Who, { at, ...options }: Signed & { readonly at?: Place } = {}): Promise<void> {
    await this.#say([{ relation: 'group_member', ...groupAt(group, at), member: subjectOf(member), remove: true }], { ...options, less: true })
  }

  /** The questions others may ask of this log, by their full names: the roles at `/`, and what was declared. */
  audiences(): ReadonlyMap<string, Pick<AudienceRegister, 'may' | 'at'>> {
    return new Map([...this.#session.authority?.latest().registers.audiences ?? []].map(([name, { may, at }]) => [name, { may, at }]))
  }

  /**
   * Let others ask who has all of `may` at a place (needs `govern` there), or take the question back (`null`). What a name asks is what everybody who relies on it relies on:
   * declared anew for something else, every right shown under it before ends. The roles at `/` ask for themselves.
   * One power has to give all of `may`: whoever has one word by a group and another by a power of their own is refused, though each alone holds.
   */
  async declareAudience(name: string, may: readonly May[] | null, { at = '/', ...options }: Signed & { readonly at?: Place } = {}): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'audience', at, name, may: may === null ? null : sorted(may) }], withApproval(options))
  }

  /** Who is banned: `pid:<key id>` and `acct:<id>`. */
  banned(): ReadonlySet<string> {
    return this.#session.authority?.latest().registers.banned ?? new Set()
  }

  /**
   * Ban a key (or its id) or an account (`acct:<id>`), or lift it: whoever it names holds nothing here,
   * joins no more and uses neither signals nor direct links. Needs `moderate` or `admit`, and every
   * capability the banned one holds, an account's with those of each of its devices not removed; the
   * creator is never banned. It keeps nobody out of a page that anyone may join or write to: who is
   * banned there comes back with a new key.
   */
  async ban(subject: string, banned = true): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'ban', subject: subjectOf(subject), banned }])
  }

  /**
   * Let a key in at a place, with powers of its own, or its account's where it is a device of one (`as`). `power` lets in whom it names, so this is for a device of an account, a keyring kept
   * elsewhere, one's own key for something else (`device`), or a key that is offline: with `wrapKeyHex` it gets the page's keys at once. A member who may read reads everything written
   * since the log began, in private domains too: for one who must not, start a new log.
   *
   * Without `gives`, somebody who is new here gets `role:admin` at that place, or as much of it as this device has: to let them in with less, say so (`[{ may: ['role:reader'] }]`), and
   * `[]` gives nothing. Another device of somebody who is here gets what they have.
   */
  async admit({ key, gives, as, at = '/', wrapKeyHex, hostKeyHex, ...options }: Signed & {
    readonly key: string; readonly gives?: readonly (Omit<Gift, 'at'> & { readonly at?: Place })[]; readonly as?: AdmittedAs; readonly at?: Place; readonly wrapKeyHex?: string; readonly hostKeyHex?: string
  }): Promise<void> {
    const id = principalOf(key), isNew = as === undefined || ('account' in as && this.isNew(accountSubject(as.account)))
    const all = gives ?? (isNew && this.isNew(deviceSubjectOf(key)) ? this.usualGift(at) : [])
    await this.#say([
      ...lettingIn(key, all.map(gift => powerSaid({ at, ...gift })), as, at).map(a => (a.relation === 'admit' && hostKeyHex !== undefined ? { ...a, hostKeyHex } : a)),
      ...(wrapKeyHex !== undefined ? [{ relation: 'member_wrap_key' as const, principalHex: id, wrapKeyHex }] : []),
    ], options)
    await this.#parts.devices.letSignToo_(id)
  }

  /** What somebody gets who is let in on purpose (`usualGift`). */
  usualGift(at: Place = '/'): readonly Gift[] {
    return usualGift(this.#session.authority?.latest().registers.words.get('admin')?.may ?? [], word => word === '*' ? this.can('govern', { at }) : this.can(word, { at }), at)
  }
  /** Whether nobody here is that yet: no device of theirs was let in, and nothing was given to them by name. */
  isNew(who: Who): boolean {
    const regs = this.#session.authority?.latest().registers
    return regs === undefined || ((memberIndex(regs).devices.get(who)?.size ?? 0) === 0 && regs.powersOf(who).length === 0 && (!who.startsWith('pid:') || !isJoined(regs, principalOfSubject(who))))
  }

  /**
   * Give a person (`acct:<id>`, or a key without an account) a new seat, because they lost the secret behind what they did once and for
   * good (`seatSecrets`): to whoever counts seats they are somebody new. How often is for the page to say. Nobody does it for themselves.
   */
  async newSeat(person: string): Promise<void> { await this.#parts.authority.say_([{ relation: 'new_seat', person }]) }

  /** The log's invitations, as this device folded its authority: what each gives, to how many, and how often it was used. `end` takes one back by its id. */
  invites(): readonly (InviteRegister & { readonly inviteId: RowId })[] {
    const at = this.#session.authority?.latest()
    return at === undefined ? [] : [...at.registers.invites].map(([inviteId, inv]) => ({ inviteId, ...inv }))
  }
}

/** A group as a statement names it: by its name and where that stands. */
function groupAt(group: string, at?: Place): { readonly group: string; readonly at: Place } {
  const named = placeOfNamed(group)
  return at === undefined ? { group: named.name, at: named.at } : { group, at }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogRightsCalls = Pick<LogRights, 'can' | 'only' | 'rights' | 'needOf' | 'isMember' | 'members' | 'keyrings' | 'removedKeyrings' | 'setDisplayName' | 'powers' | 'give' | 'lend' | 'delegate' | 'end' | 'words' | 'defineWords' | 'groups' | 'fillGroup' | 'groupMembers' | 'addGroupMember' | 'removeGroupMember' | 'audiences' | 'declareAudience' | 'banned' | 'ban' | 'admit' | 'newSeat' | 'invites'>
