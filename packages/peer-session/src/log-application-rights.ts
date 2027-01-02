import { askedRight, mayBy, mayWithout, type AskingRight } from './asked-right.js'
import { personOf, workerOf } from './authority-members.js'
import type { AudienceQuestion } from './authority-seats.js'
import { admitAs, admitKeyringAs, pageRoleOf } from './authority-asked.js'
import { deviceSubjectOf, validDisplayName } from './authority-values.js'
import {
  displayNameKey, type GrantRegister, type GroupMemberRegister, type InviteRegister, type JoinRequest, type KeyringOwner, type RemovedKeyring,
  type ReturnRegister, type WorksFor,
} from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { LogAuthorityWriter } from './log-application-authority.js'
import type { LogDevices } from './log-application-devices.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { DomainLogGenesis, LogPrincipalIdentity, LogSession } from './log-session.js'
import { ANYONE, PAGE, fromOf, type RoleDefinition } from '@chronolog/authority'
import { principalOf, type PrincipalId } from '@chronolog/canonical'

/** Somebody by their seat in a log this one goes by: what this one calls that log, and the seat's number there. */
export type SeatOfPerson = readonly [source: string, seat: number]

export interface LogMember {
  readonly principalHex: PrincipalId
  /** The page role whose every capability it holds there (`pageRoleOf`), for display; null: none fits. */
  readonly role: string | null
  readonly accountId?: string
  /** A keyring's scope (`enrollKeyring`): what it is kept for. A keyring has no `accountId`. */
  readonly keyringScope?: string
  /** Whom it works for, where it is a key with a limit or a job's (`admitLimited`, `jobs`). A key with a limit has no `accountId`. */
  readonly worksFor?: WorksFor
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

/** Somebody as the authority names them: a key or its id, in hex, becomes `pid:<id>`. */
export function subjectOf(subject: string): string {
  return /^(?:[0-9a-f]{2}){32,}$/u.test(subject) ? deviceSubjectOf(subject) : subject
}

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

/** Who is on the page and what they may: members, grants, roles, groups, bans and invitations. */
export class LogRights {
  readonly #parts: LogRightsParts
  readonly #session: LogSession

  constructor(parts: LogRightsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /**
   * Whether somebody has `word` at a place: one of `LOG_WORDS`, one that the log declares (`<ns>.<name>`), or `do:<command>`. `at` is a topic by its name, `/`
   * for the whole page (the default), or `topic:`, `branch:`, `keys:` with a name; `who` a key or its id (default: this device). It is what the log goes by
   * when it takes a write there, and throws at a word that the log doesn't know (`capability:unknown`). What a command needs says `needOf`.
   */
  can(word: string, asking?: AskingRight): boolean {
    const asked = askedRight(asking, this.#parts.identity.id), whoMay = this.#session.authority?.whoMay(Number.MAX_SAFE_INTEGER)
    return whoMay === undefined ? mayWithout(false, word) : mayBy(whoMay, word, asked)
  }

  /** All words of somebody at a place, sorted (`can`). */
  rights(asking?: AskingRight): readonly string[] {
    const { at, who } = askedRight(asking, this.#parts.identity.id)
    return this.#session.authority?.whoMay(Number.MAX_SAFE_INTEGER).words(who, at) ?? []
  }

  /**
   * The word that `command` of `topic` needs besides `write`, as the topic's program declares it, or null. The log refuses the command without it, so with
   * `can(word, { at: topic })` a screen knows beforehand whether a button is of use.
   */
  needOf(topic: string, command: string): Promise<string | null> {
    return this.#session.needOf(topic, command)
  }

  /** Whether somebody is in: they have any word on the whole page. */
  isMember(principalHex: string = this.#parts.identity.id): boolean {
    return this.rights({ who: principalHex }).length > 0
  }

  /** The log's members as this device folded its authority. */
  members(): readonly LogMember[] {
    const view = this.#session.authority
    if (view === null) return []
    const at = view.latest(), { words } = view.whoMay(Number.MAX_SAFE_INTEGER)
    const out: LogMember[] = [], seats = new Map<string, Map<string, SeatOfPerson>>(), places = new Map<string, string>()
    for (const { group, member, seen, replaces } of at.registers.groupMembers.values()) if (seen !== undefined) {
      if (replaces !== undefined) places.set(member, replaces)
      const { source } = fromOf(group)!
      seats.set(member, (seats.get(member) ?? new Map<string, SeatOfPerson>()).set(`${source}/${seen.seat}`, [source, seen.seat]))
    }
    for (const principalHex of view.members(Number.MAX_SAFE_INTEGER)) {
      const accountId = at.registers.accounts.get(principalHex)
      const keyringScope = at.registers.keyringScopes.get(principalHex)
      const displayName = at.registers.displayNames.get(displayNameKey(principalHex, accountId))
      const worksFor = workerOf(at.registers, principalHex), from = seats.get(personOf(at.registers, deviceSubjectOf(principalHex)))
      out.push({
        principalHex,
        role: pageRoleOf(this.authorityGenesis_, at.registers, principalHex),
        ...(accountId !== undefined ? { accountId } : {}),
        ...(keyringScope !== undefined ? { keyringScope } : {}),
        ...(worksFor !== undefined ? { worksFor } : {}),
        ...(at.registers.keyringOwners.has(principalHex) ? { keyringOwner: at.registers.keyringOwners.get(principalHex)! } : {}),
        ...(at.registers.settledJoins.get(principalHex) === false ? { attested: true as const } : {}),
        ...(at.registers.returned.has(principalHex) ? { returned: at.registers.returned.get(principalHex)! } : {}),
        ...(from !== undefined ? { seats: [...from.values()] } : {}),
        ...(places.has(deviceSubjectOf(principalHex)) ? { replaces: places.get(deviceSubjectOf(principalHex))! } : {}),
        ...(/^agent:./u.test(at.registers.accountOf(principalHex) ?? '') ? { agent: true as const } : {}),
        capabilities: words(principalHex, PAGE),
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

  /** The role approving a waiting device grants unless the approver names one: its invite's, else the page's default (null: none). */
  requestedRole_(request: JoinRequest): string | null {
    // A key with a limit comes in with that
    return request.limit !== undefined || request.signIn !== undefined ? null : request.role ?? this.defaultRole
  }

  get authorityGenesis_(): ReturnType<typeof authorityGenesisOf> {
    return authorityGenesisOf(this.#parts.genesis)
  }

  /** Every grant on the page as this device folded its authority: subject, role, target and until. */
  grants(): readonly GrantRegister[] {
    return [...(this.#session.authority?.latest().registers.grants.values() ?? [])]
  }

  /**
   * Grant `role` on `target` (the page by default; `keys:`, `branch:`, `topic:`) to
   * `subject`: a key (`pid:<id>`, or the key or its id in hex), `acct:<id>`, a group (`grp:`), the keyrings
   * of a scope (`keyring:<scope>`, `enrollKeyring`), `@anyone`, `@signed-in` or an attested
   * organization group (`org:<kind>:<id>`). Needs `admit` on the target
   * and every capability of the role there; `untilMs` lapses it at that authority time. A grant that
   * narrows who reads a key group rotates its key.
   */
  async grant(params: { readonly subject: string; readonly role: string; readonly target?: string; readonly untilMs?: number }): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'grant', subject: subjectOf(params.subject), role: params.role, target: params.target ?? PAGE, ...(params.untilMs !== undefined ? { untilMs: params.untilMs } : {}) }])
    await this.#parts.delivery.handOnKeys_()
  }

  /** Revoke a grant (needs what granting it needs); key groups it let read rotate. */
  async revokeGrant(params: { readonly subject: string; readonly role: string; readonly target?: string }): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'revoke_grant', subject: subjectOf(params.subject), role: params.role, target: params.target ?? PAGE }])
    await this.#parts.groups.rotateStale_()
    await this.#parts.delivery.handOnKeys_()
  }

  /** The page's roles: the standard five as the page holds them now, and any it defined. */
  roles(): readonly RoleDefinition[] {
    return [...(this.#session.authority?.latest().registers.roleDefs.values() ?? [])]
  }

  /** Define or change a role (`caps` its capabilities; needs `govern` and each of them), or delete an unused one (`null`). */
  async defineRole(name: string, def: { readonly label: string; readonly caps: readonly string[] } | null): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'role', name, ...(def === null ? { label: '', caps: null } : { label: def.label, caps: [...def.caps] }) }])
  }

  /** Members of named groups (`grp:<name>`), each with its expiry if any. */
  groupMembers(): readonly GroupMemberRegister[] {
    return [...(this.#session.authority?.latest().registers.groupMembers.values() ?? [])]
  }

  /** Add `member` (a subject, or a group) to `group` (needs `admit` and to dominate the group). */
  async addGroupMember(group: string, member: string, options: { readonly untilMs?: number } = {}): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'group_member', group, member: subjectOf(member), ...(options.untilMs !== undefined ? { untilMs: options.untilMs } : {}) }])
    await this.#parts.delivery.handOnKeys_()
  }

  /** Remove `member` from `group`; key groups it read through the group rotate. */
  async removeGroupMember(group: string, member: string): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'group_member', group, member: subjectOf(member), remove: true }])
    await this.#parts.groups.rotateStale_()
    await this.#parts.delivery.handOnKeys_()
  }

  /**
   * The role anyone holds on the page (a grant to `ANYONE`, `@anyone`; `join({ open: true })` makes a device
   * known so it gets keys), or null when the page is not open.
   */
  get openRole(): string | null {
    return this.grants().find(g => g.subject === ANYONE && g.target === PAGE)?.role ?? null
  }

  /**
   * Open the page to anyone as `role` (`reader`, `writer`, ...), or close it (`null`): one grant to
   * `@anyone` replaces the last. Needs `admit` and the role's capabilities; closing rotates key groups.
   */
  async setOpenRole(role: string | null): Promise<void> {
    const held = this.grants().filter(g => g.subject === ANYONE && g.target === PAGE && g.role !== role)
    const assertions: AuthorityAssertion[] = held.map(g => ({ relation: 'revoke_grant', subject: g.subject, role: g.role, target: PAGE }))
    if (role !== null && !this.grants().some(g => g.subject === ANYONE && g.target === PAGE && g.role === role)) {
      assertions.push({ relation: 'grant', subject: ANYONE, role, target: PAGE })
    }
    if (assertions.length === 0) return
    await this.#parts.authority.say_(assertions)
    await this.#parts.groups.rotateStale_()
    await this.#parts.delivery.handOnKeys_()
  }

  /** The questions others may ask of this log, by name: the page's roles, and what its owners declared. */
  audiences(): ReadonlyMap<string, AudienceQuestion> {
    const all = this.#session.authority?.latest().registers.audiences ?? new Map<string, AudienceQuestion>()
    return new Map([...all].map(([name, { caps, target }]) => [name, { caps, target }]))
  }

  /**
   * Let others ask who holds all of `caps` on `target` (needs `govern`), or take the question back
   * (`null`). What a name asks is what everybody who relies on it relies on: declared anew for something
   * else, every right shown under it before ends. The page's roles ask for themselves.
   * One role or grant has to give all of `caps`: whoever has one by a group and another by a grant of their own is refused, though each alone holds.
   */
  async declareAudience(name: string, question: AudienceQuestion | null): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'audience', name, question }])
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
   * The role approving a waiting device grants when neither the approver nor its invite names one
   * (`approveJoin`). Null: none, so an approved device holds only what its account and the page's
   * grants give it.
   */
  get defaultRole(): string | null {
    return this.#session.authority?.latest().registers.defaultRole ?? null
  }

  /** Set the default role (needs `govern`). */
  async setDefaultRole(role: string | null): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'default_role', role }])
  }

  /** Decline a waiting device's request (needs `admit`). */
  async declineJoin(principalHex: string): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'decline_join', principalHex }])
  }

  /**
   * Admit a device and grant it `role` on the page (needs `admit` and every capability of the role:
   * an admin may make admins, only an owner makes owners). `role: null` admits the key with no grant
   * of its own: it holds what its account and the page's grants give it. A member who may read reads
   * everything written since the log began, in private domains too: for one who must not, start a new log.
   */
  async admitMember(params: { readonly principalHex: string; readonly role: string | null; readonly accountId?: string; readonly keyringScope?: string; readonly wrapKeyHex?: string }): Promise<void> {
    await this.#parts.authority.say_([
      // A keyring kept elsewhere (`keyringScope`, its wrap key below) is admitted as its own key, under no account
      ...(params.keyringScope !== undefined ? admitKeyringAs(params.principalHex, params.role, params.keyringScope) : admitAs(params.principalHex, params.role, params.accountId)),
      // A member that is not online (a keyring kept elsewhere): its wrap key in the same fact
      ...(params.wrapKeyHex !== undefined ? [{ relation: 'member_wrap_key' as const, principalHex: params.principalHex, wrapKeyHex: params.wrapKeyHex }] : []),
    ])
    await this.#parts.delivery.handOnKeys_()
    await this.#parts.devices.letSignToo_(principalOf(params.principalHex))
  }

  /**
   * Let in a key that works for a person (this device's own, unless `worksFor` names somebody else) and is none of their devices: an agent, or
   * an app on another page. It does what `grants` say (on the whole page, where they name no target) and never more than the person may, and
   * nothing is added later. Their own devices let it in, and take it back with `removeDevice`; for others it takes whoever may let people in.
   * `page` is the address of the page it is for. `members()` shows it with `worksFor`.
   */
  async admitLimited(params: {
    readonly principalHex: string; readonly grants: readonly { readonly role: string; readonly target?: string; readonly untilMs?: number }[]
    readonly page?: string; readonly worksFor?: string; readonly wrapKeyHex?: string; readonly hostKeyHex?: string
  }): Promise<void> {
    const { principalHex, page, wrapKeyHex, hostKeyHex } = params, worksFor = params.worksFor ?? this.#session.authority?.latest().registers.accounts.get(this.#parts.identity.id)
    if (worksFor === undefined) throw Object.assign(new Error('LIMITED_KEY_FOR_NOBODY: this device acts for no account'), { code: 'LIMITED_KEY_FOR_NOBODY' })
    await this.#parts.authority.say_([
      { relation: 'admit', principalHex, worksFor, ...(page !== undefined ? { page } : {}), ...(hostKeyHex !== undefined ? { hostKeyHex } : {}) },
      ...params.grants.map(({ role, target = PAGE, untilMs }) => ({ relation: 'grant' as const, subject: deviceSubjectOf(principalHex), role, target, ...(untilMs !== undefined ? { untilMs } : {}) })),
      ...(wrapKeyHex !== undefined ? [{ relation: 'member_wrap_key' as const, principalHex, wrapKeyHex }] : []),
    ])
    await this.#parts.delivery.handOnKeys_()
  }

  /**
   * Give a person (`acct:<id>`, or a key without an account) a new seat, because they lost the secret behind what they did once and for
   * good (`seatSecrets`): to whoever counts seats they are somebody new. How often is for the page to say. Nobody does it for themselves.
   */
  async newSeat(person: string): Promise<void> { await this.#parts.authority.say_([{ relation: 'new_seat', person }]) }

  async revokeInvite(inviteId: string): Promise<void> {
    await this.#parts.authority.say_([{ relation: 'revoke_invite', inviteId }])
  }

  /** The log's invitations (ids, roles, uses), as this device folded its authority. */
  invites(): readonly (InviteRegister & { readonly inviteId: string })[] {
    const at = this.#session.authority?.latest()
    return at === undefined ? [] : [...at.registers.invites].map(([inviteId, inv]) => ({ inviteId, ...inv }))
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogRightsCalls = Pick<LogRights, 'can' | 'rights' | 'needOf' | 'isMember' | 'members' | 'keyrings' | 'removedKeyrings' | 'setDisplayName' | 'grants' | 'grant' | 'revokeGrant' | 'roles' | 'defineRole' | 'groupMembers' | 'addGroupMember' | 'removeGroupMember' | 'openRole' | 'setOpenRole' | 'audiences' | 'declareAudience' | 'banned' | 'ban' | 'defaultRole' | 'setDefaultRole' | 'declineJoin' | 'admitMember' | 'admitLimited' | 'newSeat' | 'revokeInvite' | 'invites'>
