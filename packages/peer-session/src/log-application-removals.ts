import { inCircle } from './circles.js'
import { cameInThrough, displayNameKey, type AgentRegister, type AuthorityRegisters, type RemovedKey } from './authority-registers.js'
import { AGENT_ACCOUNT } from './asked-right.js'
import { capable } from './authority-asked.js'
import { principalOfSubject } from './authority-values.js'
import { workerOf } from './authority-members.js'
import { powerSaid } from './authority-lets-in.js'
import type { AgentKey, AuthorityAssertion, Removed } from './authority-statements.js'
import type { RemovalStands } from './early-word.js'
import { ChangeRefused, type LogAuthorityWriter } from './log-application-authority.js'
import { NO_ONE, type LogGroupKeys } from './log-application-group-keys.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LentPower, LogRights } from './log-application-rights.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { OwnChange } from './log-session-types.js'
import type { LogPrincipalIdentity, LogSession } from './log-session.js'
import { accountSubject, fromOf, rowIdOf, subjectKind, type Place, type RowId } from '@chronolog/authority'
import { principalOf, type PrincipalId } from '@chronolog/canonical'
import { isCircle } from '@chronolog/protocol'

export interface OwnRemoval extends RemovedKey {
  /** The name of whoever did it. */
  readonly name?: string
  readonly own: boolean
  readonly signs: boolean
}

const keyOfAgent = (regs: AuthorityRegisters, id: string): readonly PrincipalId[] => { const key = regs.agents.get(id)?.key ?? null; return key === null ? [] : [key] }

/** All keys of whoever is taken out of the log: their devices, keyrings, and what works for them. By a seat: of all who are in by it. */
export function keysOf(regs: AuthorityRegisters, who: Removed): readonly PrincipalId[] {
  const by = 'account' in who ? [accountSubject(who.account)] : [...regs.groupMembers.values()].flatMap(m => (m.seen?.seat === who.seat[1] && fromOf(m.group)!.source === who.seat[0] ? [m.member] : []))
  const accounts = new Set(by.flatMap(one => (subjectKind(one) === 'account' ? [one.slice('acct:'.length)] : [])))
  const works = (key: PrincipalId): boolean => { const person = workerOf(regs, key)?.person; return person != null && accounts.has(person) }
  return [...new Set([
    ...by.flatMap(one => (subjectKind(one) === 'device' ? [principalOfSubject(one)] : [])),
    ...[...regs.accounts].flatMap(([key, account]) => (accounts.has(account) || works(key) ? [key] : [])),
    ...[...regs.deputies.keys()].filter(works),
    ...[...regs.keyringOwners].flatMap(([key, { accountId }]) => (accountId !== undefined && accounts.has(accountId) ? [key] : [])),
  ])]
}

/** What `LogRemovals` works with. */
export interface LogRemovalsParts {
  readonly session: LogSession
  readonly identity: LogPrincipalIdentity
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly delivery: Pick<LogKeyDelivery, 'handOnKeys_' | 'tendSeat_'>
  readonly groups: Pick<LogGroupKeys, 'keyTime_' | 'mayStart_' | 'startEpochs_'>
  readonly rights: Pick<LogRights, 'authorityGenesis_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
}

/** An agent as `LogApplicationSession.agents` lists it: who answers for it, its key, and whom somebody asked to answer for it from now on (`offer`). */
export interface LogAgent extends AgentRegister { readonly id: string }

/** Who goes: devices, people, keyrings and the keys of agents, each with new keys for the groups they read. */
export class LogRemovals {
  readonly #parts: LogRemovalsParts
  readonly #session: LogSession

  constructor(parts: LogRemovalsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** The agents of this log (docs/POWERS.md §6.1), by their accounts. Each is somebody of its own, with the powers it was given (`powers({ who: id })`). */
  agents(): readonly LogAgent[] { return [...this.#session.authority?.latest().registers.agents ?? []].map(([id, agent]) => ({ id, ...agent })) }

  /**
   * Make an agent, or say who answers for one from now on. `id` begins with `agent:` or `mcp:`, and is its account (`acct:<id>` in a power). `person`: who answers, by account. Left out for a new one it is
   * oneself, and for one that is there whoever does already. Somebody else is asked: until they give it a key (`rekey`) the one before goes on. Null: it rests, and its key ends. `key`: its first one, or the next, which whoever
   * holds it signed (`agentKeyOf`). `lends`: what one lends it of one's own in the same act. An agent of one's own that is new is lent all that one has at `at`, unless this says less (`[]`: nothing). The answer has the ids of these.
   * It takes no right to have an agent of one's own where one is in, and `admit` to make one for somebody else.
   */
  async agent({ id, person, at = '/', page, key, lends: said }: {
    readonly id: string; readonly person?: string | null; readonly at?: Place; readonly page?: string; readonly key?: AgentKey; readonly lends?: readonly Omit<LentPower, 'to'>[]
  }): Promise<{ readonly loans: readonly RowId[] }> {
    if (!AGENT_ACCOUNT.test(id)) throw Object.assign(new Error('AGENT_ID: an agent\'s id begins with `agent:` or `mcp:`'), { code: 'AGENT_ID' })
    const regs = this.#session.authority?.latest().registers, had = regs?.agents.get(id), whose = person !== undefined ? person : had === undefined ? regs?.accounts.get(this.#parts.identity.id) : had.person
    if (whose === undefined) throw Object.assign(new Error('AGENT_FOR_NOBODY: this device acts for no account, so say who answers for the agent'), { code: 'AGENT_FOR_NOBODY' })
    const lends = said ?? (had === undefined && whose !== null && whose === regs?.accounts.get(this.#parts.identity.id) ? [{}] : [])
    const says: readonly AuthorityAssertion[] = [
      { relation: 'agent', id, person: whose, at, ...(page === undefined ? {} : { page }) },
      ...(key === undefined ? [] : [{ relation: 'rekey' as const, id, key }]),
      ...lends.map(({ from = 'me', may = ['*'], at: where = at, ...rest }): AuthorityAssertion => ({ relation: 'power', ...powerSaid({ ...rest, who: accountSubject(id), may, at: where, from }) })),
    ]
    const factId = await this.#sayWithout(says), first = says.length - lends.length
    return { loans: lends.map((_, i) => rowIdOf(factId, first + i)) }
  }

  /**
   * Give an agent another key (`agentKeyOf`), as who answers for it, or with the key it has. It keeps its account and all that it was given; where the old key doesn't sign this itself, what
   * that one lent ends. Whoever was asked to answer for it (`agent`) takes it on by this. Null: it rests without a key.
   */
  async rekey(id: string, key: AgentKey | null): Promise<void> { await this.#sayWithout([{ relation: 'rekey', id, key }]) }

  /** Say what may take out keys that read: then the groups get new ones in the same entry. Its id. */
  async #sayWithout(says: readonly AuthorityAssertion[]): Promise<string> {
    const gone = this.#session.authority === null ? NO_ONE : new Set(says.flatMap(a => this.#takesOut(a)))
    const { factId } = gone.size === 0 ? await this.#parts.authority.say_(says)
      : await this.#parts.groups.startEpochs_(gone.has(this.#parts.identity.id) ? [] : this.keyedWithout_(gone), { removed: gone, before: says })
    await this.#parts.delivery.handOnKeys_()
    return factId
  }

  /**
   * That this device was removed here, by whose key and when; null: it wasn't. Its person has to be told at once and plainly, for it may not have been them. `own`: a device of their own account
   * did it. `signs`: this one still stands among those who sign. Then its key and the recovery code are two, and bring everything back at once: a new device on the same
   * phone calls `removeDevice(byHex, { proofs: [<this device's key>, <the code>] })`.
   */
  wasRemoved(): OwnRemoval | null {
    const regs = this.#session.authority?.latest().registers, by = regs?.revoked.get(this.#parts.identity.id)
    if (regs === undefined || by === undefined) return null
    const account = regs.accounts.get(this.#parts.identity.id), theirs = regs.accounts.get(by.byHex), name = regs.displayNames.get(displayNameKey(by.byHex, theirs))
    return { ...by, ...(name === undefined ? {} : { name }), own: account !== undefined && account === theirs, signs: this.#parts.identity.id in regs.signers.devices }
  }

  /** How far the removal of a device that was removed goes by now (`Removed.stands`): it changes once somebody signs who does that for this log. */
  removalStands(principalHex: string): Promise<RemovalStands> { return this.#session.removalStands([principalOf(principalHex)]) }

  /**
   * Take a keyring back (`keyrings` lists them, with their person, device and time): its person does, from a
   * device the page approved, or an owner. It lets nobody in after this, and whom it let in without this
   * device knowing of them is out too: an approval signed before and shown only later does not count.
   */
  async revokeKeyring(principalHex: string): Promise<void> {
    await this.remove_(this.takesBack_(principalHex, true))
  }

  /** The entry that takes a keyring back. `keep`: with whom this device knows it let in; else they go, too. */
  takesBack_(principalHex: string, keep: boolean): AuthorityAssertion {
    const known = keep ? cameInThrough(this.#session.authority?.latest().registers.returned ?? new Map(), principalOf(principalHex)) : []
    return { relation: 'revoke_keyring', principalHex: principalOf(principalHex), keeps: [...known].sort() }
  }

  async remove_(removal: AuthorityAssertion, added = NO_ONE): Promise<void> {
    if (this.#session.authority === null) throw new Error('SESSION_NOT_SYNCED')
    const keys = this.goneBy_(removal)
    await this.#parts.groups.startEpochs_(this.keyedWithout_(keys), { removed: keys, before: [removal], added })
    // A device of this person's own took their secret with it
    await this.#parts.delivery.tendSeat_()
  }

  /** Whom `removal` takes out by what this device knows. Who takes a keyring back stays, though it came in by it. */
  goneBy_(removal: AuthorityAssertion): ReadonlySet<PrincipalId> {
    const gone = new Set<PrincipalId>(this.#takesOut(removal))
    if (removal.relation === 'revoke_keyring') gone.delete(this.#parts.identity.id)
    return gone
  }

  /**
   * The groups that need a new key in the same fact that takes `keys` out: each that this device may start one of (`LogGroupKeys.mayStart_`). One that
   * it cannot key stays marked stale until an entitled admitter rotates it.
   */
  keyedWithout_(keys: ReadonlySet<PrincipalId>): string[] {
    const at = this.#session.authority!.latest()
    return [...at.registers.groups].filter(([group]) => (!isCircle(group) || [...keys].some(key => inCircle(at.registers, group, key))) && capable(this.#parts.rights.authorityGenesis_, at.registers, this.#parts.identity.id, 'courier', `keys:${group}`, this.#parts.groups.keyTime_(at)) && this.#parts.groups.mayStart_(group)).map(([group]) => group)
  }

  /** Whom an assertion takes out, by what this device knows now: the devices and keyrings, or those who leave a circle. */
  #takesOut(a: AuthorityAssertion): readonly PrincipalId[] {
    const regs = this.#session.authority!.latest().registers
    switch (a.relation) {
      case 'revoke_device': return [principalOf(a.principalHex)]
      // Also whoever came in through it since, unknown to the one who takes it back
      case 'revoke_keyring': return [principalOf(a.principalHex), ...[...cameInThrough(regs.returned, principalOf(a.principalHex))].filter(hex => !a.keeps.includes(hex))]
      // Out of a place alone somebody keeps their keys, and what these read goes stale by itself
      case 'remove_person': return a.at === '/' ? keysOf(regs, a.who) : []
      case 'answer_join': return a.yes ? regs.joinRequests.get(a.key)?.signIn?.lost ?? [] : []
      case 'circle': return a.gone
      // Nobody answers for the agent, or it gets another key: the one it had ends
      case 'agent': return a.person === null ? keyOfAgent(regs, a.id) : []
      case 'rekey': return keyOfAgent(regs, a.id)
      default: return []
    }
  }

  /**
   * The changes made here that came too late are said again, with today's date and new keys (`LogSession.lateChanges`). What somebody has
   * changed since stays as it is, and what the rules no longer let this device do isn't done: its person finds both in `ownChanges`.
   */
  renewChanges_(): Promise<void> {
    return this.#renewing ??= (async () => {
      for (const { id, says, groups, moot, shown } of this.#session.lateChanges()) {
        const again = { insteadOf: id, ...(shown === undefined ? {} : { shown }) }
        if (says.length + groups.length === 0) { await this.#session.refuseChange(id, moot); continue }
        const gone = new Set(says.flatMap(a => this.#takesOut(a)))
        // A group that this device can't key any more stays marked stale for one who can
        const keyed = new Set([...groups.filter(group => this.#parts.groups.mayStart_(group)), ...(says.some(a => a.relation !== 'circle') && gone.size > 0 ? this.keyedWithout_(gone) : [])])
        try {
          if (gone.has(this.#parts.identity.id)) await this.#parts.authority.say_(says, again)
          else await this.#parts.groups.startEpochs_([...keyed], { removed: gone, before: says, added: new Set(says.flatMap(a => a.relation === 'circle' ? [...a.keepers, ...a.members] : [])), ...again })
        } catch (err) {
          if (!(err instanceof ChangeRefused)) throw err
          await this.#session.refuseChange(id, { code: err.code, reason: err.reason })
        }
      }
    })().finally(() => { this.#renewing = null })
  }

  #renewing: Promise<void> | null = null

  /** The changes of the page's authority made on this device that aren't in force for everybody yet, or never will be: what a page shows as waiting (`OwnChange`). */
  ownChanges(): readonly OwnChange[] { return this.#session.ownChanges() }

  /** The person has seen that a change of theirs has no effect: `ownChanges` no longer names it. */
  async dismissChange(id: string): Promise<void> { await this.#session.dismissChange(id); this.#parts.status.emit_() }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogRemovalsCalls = Pick<LogRemovals, 'agents' | 'agent' | 'rekey' | 'wasRemoved' | 'removalStands' | 'revokeKeyring' | 'ownChanges' | 'dismissChange'>
