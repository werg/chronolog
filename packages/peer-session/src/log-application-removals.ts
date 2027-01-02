import { inCircle } from './circles.js'
import { cameInThrough, displayNameKey, type RemovedKey } from './authority-registers.js'
import { capable } from './authority-asked.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { RemovalStands } from './early-word.js'
import { ChangeRefused, type LogAuthorityWriter } from './log-application-authority.js'
import { NO_ONE, type LogGroupKeys } from './log-application-group-keys.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogRights } from './log-application-rights.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { OwnChange } from './log-session-types.js'
import type { LogPrincipalIdentity, LogSession } from './log-session.js'
import { accountSubject } from '@chronolog/authority'
import { principalOf, type PrincipalId } from '@chronolog/canonical'
import { isCircle } from '@chronolog/protocol'

export interface OwnRemoval extends RemovedKey {
  /** The name of whoever did it. */
  readonly name?: string
  readonly own: boolean
  readonly signs: boolean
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

/** Who goes: devices, people, keyrings and the keys of jobs, each with new keys for the groups they read. */
export class LogRemovals {
  readonly #parts: LogRemovalsParts
  readonly #session: LogSession

  constructor(parts: LogRemovalsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** The jobs of this log: who answers for each, the key that does it now, and whose offers wait for `setResponsible`. */
  jobs(): readonly { readonly job: string; readonly person: string | null; readonly principalHex: PrincipalId | null; readonly waiting: readonly { readonly person: string; readonly principalHex: PrincipalId }[] }[] {
    const regs = this.#session.authority?.latest().registers
    if (regs === undefined) return []
    const jobs = new Map([...regs.worksFor].flatMap(([subject, w]) => (subject.startsWith('acct:') && !regs.removedPeople.has(subject.slice(5)) ? [[subject.slice(5), w.person ?? null] as const] : [])))
    const keys = new Map([...regs.accounts].flatMap(([key, account]) => (jobs.has(account) && !regs.revoked.has(key) ? [[account, key] as const] : [])))
    const waiting = [...regs.acceptedKeys].map(([key, whole]) => { const [job, person] = key.split('\u0000') as [string, string]; return { job, person, principalHex: principalOf(whole) } })
    return [...new Set([...jobs.keys(), ...waiting.map(w => w.job)])].sort()
      .map(job => ({ job, person: jobs.get(job) ?? null, principalHex: keys.get(job) ?? null, waiting: waiting.filter(w => w.job === job).map(({ person, principalHex }) => ({ person, principalHex })) }))
  }

  /**
   * Say who answers for a job from now on (needs `admit`), or that nobody does; a new name makes a new job. It may do what is granted to its
   * account (`acct:<job>`), and never more than that person. Its key ends, and it rests until they accept (`acceptJob`); where they did
   * before, their key takes over at once. Asked again for the same person, it lets in the key that waits. `removePerson(job)` ends it for good.
   */
  async setResponsible(job: string, person: string | null): Promise<void> {
    const say: AuthorityAssertion = { relation: 'responsible', job, ...(person !== null ? { person } : {}) }
    await (this.#session.authority !== null && this.#takesOut(say).length > 0 ? this.remove_(say) : this.#parts.authority.say_([say]))
    await this.#parts.delivery.handOnKeys_()
  }

  /**
   * Take a job on, or give it another key: `offer` comes from whoever holds the new key (`offerForJob`). It works from now on where this
   * person answers for the job, and otherwise once they do; where each device is approved, whoever may do that confirms with `setResponsible`.
   */
  async acceptJob(job: string, offer: { readonly keyHex: string; readonly signatureHex: string }): Promise<void> {
    const say: AuthorityAssertion = { relation: 'accept', job, ...offer }
    await (this.#session.authority !== null && this.#takesOut(say).length > 0 ? this.remove_(say) : this.#parts.authority.say_([say]))
    await this.#parts.delivery.handOnKeys_()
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
      case 'remove_person': return [...[...regs.accounts].flatMap(([hex, account]) => account === a.accountId ? [hex] : []), ...[...regs.keyringOwners].flatMap(([hex, owner]) => owner.accountId === a.accountId ? [hex] : [])]
      case 'approve_join': return regs.joinRequests.get(principalOf(a.principalHex))?.signIn?.lost ?? []
      case 'circle': return a.gone
      // Another person answers for the job, or takes it on with another key: the key it had ends
      case 'responsible': return regs.worksFor.get(accountSubject(a.job))?.person !== a.person || regs.acceptedKeys.has(`${a.job}\u0000${a.person}`) ? this.#keysOfJob(a.job) : []
      case 'accept': return regs.worksFor.get(accountSubject(a.job))?.person === regs.accounts.get(this.#parts.identity.id) ? this.#keysOfJob(a.job) : []
      default: return []
    }
  }

  #keysOfJob(job: string): PrincipalId[] {
    const regs = this.#session.authority!.latest().registers
    return [...regs.accounts].flatMap(([key, account]) => (account === job && !regs.revoked.has(key) ? [key] : []))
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
export type LogRemovalsCalls = Pick<LogRemovals, 'jobs' | 'setResponsible' | 'acceptJob' | 'wasRemoved' | 'removalStands' | 'revokeKeyring' | 'ownChanges' | 'dismissChange'>
