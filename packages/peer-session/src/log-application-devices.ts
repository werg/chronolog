import type { ApprovalObject } from './approval.js'
import { capable } from './authority-asked.js'
import type { Gift } from './authority-lets-in.js'
import { workerOf } from './authority-members.js'
import { oldestFirst, type JoinRequest } from './authority-registers.js'
import type { DeviceActsDesk } from './device-acts.js'
import { takenOver, type ConfirmNeeds, type TakenOver } from './device-confirm.js'
import type { RemovalStands } from './early-word.js'
import { ChangeRefused, type LogAuthorityWriter } from './log-application-authority.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogEntering } from './log-application-entering.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogHostDesk } from './log-application-hosts.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogLife } from './log-application-life.js'
import type { LogRemovals } from './log-application-removals.js'
import type { LogRights, SeatOfPerson } from './log-application-rights.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { LogApplicationSession } from './log-application.js'
import type { Approver } from './log-approver.js'
import type { LogPrincipalIdentity, LogSession } from './log-session.js'
import { askedFor, letIn, signersWaiting, type OwnersKey, type SignersAnswer, type SignersDesk, type SignersWaiting, type WhoSigns } from './signer-steps.js'
import { PAGE, standsAlone, type May, type Place, type RowId, type SignerChange } from '@chronolog/authority'
import { principalOf, type PrincipalId, type StepName } from '@chronolog/canonical'
import type { BytesStore } from '@chronolog/records'

/**
 * What `enrollKeyring` did. `created`: this call admitted the keyring. `repaired`: the keyring was
 * already a member and this call stored what the host lacked (its wrap key, or a lockbox of an epoch
 * this device holds). Both false: everything was in place, and the call changed nothing.
 */
export interface KeyringEnrollment {
  readonly created: boolean
  readonly repaired: boolean
  /**
   * Whether a service has it with every key. False: none could be reached, and this device or another one gives it there when one can.
   * Until then the keyring opens nothing on a new device (`ownChanges` names it).
   */
  readonly sent: boolean
  /**
   * The account whose recovery it is (`KeyringOwner`), or null: nobody's, since the page never approved
   * this device for an account. Then it holds keys, and gives nobody back their vote.
   */
  readonly accountId: string | null
}

/** An invitation as an admitter made it: share `token` (its secret) with whoever should join. */
export interface LogInvitation {
  /** What `end` takes it back by. */
  readonly inviteId: RowId
  /** Its id and its secret seed, hex: anyone holding it can join, until so many people came or it is over. */
  readonly token: string
  /** What each who comes by it is given. */
  readonly gives: readonly Gift[]
  readonly people: number
  readonly until: number
  /**
   * Where the log is kept besides the host in use, one address at most. Whoever gets the invitation opens the log with them
   * (`hosts: { also }`), and so gets in where the first host fails. None for a log with one host.
   */
  readonly also?: readonly string[]
}

export interface RemovalOptions {
  /** A passkey, a recovery code, or both: they say yes to the step that takes the removed keys off the lists. */
  readonly proofs?: readonly OwnersKey[]
  /** A passkey in the approval window, beside them. It is asked once, for everything it is to sign. */
  readonly approved?: Approver
  /** Which passkey `approved` has, where there are several (`whoSigns().proofs`). */
  readonly passkey?: string
}

export interface Removed {
  /** From when on every reader refuses what the removed keys sign (`removeDevice`). */
  readonly refusedFromMs: number | null
  /** Whether the pages that go by this log hear of it now, or only once one of the devices that it names is open again. */
  readonly stands: RemovalStands
}

/** Whether something else stood in the way of a step that only comes along with another act: that act is done, and the step can be asked for again. */
const notOnSigners = (error: unknown): void => { if (!String((error as { code?: unknown })?.code).startsWith('SIGNERS_')) throw error }

/** What a page does now and then about who somebody is. */
const devices = () => import(/*! @chronolog-lazy */ './device-acts.js')

const deviceNumbersFile = () => import(/*! @chronolog-lazy */ './device-number.js')

/** What `LogDevices` works with. */
export interface LogDevicesParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly life: LogLife
  readonly clock: () => number
  readonly authority: Pick<LogAuthorityWriter, 'say_' | 'sayAs_'>
  readonly delivery: Pick<LogKeyDelivery, 'deliver_' | 'handOnKeys_'>
  readonly entering: Pick<LogEntering, 'hear_'>
  readonly groups: Pick<LogGroupKeys, 'keyTime_' | 'rotateStale_' | 'startEpochs_'>
  readonly hosts: Pick<LogHostDesk, 'atSome_'>
  readonly publishing: Pick<LogCheckpointPublishing, 'expectReader_' | 'signRights_'>
  readonly removals: Pick<LogRemovals, 'goneBy_' | 'keyedWithout_' | 'remove_' | 'takesBack_'>
  readonly rights: Pick<LogRights, 'authorityGenesis_' | 'isNew' | 'usualGift'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly sync: Pick<LogSync, 'kick_'>
}

/** A person's devices: confirming, letting in and removing them, and who signs for the log (docs/AUTHORITY_MODEL.md §2.11, §2.15). Most of it loads when it is asked for (`device-acts.ts`). */
export class LogDevices {
  readonly #parts: LogDevicesParts
  readonly #session: LogSession

  constructor(parts: LogDevicesParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** Devices that wait to be let in (the log requires it), oldest first: as whom they signed in, by which invitation and what that `gives`. */
  joinRequests(): readonly (JoinRequest & { readonly principalHex: PrincipalId })[] {
    const at = this.#session.authority?.latest()
    return at === undefined ? [] : oldestFirst(at.registers.joinRequests, r => r.requestedAtMs).map(([principalHex, r]) => ({ principalHex, ...r }))
  }

  /**
   * Let a waiting device in, as the account it signed in as, or refuse it (`yes: false`; needs `admit`). It gets what its invitation gives, or `gives` in its place: for good, on all devices of its person.
   * Without either, somebody who is new here gets `role:admin`, or as much of it as this device has (`gives: []`: nothing), and a device of somebody who is here what they have. Who is let in reads the whole history (`admit`). Of a person who lost their devices and has nothing but a
   * sign-in elsewhere (`signIn`), a new device takes the place of the lost ones, which are out by the same act. Ask them before you say yes. `members()` names it with the one it `replaces`.
   */
  async answerJoin(principalHex: string, yes: boolean, options: { readonly gives?: readonly Gift[] } = {}): Promise<void> {
    await (await devices()).answerJoin(this.desk_, principalOf(principalHex), yes, options.gives)
  }

  // Devices that only signed in (docs/AUTHORITY_MODEL.md §2.15)

  /** Whether only a sign-in says whose this device is. */
  #onlySignedIn(): boolean { return this.#session.authority?.latest().registers.settledJoins.get(this.#parts.identity.id) === false }

  /** What it needs, once the code that says so is here (`loadNeeds`). */
  confirmNeeds_(): ConfirmNeeds | null { return this.#deviceActs !== null && this.#onlySignedIn() ? this.#deviceActs.confirmNeeds(this.desk_, this.#session.authority!.latest()) : null }

  #deviceActs: Awaited<ReturnType<typeof devices>> | null = null

  /** The code for `status.confirm` on its way: `sync` waits for it, the cycles don't. */
  #deviceActsComing: Promise<void> | null = null
  get deviceActsComing_(): Promise<void> | null { return this.#deviceActsComing }

  readonly #comparing: DeviceActsDesk['comparing'] = { now: null }

  get desk_(): DeviceActsDesk {
    return {
      app: this.#parts.app, rights: this.#parts.rights, genesis: this.#parts.rights.authorityGenesis_, store: this.#parts.store, comparing: this.#comparing, notOnSigners,
      regs: () => this.#signersDesk.regs(),
      keyTime: at => this.#parts.groups.keyTime_(at),
      clock: () => this.#parts.clock(),
      emitStatus: () => { this.#parts.status.emit_() },
      authority: (assertions, options) => this.#parts.authority.say_(assertions, options),
      submitAs: (author, assertions) => this.#parts.authority.sayAs_(author, assertions),
      refused: (code, reason) => new ChangeRefused(code, reason),
      letSignToo: id => this.letSignToo_(id),
      takesBack: (keyring, keep) => this.#parts.removals.takesBack_(keyring, keep),
      goneBy: removal => this.#parts.removals.goneBy_(removal),
      keyedWithout: keys => this.#parts.removals.keyedWithout_(keys),
      startEpochs: (groups, change) => this.#parts.groups.startEpochs_(groups, change),
      remove: (removal, added) => this.#parts.removals.remove_(removal, added),
      handOnKeys: () => this.#parts.delivery.handOnKeys_(),
      rotateStale: () => this.#parts.groups.rotateStale_(),
      deliverKeys: to => this.#parts.delivery.deliver_(to),
      expectReader: () => { this.#parts.publishing.expectReader_() },
      shouldSign: id => this.#shouldSign(id),
      signRights: () => this.#parts.publishing.signRights_(),
      syncSoon: () => { this.#parts.sync.kick_(0) },
    }
  }

  /**
   * Say that a device is its person's: another one of this person's, or one of somebody this device may let in. For this device itself, `with` one of
   * their keys (a passkey, a recovery code), or without any: then it asks, and after the days it is confirmed, unless a device from before says no. Only
   * whoever set up neither passkey nor code can ask so, and only that way can `lost` name devices that go with the same step.
   * `status.confirm` says what this device can do here. Confirming a device that took the page over by the days ends that (`takenOver`).
   */
  async confirmDevice(principalHex: string = this.#parts.identity.id, options: { readonly with?: OwnersKey; readonly lost?: readonly string[] } = {}): Promise<{ readonly confirmed: boolean; readonly waitsUntilMs: number | null }> {
    return (await devices()).confirmDevice(this.desk_, principalHex, options)
  }

  /**
   * The number to compare with the one that a device shows (`deviceNumbers`), before `confirmDevice` says that it is its person's: with the same on both it is the one
   * in front of them, and no key that somebody's service made up. Where they differ, say `deviceDiffers`. It takes both devices at once (`NUMBER_AWAY`).
   */
  async compareDevice(principalHex: string): Promise<string> {
    return (await devices()).compareDevice(this.desk_, principalHex)
  }

  /** The two numbers weren't the same: somebody may be in between, and no more numbers are shown here until a device was confirmed in another way. */
  async deviceDiffers(principalHex: string): Promise<void> { await (await devices()).compared(this.desk_, principalOf(principalHex), false) }

  /** On a device that waits to be confirmed (`status.confirm`), while its page says so: each number to show, with the device that asks for it. */
  async *deviceNumbers(options: { readonly signal?: AbortSignal } = {}): AsyncGenerator<{ readonly by: PrincipalId; readonly number: string }> {
    yield* (await deviceNumbersFile()).deviceNumbers(this.#parts.app, options)
  }

  /**
   * The devices that took this page over by their person's sign-in alone, while nobody from before has said yes to them: show it to everybody it is about.
   * A lost device that is out reads here what it can still do.
   */
  takenOver(): readonly TakenOver[] {
    const at = this.#session.authority?.latest()
    return this.#session.outside?.takenOver ?? (at === undefined ? [] : takenOver(at.registers, this.#parts.identity.id))
  }

  /**
   * Take the page back from a device that took it over by a sign-in alone: with this one act that device and all that came by it are out, and those it put
   * out are in again. A key from before does it, however late, until one of them has confirmed that device.
   */
  async takeBack(): Promise<void> {
    const { back, out } = (await devices()).takeBackOf(this.takenOver())
    if (out.includes(this.#parts.identity.id)) await this.#parts.entering.hear_(await this.#parts.hosts.atSome_(async () => (await this.#session.entrance()).takeBack(back)))
    else await this.changeSigners(back.changes, { insteadOf: back.step })
  }

  // Who signs for the log (docs/AUTHORITY_MODEL.md §2.11)

  readonly #signersDesk: SignersDesk = {
    regs: () => {
      const at = this.#session.authority?.latest()
      if (at === undefined) throw Object.assign(new Error('SESSION_NOT_SYNCED'), { code: 'SESSION_NOT_SYNCED' })
      return at.registers
    },
    submitAs: (author, assertions) => this.#parts.authority.sayAs_(author, assertions),
  }

  /** Who signs for the log now: its last step, the owner's devices and proofs, and the lists of who signs what. */
  whoSigns(): WhoSigns {
    const regs = this.#signersDesk.regs()
    return { ...regs.signers, lists: regs.signerLists }
  }

  /** What somebody asked to change of who signs, the oldest first. The device or key that said nothing yet answers with `answerSigners`. */
  signersWaiting(): readonly SignersWaiting[] { return signersWaiting(this.#signersDesk.regs()) }

  /**
   * Ask to change who signs for the log, with this device or with `with`: a passkey, a recovery code, several of them, this device among them
   * where it says so. Two of the owner's three keys (passkey, code, more than half of the devices) do it at once. With one it holds from
   * `dueMs` on, by itself, unless a device and a key say no before. `insteadOf` names a step it is to take the place of, because somebody else made it.
   * Whoever lets voters go and leaves too few to close the time up to then names along where each domain goes on (`LogSession.endsWithout`); with `insteadOf` that
   * comes after it (`goOnWithout`).
   */
  async changeSigners(changes: readonly SignerChange[], options: { readonly with?: readonly OwnersKey[]; readonly insteadOf?: StepName } = {}): Promise<SignersAnswer> {
    return (await devices()).changeSigners(this.desk_, changes, options)
  }

  /**
   * Go on without voters who are off the page already and never closed the time up to that: nothing has become final since (`finality(domain).waitingOn`).
   * By the same keys as `changeSigners`. Null: the log doesn't wait for any of them.
   */
  async goOnWithout(options: { readonly with?: readonly OwnersKey[] } = {}): Promise<SignersAnswer | null> {
    return (await devices()).goOnWithout(this.desk_, options)
  }

  /** Say yes to something asked for (`signersWaiting`), or `no`, with this device or with `with`. */
  async answerSigners(ask: string, options: { readonly no?: boolean; readonly with?: readonly OwnersKey[] } = {}): Promise<SignersAnswer> {
    return (await devices()).answerSigners(this.desk_, ask, options)
  }

  /**
   * Ask that `device` (this one, if nothing is said) signs what the owner's devices sign. `proofs`: the passkey, the recovery code, or both, for
   * a new device in the dialog that lets it in. With both it signs at once, with one after the days.
   */
  async letSign(device: string = this.#parts.identity.id, options: { readonly proofs?: readonly OwnersKey[] } = {}): Promise<SignersAnswer> {
    return (await devices()).letSign(this.desk_, principalOf(device), options.proofs)
  }

  /** Whoever lets an owner's device in asks along that it signs too. What doesn't come of it, that device asks for itself. */
  async letSignToo_(id: PrincipalId): Promise<void> {
    const regs = this.#session.authority?.latest().registers
    if (regs === undefined || !(this.#parts.identity.id in regs.signers.devices) || !this.#shouldSign(id)) return
    await this.letSign(id).catch(notOnSigners)
  }

  /** The step after which this device last asked for itself: once is enough, whatever came of it. */
  #askedAfter: string | null = null

  /** A device that governs and signs nothing asks to sign too, with its own key alone: somebody else has to say yes. */
  async askToSign_(): Promise<void> {
    const regs = this.#session.authority?.latest().registers
    if (regs === undefined || this.#askedAfter === regs.signers.step.hash || !this.#shouldSign(this.#parts.identity.id) || askedFor(regs, [letIn(regs, this.#parts.identity.id)]) !== null) return
    const { hash } = regs.signers.step
    await this.letSign().catch(notOnSigners)
    this.#askedAfter = hash
  }

  /** Whether a device governs the log and is not one of those that sign. A group says itself who its devices are, and what works for somebody is none of them. */
  #shouldSign(id: PrincipalId): boolean {
    const at = this.#session.authority!.latest(), regs = at.registers
    return regs.signers.need === null && !(id in regs.signers.devices) && !(id in regs.signers.proofs) && !regs.keyringScopes.has(id) && workerOf(regs, id) === undefined &&
      capable(this.#parts.rights.authorityGenesis_, regs, id, 'govern', PAGE, this.#parts.groups.keyTime_(at))
  }

  /**
   * Remove a device and start the next epoch of every key group in the same fact, sealed to every
   * remaining member whose wrap key is on-log: the removed device reads nothing written after.
   * A person removes their own devices with no further right. One that came in through a keyring after this
   * device (`LogMember.returned`) goes only by that keyring, or by a device that came in through it as late
   * (`AUTHORITY_DEVICE_RETURNED`). A keyring is taken back (`revokeKeyring`).
   *
   * The service refuses what the device signs from now on. Other pages, and devices that were away, refuse it from
   * `refusedFromMs` on, once a step has taken it off the lists. This device and `proofs` ask for that: with passkey and code it is now,
   * and with one of them after the days, by itself. Null: these keys are not enough, and somebody else has to say yes (`signersWaiting`).
   * Asked again for a device that is gone already, it does what is left.
   */
  async removeDevice(principalHex: string, options: RemovalOptions = {}): Promise<Removed> {
    return (await devices()).removeDevice(this.desk_, principalOf(principalHex), options)
  }

  /**
   * Take a person off the page: all their devices and keyrings, their powers and their groups
   * (`removeDevice` takes one device and leaves them the rest). With `at` out of that place alone and all below it, and they keep their keys and what they have elsewhere: nobody refuses these keys then (`refusedFromMs` is null), and this log alone says it. `person`: their account, or a seat of theirs in another log
   * (`LogMember.seats`), by which they don't come in again. No sign-in, list or older invitation
   * brings them back, only a new power for the account or a new invitation. An administrator does it who
   * holds everything they hold, or they do it themselves from a device the page approved. `proofs` and the answer as there.
   */
  async removePerson(person: string | SeatOfPerson, options: RemovalOptions & { readonly at?: Place } = {}): Promise<Removed> {
    return (await devices()).removePerson(this.desk_, person, options)
  }

  /**
   * Enroll a keyring: a member whose keys this device derived (from a passkey's secret, say) and
   * holds only now. A keyring is a backup holder, not one of an account's devices: it is admitted
   * as its own key under the `scope` it is kept for (`recovery`, say; `keyrings({ scope })` lists
   * them, `removeDevice` removes one), signed in as no account (so it holds nothing an account or
   * a group of whoever signs in has), with `may` (`role:reader` by default: it only holds keys; any other the
   * enroller must be able to give), with its wrap key in the same fact, and sealed every epoch's
   * key; later rotations seal to it like to any member. A device that can derive the same keys later
   * takes them with `unlockWith`. `hostHeld: false` says that the service never has these keys: only such a keyring
   * can be one of the owner's proofs (`changeSigners`).
   *
   * Enrolling again is safe, and repairs an enrollment that stopped part way (a closed tab, a host
   * that lost its copy): the call returns only once the host holds the keyring's wrap key and a
   * lockbox of every epoch this device holds, each opening, with the keyring's own keys, to the
   * epoch key this device holds. It fills only what is missing: a write-once slot that holds
   * something else is refused, never replaced (`KEYRING_ACCOUNT_CONFLICT`, `KEYRING_SCOPE_CONFLICT`,
   * `KEYRING_WRAP_KEY_CONFLICT`, `KEYRING_LOCKBOX_CONFLICT`). A delivery the host did not take, or
   * keys it still lacks after one, throw `MEMBER_KEYS_NOT_STORED` (enroll again to retry). A new one with no
   * service in reach is enrolled all the same, and the answer says that none has it yet (`sent`).
   *
   * The keyring signs the entry that lets it in (`keyringOwner.agreed`). `insteadOf` names one that goes in the same entry, with
   * everybody it let in, also those this device knows of: the page gets new keys, and no moment has both or neither. `keep` leaves in
   * whom this device knows it let in, as `revokeKeyring` does. A keyring may name itself in `insteadOf`, to put another in its own
   * place: the page's keys that it holds go to the new one with the entry. A person does this alone where the new keyring is theirs
   * and no more than the old one, unless a rule at `/` about `renew` asks somebody.
   */
  async enrollKeyring(keyring: LogPrincipalIdentity, options: { readonly scope: string; readonly may?: readonly May[]; readonly insteadOf?: string; readonly keep?: boolean; readonly hostHeld?: false }): Promise<KeyringEnrollment> {
    return (await devices()).enrollKeyring(this.desk_, keyring, options)
  }

  /**
   * Invite people, each of whom gets what `gives` says for good, and comes in where that is (needs what giving it needs). If it says nothing, that is `role:admin` at `/`, or as much of it
   * as this device has: for less, name it (`[{ may: ['role:reader'], at: '/' }]`). Returns the token to share. `people`: how many may come, 1 if nothing is said;
   * `until`: through which time, a week. `end(inviteId)` takes it back. Who joins reads the whole history (`admit`). With `accountId` (the invitee's email
   * account, say), the invite admits only a device signed in as that account: a forwarded link is no
   * use to anyone else. The log keeps a digest of the account, never the account itself.
   */
  async createInvite(params: { readonly gives?: readonly Gift[]; readonly people?: number; readonly until?: number; readonly accountId?: string; readonly signal?: AbortSignal } = {}): Promise<LogInvitation> {
    return (await devices()).createInvite(this.desk_, params)
  }

  /**
   * What the approval window wants to look at (`openApproval`'s `object`), as far as the log has it: the release and the program that are
   * replaced, a program's source, somebody's request. A published file and a Git object are the page's to find. Null: not here.
   */
  async approvalObject(what: ApprovalObject): Promise<Uint8Array | null> {
    if ('number' in what) return (await deviceNumbersFile()).numberObject(this.#parts.app, this.#comparing, what)
    return (await import(/*! @chronolog-lazy */ './session-approvals.js')).approvalObjectOf(this.#session, what)
  }

  /** Answer, count or say yes to what stands open about who signs. Without these there is nothing to do. */
  async tendSigners_(): Promise<void> {
    const { signersAsks, signers, takeovers } = this.#signersDesk.regs()
    if (signersAsks.size > 0 || signers.former.some(({ number }) => standsAlone(signers, number) && !takeovers.has(String(number)))) await (await devices()).tendSigners(this.desk_)
  }

  /** Get the code for `status.confirm`, where there is something to confirm. Only that waits for it: a sync that stopped for it would hold back everything after it. */
  loadNeeds_(): void {
    if (this.#deviceActs === null && this.#onlySignedIn()) this.#deviceActsComing ??= devices().then(acts => {
      if (this.#parts.life.closed || this.#deviceActs !== null) return
      this.#deviceActs = acts
      this.#parts.status.emit_()
    }).catch(() => undefined).finally(() => { this.#deviceActsComing = null })
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogDevicesCalls = Pick<LogDevices, 'joinRequests' | 'answerJoin' | 'confirmDevice' | 'compareDevice' | 'deviceDiffers' | 'deviceNumbers' | 'takenOver' | 'takeBack' | 'whoSigns' | 'signersWaiting' | 'changeSigners' | 'goOnWithout' | 'answerSigners' | 'letSign' | 'removeDevice' | 'removePerson' | 'enrollKeyring' | 'createInvite' | 'approvalObject'>
