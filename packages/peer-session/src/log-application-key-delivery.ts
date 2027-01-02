import { worksForPersonOf } from './authority-members.js'
import { memberIndex, type GroupEpochRegister } from './authority-registers.js'
import type { DueWork } from './due-work.js'
import type { LogAuthorityWriter } from './log-application-authority.js'
import type { LogBoot } from './log-application-boot.js'
import { CHANGE_LINK_GRACE_MS } from './log-application-change-notices.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import { KEY_WORK_PATIENCE_MS, NO_ONE, inTurn, owedKeyId, within, type LogGroupKeys } from './log-application-group-keys.js'
import type { LogLife } from './log-application-life.js'
import type { LogPeers } from './log-application-peers.js'
import type { LogMember, LogRights } from './log-application-rights.js'
import type { LogSignalStream } from './log-application-signal-stream.js'
import type { LogLiveSignals } from './log-application-signals.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { LogVoting } from './log-application-voting.js'
import type { AuthorityAt } from './log-authority-view.js'
import { createPseudonym, lockboxTag, sealGroupLockbox, type DomainLogGenesis, type GroupLockbox, type LogPrincipalIdentity, type LogSession } from './log-session.js'
import { accountSubject } from '@chronolog/authority'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import { isCircle } from '@chronolog/protocol'

/**
 * Several members online may each owe the same key. They take turns, in the order of their device keys:
 * the first delivers at once, each next one this much later, if it is still missing then
 * (`LogKeyDelivery.keyTurn_`). The order counts `KEY_TURNS_MAX` of them; the rest go with the last.
 */
const KEY_TURN_MS = 1_500

const KEY_TURNS_MAX = 8

/** Lockboxes the notices named (`LogChangeNotice.lockboxes`) that are kept until this device looks. */
const KEYS_STORED_MAX = 4_096

/** A group epoch's key that a member entitled to it may lack (`#keysOwed`). */
interface OwedKey {
  readonly group: string
  readonly epoch: string
  readonly key: Uint8Array
  readonly member: LogMember
  readonly wrapKeyHex: string
  /** `owedKeyId` */
  readonly id: string
  /** The member writes in a hidden-sender epoch: it gets a pseudonym with the key. */
  readonly pseudonym: boolean
}

/** Something about a group's keys that several devices may owe, by its name (`LogKeyDelivery.keyTurn_`). */
interface KeyWork { readonly name: string; readonly group: string }

/** All that one member is owed is one work: whoever hands it over may go offline before the next, and the newest key alone reads nothing written before it. A circle's keys only its members have. */
const keyWorkOf = ({ group, member }: OwedKey): KeyWork => ({ name: `keys:${isCircle(group) ? `${group}:` : ''}${member.principalHex}`, group })

/** What `LogKeyDelivery` works with. */
export interface LogKeyDeliveryParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly life: LogLife
  readonly due: DueWork
  readonly intervalMs: number
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly boot: Pick<LogBoot, 'needed_'>
  readonly groups: Pick<LogGroupKeys, 'groupsToRotate_' | 'holdsGroup' | 'missingKeys_' | 'recipients_' | 'rotating_'>
  readonly peers: Pick<LogPeers, 'linked_' | 'pushLockboxes_'>
  readonly publishing: Pick<LogCheckpointPublishing, 'expectReader_'>
  readonly rights: Pick<LogRights, 'can' | 'members'>
  readonly signals: Pick<LogLiveSignals, 'engine_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly stream: Pick<LogSignalStream, 'pushed_'>
  readonly sync: Pick<LogSync, 'failed_' | 'moved_'>
  readonly voting: Pick<LogVoting, 'noteSilent_' | 'silent_'>
}

/** Keys this device owes.
 *
 * Which member a device owes which key follows from the log (who may read a group, under which
 * wrap key, which key it commits for each epoch), the keys it holds, and what is delivered
 * (`#keysOwed`). A change of either, by whatever way, makes it look again (`lookAtKeys`): over its
 * links at once, and by a sync where the service has to take part. Nobody has to know who let a
 * member in, or how this device heard of it. Looking asks nobody anything: what is owed is decided
 * from what this device holds. Of several members online that owe the same, one delivers
 * (`keyTurn`); the others hear from the service's notice that it is done.
 */
export class LogKeyDelivery {
  readonly #parts: LogKeyDeliveryParts
  readonly #session: LogSession

  constructor(parts: LogKeyDeliveryParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** Publish this device's wrap key once it is a member, so others can seal group keys to it. */
  async ensureWrapKey_(): Promise<void> {
    if (this.#wrapKeyDue()) await this.#parts.authority.say_([{ relation: 'wrap_key', wrapKeyHex: bytesToHex(this.#parts.identity.wrapPublicKey) }])
  }

  #wrapKeyDue(): boolean {
    const at = this.#session.authority?.latest()
    return at !== undefined && this.#parts.rights.can('read') && at.registers.wrapKeys.get(this.#parts.identity.id) !== bytesToHex(this.#parts.identity.wrapPublicKey)
  }

  /**
   * The keys that a change of the rights gives somebody. The change stands whatever becomes of them: while the service doesn't answer, the
   * links bring them, and the next sync does what is left.
   */
  async handOnKeys_(): Promise<void> {
    try { await this.deliver_() } catch (err) {
      if (this.#parts.life.closed) return
      this.#parts.sync.failed_(err)
      this.#parts.voting.noteSilent_()
      await this.deliverNow_(null, false, false).catch(() => undefined)
    }
  }

  /** The person's own secrets for the log. Rights by name work without them: a round that fails here is made up for by the next. */
  tendSeat_(ask = true): Promise<void> {
    // Nobody tells this device of new boxes: it looks with each sync, as for a group's key
    if (ask && !this.#parts.stream.pushed_) this.#session.seatSecrets.boxesCame()
    return this.#session.seatSecrets.tend(boxes => this.#parts.peers.pushLockboxes_(boxes)).catch(() => undefined)
  }

  /** Whether this device hands keys to everybody who may have them. */
  get #isCourier(): boolean { return this.#parts.rights.can('admit') || this.#parts.rights.can('courier') }

  /** To whom this device hands the key of a group: a courier to everybody who may have it, others to what works for their person. */
  #delivers(at: AuthorityAt, group: string, to: LogMember): boolean {
    return isCircle(group) || this.#isCourier || worksForPersonOf(at.registers, to.principalHex, this.#parts.identity.id)
  }

  /** The groups whose keys this device hands on (`#delivers`), and those of its circles. A circle that is due a new key waits for it. */
  #groupsToDeliver(at: AuthorityAt): (readonly [string, GroupEpochRegister])[] {
    const person = at.registers.accounts.get(this.#parts.identity.id)
    const some = this.#isCourier || (person !== undefined && at.registers.worksFor.size > 0 && memberIndex(at.registers).workers.has(accountSubject(person)))
    return [...at.registers.groups].filter(([group]) => (isCircle(group) ? this.#parts.groups.holdsGroup(group) && !at.registers.staleGroups.has(group) : some))
  }

  #handsOnKeys(): boolean {
    const at = this.#session.authority?.latest()
    return at !== undefined && this.#groupsToDeliver(at).length > 0
  }

  /** The epochs handed on unasked: whoever comes into a circle reads from then on (`shareCircleHistory` gives the rest). */
  #toDeliver(group: string, g: GroupEpochRegister): readonly string[] {
    return isCircle(group) ? [g.currentEpoch] : [...g.epochs.keys()]
  }

  /** Keys (`owedKeyId`) the service holds a lockbox of. */
  readonly #delivered = new Set<string>()

  /** Keys handed over a link only: they still have to be stored on the service. */
  readonly #handed = new Set<string>()

  /** The lockboxes the service said it stored (`lockboxTag`), until this device owes what is in them. */
  readonly #stored = new Set<string>()

  /** When this device's turn is to do what several may owe, by its name (`LogKeyDelivery.keyTurn_`). */
  readonly #keyTurns = new Map<string, number>()

  /** The missing keys this device last asked the service for. */
  #keysAsked = ''

  /** Keys nothing can be sealed to: their member published a wrap key that is none. */
  readonly #unsealable = new Set<string>()

  /** What this device found it owes and could not deliver yet (`LogApplicationStatus.owedKeys`). */
  #owedKeys: readonly OwedKey[] = []
  get owed_(): readonly OwedKey[] { return this.#owedKeys }

  /** The delivery in progress: deliveries through the service run one at a time, each after the one before it. */
  #delivering: Promise<unknown> = Promise.resolve()

  /** A sync runs and has yet to deliver: what it pulls until then needs no look of its own. */
  #deliveryAhead = false

  /**
   * Every key this device holds and hands on (`#groupsToDeliver`) that a member entitled to it may
   * lack, of every epoch and not only the current one. A member reads the log in order, so a key it
   * lacks for an earlier epoch would stop it before every later fact, those it could read included.
   */
  #keysOwed(explicitRecipient: string | null = null): OwedKey[] {
    const at = this.#session.authority?.latest()
    if (at === undefined) return []
    const owed: OwedKey[] = []
    for (const [group, g] of this.#groupsToDeliver(at)) {
      // A group's keys go only to the members its policy admits
      const members = this.#parts.groups.recipients_(group, NO_ONE, explicitRecipient).filter(m => this.#delivers(at, group, m))
      for (const epoch of this.#toDeliver(group, g)) {
        const key = this.#session.getGroupKey(group, epoch)
        if (key === null) continue
        // Writes go under the newest epoch: a writer joining a hidden-sender group mid-epoch needs a
        // pseudonym on that epoch's list to write at all
        const hidden = epoch === g.currentEpoch && (g.pseudonyms.get(epoch)?.size ?? 0) > 0
        for (const member of members) {
          const wrapKeyHex = at.registers.wrapKeys.get(member.principalHex)!
          const id = owedKeyId(group, epoch, member.principalHex, wrapKeyHex)
          if (this.#delivered.has(id) || this.#unsealable.has(id)) continue
          // Somebody else delivered it since
          if (this.#stored.size > 0 && this.#stored.delete(lockboxTag(this.#parts.genesis.logId, { group, epoch, recipientHex: member.principalHex }))) {
            this.#delivered.add(id)
            continue
          }
          owed.push({ group, epoch, key: key.key, member, wrapKeyHex, id, pseudonym: hidden && this.#session.authority!.writes(member.principalHex) })
        }
      }
    }
    return owed
  }

  /** Seal an epoch's key to a member; null where the member published a wrap key that is none (nobody else waits for that). */
  async seal_(group: string, epochKey: Uint8Array, principalHex: string, wrapKeyHex: string, pseudonymSeed?: Uint8Array): Promise<GroupLockbox | null> {
    try {
      return await sealGroupLockbox({
        logId: this.#parts.genesis.logId, group, epochKey, recipientHex: principalHex, recipientWrapPublicKey: hexToBytes(wrapKeyHex),
        ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}),
      })
    } catch {
      this.#unsealable.add(owedKeyId(group, epochKeyCommitment(epochKey), principalHex, wrapKeyHex))
      return null
    }
  }

  /** Starting a group's next epoch, among the turns. */
  epochWork_(group: string): KeyWork {
    return { name: `epoch:${group}@${this.#session.authority?.latest().registers.groups.get(group)?.currentEpoch ?? ''}`, group }
  }

  /** All that this device has to do about keys and that others may owe as well. */
  #keyWork(): KeyWork[] {
    return [...this.#keysOwed().map(keyWorkOf), ...this.#parts.groups.groupsToRotate_().map(group => this.epochWork_(group))]
  }

  /**
   * When it is this device's turn to do `work` that others online may owe as well: at once for the
   * first of them, later for each next. Whoever made the change (`own`) is always first. The order is that
   * of the devices' ids, the same for everybody: for a circle's keys its members, else those who hand keys to all
   * (`#isCourier`), and anybody else after them. Presence says who is online. Without presence nobody can know, and chance keeps them apart.
   */
  keyTurn_({ name, group }: KeyWork, own = false): number {
    let at = this.#keyTurns.get(name)
    if (at === undefined || own) {
      const online = this.#parts.signals.engine_?.presence.online().map(e => e.device) ?? []
      const circle = isCircle(group) ? new Set(this.#parts.groups.recipients_(group).map(m => m.principalHex)) : null, late = circle === null && !this.#isCourier
      const before = own ? 0 : online.length > 0
        ? this.#parts.rights.members().filter(m => m.principalHex !== this.#parts.identity.id && (late || m.principalHex < this.#parts.identity.id) && m.keyringScope === undefined && online.includes(m.principalHex) &&
          (circle?.has(m.principalHex) ?? (m.capabilities.includes('admit') || m.capabilities.includes('courier')))).length
        : this.#parts.stream.pushed_ ? Math.random() : 0
      this.#keyTurns.set(name, at = Date.now() + Math.min(before, KEY_TURNS_MAX) * KEY_TURN_MS)
    }
    return at
  }

  /**
   * The log's authority or the keys this device holds changed: hand linked members what it owes them
   * now, with no request, and sync if it still has to do something about keys a moment later (store what
   * the service lacks, rotate a group a member left, publish its own wrap key, fetch one it lacks).
   * Whoever made the change does that as a rule: the moment lets them. What a link brought (`linked`) waits for no sync under way:
   * the service may never answer it.
   */
  lookAtKeys_(linked = false, own = false): void {
    if (this.#parts.life.closed || (this.#deliveryAhead && !linked) || this.#awaitsBoot) return
    const works = this.#keyWork(), names = new Set(works.map(w => w.name))
    for (const name of this.#keyTurns.keys()) if (!names.has(name)) this.#keyTurns.delete(name)
    for (const work of works) this.keyTurn_(work, own)
    void this.deliverNow_(null, false).catch(() => {})
    this.#lookAgain(CHANGE_LINK_GRACE_MS)
  }

  /** The first answer of the service is still to come and will bring what the log says; a service that gives none is waited for no longer. */
  get #awaitsBoot(): boolean { return this.#parts.boot.needed_ && !this.#parts.voting.silent_ }

  /** After `delayMs` (or sooner, if a look is due sooner): do what this device has to do about keys by then. */
  #lookAgain(delayMs: number): void {
    this.#parts.due.in('keys', delayMs, () => {
      void this.#keysDue().then(due => {
        if (due === null) return
        if (due > Date.now()) this.#lookAgain(due - Date.now())
        else if (this.#parts.stream.pushed_ || this.#parts.intervalMs > 0) this.#parts.sync.moved_()
      }).catch(() => {})
    })
  }

  /** Look again when the next turn of this device comes for what it left to others when it looked, at `lookedMs`. That can be over by now. */
  lookLater_(lookedMs: number): void {
    const later = this.#keyWork().map(work => this.keyTurn_(work)).filter(at => at > lookedMs)
    if (later.length > 0) this.#lookAgain(Math.max(0, Math.min(...later) - Date.now()))
  }

  /** When this device next has to do something about keys that no work under way does (null: never; what is past: now). */
  async #keysDue(): Promise<number | null> {
    await Promise.all([this.#delivering, this.#parts.groups.rotating_].map(work => within(KEY_WORK_PATIENCE_MS, work).catch(() => undefined)))
    if (this.#parts.life.closed || this.#deliveryAhead || this.#awaitsBoot) return null
    const now = Date.now(), owed = this.#keysOwed(), mine = owed.filter(t => this.keyTurn_(keyWorkOf(t)) <= now)
    if (mine.length > 0 || this.#owedKeys.length > 0) {
      this.#owedKeys = mine
      this.#parts.status.emit_()
    }
    const missing = this.#parts.groups.missingKeys_().map(k => `${k.group}@${k.epoch}`).join()
    if (this.#wrapKeyDue() || (missing !== '' && missing !== this.#keysAsked)) return now
    const turns = this.#keyWork().map(work => this.keyTurn_(work))
    return turns.length === 0 ? null : Math.min(...turns)
  }

  /**
   * Deliver every key this device owes (`#keysOwed`) and the service lacks. One delivery runs at a
   * time (a sync and an admission both deliver): the next one starts from what the last one
   * delivered, so this device seals each lockbox once. `inTurnOnly`: only what it is this device's
   * turn to deliver (`keyTurn`).
   */
  deliver_(recheck: string | null = null, inTurnOnly = false): Promise<void> {
    const run = inTurn(this.#delivering, () => {
      // Ask the host again about `recheck`'s lockboxes, whatever this device delivered before
      if (recheck !== null) for (const id of this.#delivered) if (id.includes(`:${recheck}:`)) this.#delivered.delete(id)
      return this.deliverNow_(recheck, true, inTurnOnly)
    })
    this.#delivering = run
    return run
  }

  /**
   * Seal what is owed and hand it over: to linked members over their links (`LogPeerMesh.pushLockboxes`),
   * and, with `service`, all of it that the service lacks to the service, for members no link reaches.
   * Without it no request is made: a member a link admitted reads at once, and the service's copy
   * follows a moment later (`#lookAgain`). A writer of a hidden-sender epoch needs a pseudonym listed on the log,
   * an authority write, so its key goes through the service only.
   */
  async deliverNow_(explicitRecipient: string | null, service: boolean, inTurnOnly = !service): Promise<void> {
    await this.tendSeat_(service)
    if (!this.#handsOnKeys()) { this.#owedKeys = []; return }
    const linked = new Set(this.#parts.peers.linked_())
    if (!service && linked.size === 0) return
    const now = Date.now()
    const owed = this.#keysOwed(explicitRecipient).filter(t => (service || (linked.has(t.member.principalHex) && !t.pseudonym && !this.#handed.has(t.id))) &&
      (!inTurnOnly || this.keyTurn_(keyWorkOf(t)) <= now))
    let lacking = owed
    try {
      if (service) {
        // Which of them the host already holds a lockbox for: one request per MAX_LOCKBOX_PRESENCE, not one each
        const held = await this.#session.lockboxPresence(owed.map(t => ({ group: t.group, epoch: t.epoch, recipientHex: t.member.principalHex })))
        lacking = owed.filter(t => !held.has(`${t.group}@${t.epoch}:${t.member.principalHex}`))
      }
      const lockboxes: GroupLockbox[] = [], sealed: OwedKey[] = []
      const pseudonyms = new Map<string, { group: string; epoch: string; hashes: string[] }>()
      for (const t of lacking) {
        const pseudonym = t.pseudonym ? createPseudonym() : null
        const lockbox = await this.seal_(t.group, t.key, t.member.principalHex, t.wrapKeyHex, pseudonym?.seed)
        if (lockbox === null) continue
        lockboxes.push(lockbox)
        sealed.push(t)
        if (pseudonym === null) continue
        const list = pseudonyms.get(`${t.group}@${t.epoch}`) ?? { group: t.group, epoch: t.epoch, hashes: [] }
        list.hashes.push(pseudonym.hash)
        pseudonyms.set(`${t.group}@${t.epoch}`, list)
      }
      if (!service) {
        const reached = this.#parts.peers.pushLockboxes_(lockboxes)
        const handed = sealed.filter(t => reached.has(t.member.principalHex))
        for (const t of handed) this.#handed.add(t.id)
        return
      }
      if (pseudonyms.size > 0) {
        // The new pseudonyms are listed in the same authority fact that stores their lockboxes
        await this.#parts.authority.say_(
          [...pseudonyms.values()].map(p => ({ relation: 'group_pseudonyms' as const, group: p.group, epoch: p.epoch, pseudonyms: [...p.hashes].sort() })),
          { lockboxes },
        )
      } else if (lockboxes.length > 0) {
        await this.#session.storeLockboxes(lockboxes)
        this.#parts.peers.pushLockboxes_(lockboxes)
      }
      if (lockboxes.length > 0) this.#parts.publishing.expectReader_()
      for (const t of owed) this.#delivered.add(t.id)
      this.#owedKeys = []
    } catch (err) {
      if (service) this.#owedKeys = lacking.filter(t => !this.#handed.has(t.id) && !this.#unsealable.has(t.id))
      throw err
    }
  }

  /** A sync began and will deliver, or has come to that. */
  syncDelivers_(ahead: boolean): void { this.#deliveryAhead = ahead }

  /** The service is asked for the keys that are missing now. */
  noteAsked_(): void { this.#keysAsked = this.#parts.groups.missingKeys_().map(k => `${k.group}@${k.epoch}`).join() }
  /** Another host is asked for all of them. */
  askAnew_(): void { this.#keysAsked = '' }

  /** The service stored these (`lockboxTag`), whoever gave them. */
  noteStored_(tags: readonly string[]): void {
    if (this.#stored.size > KEYS_STORED_MAX) this.#stored.clear()
    for (const tag of tags) this.#stored.add(tag)
  }

  /** These (`owedKeyId`) go to the service with an entry, or didn't get there. */
  noteDelivered_(ids: readonly string[], delivered = true): void {
    for (const id of ids) if (delivered) this.#delivered.add(id); else this.#delivered.delete(id)
  }

  /** The keys this device sealed for others went with the service's store: it seals them again. */
  lostByService_(): void {
    this.#delivered.clear()
    this.#stored.clear()
    this.#session.seatSecrets.sealAgain()
  }
}
