import { epochReaderExpired, groupAdmits } from './authority-asked.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { GroupEpochRegister } from './authority-registers.js'
import { domainLabel } from './domain-records.js'
import type { LogAuthorityWriter } from './log-application-authority.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogMember, LogRights } from './log-application-rights.js'
import type { AuthorityAt } from './log-authority-view.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { ShownWithKeys, StartingEpochKey } from './log-session-types.js'
import { createPseudonym, generateEpochKey, groupEpoch, type DomainLogGenesis, type GroupLockbox, type LogPrincipalIdentity, type LogSession } from './log-session.js'
import { isPrincipalId, utf8, type PrincipalId, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { isCircle } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'

/**
 * How long a key delivery or rotation holds up the next one, and how long a sync waits for its own
 * delivery: one that takes longer (a request nobody answers) goes on by itself, and the next begins.
 */
export const KEY_WORK_PATIENCE_MS = 20_000

/** One key for one member as the log names both: under a new wrap key it is owed anew. */
export function owedKeyId(group: string, epoch: string, principalHex: string, wrapKeyHex: string): string {
  return `${group}@${epoch}:${principalHex}:${wrapKeyHex.slice(0, 16)}`
}

/** `work`'s result, or `KEYS_NOT_DELIVERED` after `ms`: the work itself goes on. */
export async function within<T>(ms: number, work: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => { reject(Object.assign(new Error('KEYS_NOT_DELIVERED: the service did not answer yet'), { code: 'KEYS_NOT_DELIVERED' })) }, ms)
    ;(timer as { unref?: () => void }).unref?.()
  })
  try { return await Promise.race([work, late]) } finally { clearTimeout(timer) }
}

/** Run `work` after `before`, however that ends; it waits `KEY_WORK_PATIENCE_MS` at most. */
export async function inTurn<T>(before: Promise<unknown>, work: () => Promise<T>): Promise<T> {
  await within(KEY_WORK_PATIENCE_MS, before).catch(() => undefined)
  return work()
}

export const NO_ONE: ReadonlySet<PrincipalId> = new Set()

/** What `LogGroupKeys` works with. */
export interface LogGroupKeysParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly delivery: Pick<LogKeyDelivery, 'epochWork_' | 'keyTurn_' | 'noteDelivered_' | 'seal_'>
  readonly rights: Pick<LogRights, 'authorityGenesis_' | 'can' | 'members'>
}

/** The key groups: who may have their keys, when a group gets a new one, and which keys this device lacks. */
export class LogGroupKeys {
  readonly #parts: LogGroupKeysParts
  readonly #session: LogSession

  constructor(parts: LogGroupKeysParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** Whether `principalHex` (this device by default) is a member entitled to `group`'s keys. */
  holdsGroup(group: string, principalHex: string = this.#parts.identity.id): boolean {
    const at = this.#session.authority?.latest()
    if (at === undefined) return false
    return this.#parts.rights.can('read', { who: principalHex }) && groupAdmits(this.#parts.rights.authorityGenesis_, at.registers, group, principalHex, this.keyTime_(at))
  }

  /**
   * The authority time keys are given out at: this device's clock, never before the newest authority
   * fact. A reader whose `until` passed is no longer entitled, even on a log no fact followed it on.
   */
  keyTime_(at: AuthorityAt): number {
    return Math.max(this.#session.nowMs(), at.timeMs + 1)
  }

  /** Whether a reader's `until` passed since `group`'s current epoch started (`epochReaderExpired`): it is rotated before anything is sealed under it. */
  epochExpired_(group: string, at: AuthorityAt): boolean {
    const g = at.registers.groups.get(group)
    return g !== undefined && epochReaderExpired(authorityGenesisOf(this.#parts.genesis), at.registers, group, g.currentEpoch, this.keyTime_(at))
  }

  /** The key group a topic's domain is encrypted under (null for a public topic). */
  groupOfTopic(topic: string): string | null {
    const label = domainLabel(this.#session.peerDomain(this.#session.domainOf(topic))!)
    return label === 'public' ? null : label
  }

  /** Members entitled to `group`'s keys who published a wrap key, other than this device. */
  recipients_(group: string, except: ReadonlySet<string> = NO_ONE, explicitRecipient: string | null = null, added: ReadonlySet<string> = NO_ONE): LogMember[] {
    const authority = this.#session.authority
    if (!authority) return []
    const latest = authority.latest()
    // Keys go out on the authority as this device folds it, provisional admissions included: a new
    // member never waits for finality. Should the log refuse an admission later (late), the group
    // gets another key (`#followPending`, and `pending` of the epoch's entry)
    // A keyring gets its own keys too: whoever comes in as it next has nothing of this session
    const self = latest.registers.keyringScopes.has(this.#parts.identity.id) ? null : this.#parts.identity.id
    return this.#parts.rights.members().filter(m => {
      if (m.principalHex === self || except.has(m.principalHex) || !m.wrapKey || !m.capabilities.includes('read')) return false
      if (added.has(m.principalHex)) return true
      if (!this.holdsGroup(group, m.principalHex)) return false
      // An administrator explicitly admitting or enrolling/repairing a keyring chooses that recipient directly.
      if (explicitRecipient !== null && m.principalHex === explicitRecipient) return true
      return groupAdmits(this.#parts.rights.authorityGenesis_, latest.registers, group, m.principalHex, this.keyTime_(latest))
    })
  }

  /** Whether the final authority has this epoch of `group`. */
  #finalEpoch(group: string, epoch: string): boolean {
    const authority = this.#session.authority, finality = this.#session.finality(AUTHORITY_DOMAIN)
    return authority !== null && (finality.policy === null || authority.atTime(finality.finalThroughMs ?? -1).registers.groups.get(group)?.epochs.has(epoch) === true)
  }

  /** Whether the final authority admits `principalHex` to `group` with the wrap key it has now. */
  #finallyAdmitted(group: string, principalHex: PrincipalId): boolean {
    const authority = this.#session.authority
    if (!authority) return false
    const finality = this.#session.finality(AUTHORITY_DOMAIN)
    // A log whose authority has no signers ('none') is never final: its latest state decides
    if (finality.policy === null) return true
    const through = finality.finalThroughMs ?? -1
    const settled = authority.atTime(through)
    return authority.can(principalHex, 'read', this.#parts.genesis.logId, through) && groupAdmits(this.#parts.rights.authorityGenesis_, settled.registers, group, principalHex) &&
      settled.registers.wrapKeys.get(principalHex) === authority.latest().registers.wrapKeys.get(principalHex)
  }

  #pendingKey(): string {
    return `la/${this.#parts.genesis.logId}/pending-keys`
  }

  /** Who may have which group's key though their admission isn't final yet: group → member → the newest epoch they may have it of (`#followPending`). */
  readonly #pending = new Map<string, Map<PrincipalId, string>>()

  async loadPending_(): Promise<void> {
    const raw = await this.#parts.store.get(this.#pendingKey())
    if (raw === null) return
    try {
      for (const [group, members] of Object.entries(JSON.parse(new TextDecoder().decode(raw)) as Record<string, Record<string, string>>)) {
        this.#pending.set(group, new Map(Object.entries(members).filter((m): m is [PrincipalId, string] => isPrincipalId(m[0]) && typeof m[1] === 'string')))
      }
    } catch { /* unreadable: nobody to follow */ }
  }

  #keepingPending: Promise<unknown> = Promise.resolve()

  #keepPending(): void {
    const key = this.#pendingKey(), record = Object.fromEntries([...this.#pending].map(([group, members]) => [group, Object.fromEntries(members)]))
    this.#keepingPending = this.#keepingPending.then(async () => {
      if (Object.keys(record).length > 0) await this.#parts.store.put(key, utf8(JSON.stringify(record)))
      else if (this.#parts.store.delete !== undefined) await this.#parts.store.delete(key)
      else await this.#parts.store.put(key, utf8('{}'))
    }).catch(() => undefined)
  }

  /**
   * Keys go out before an admission is final, whoever hands them out: so every member's device follows who may have one. A member
   * whose admission is final is done with, and so is one who isn't let in any more once a newer epoch is final: until then that may be refused, and
   * theirs is the newest again.
   */
  #followPending(): void {
    const latest = this.#session.authority?.latest()
    if (latest === undefined) return
    const { policy, finalThroughMs } = this.#session.finality(AUTHORITY_DOMAIN)
    if (this.#pending.size === 0 && (policy === null || (finalThroughMs ?? -1) >= latest.timeMs)) return
    let changed = false
    for (const [group, g] of latest.registers.groups) {
      if (!this.mayStart_(group)) continue
      const before = this.#pending.get(group), members = new Map(before), readers = new Set(this.recipients_(group).map(m => m.principalHex))
      for (const id of new Set([...members.keys(), ...readers])) {
        if (this.#finallyAdmitted(group, id)) members.delete(id)
        else if (readers.has(id)) members.set(id, g.currentEpoch)
        // The epoch itself was refused: they may have the one before
        else if (!g.epochs.has(members.get(id)!)) members.set(id, g.currentEpoch)
        else if (this.#isNewer(g, members.get(id)!) && this.#finalEpoch(group, g.currentEpoch)) members.delete(id)
      }
      if (members.size === (before?.size ?? 0) && [...members].every(([id, epoch]) => before?.get(id) === epoch)) continue
      changed = true
      if (members.size > 0) this.#pending.set(group, members)
      else this.#pending.delete(group)
    }
    if (changed) this.#keepPending()
  }

  /** Whether the group has a newer epoch than this one. */
  #isNewer(g: GroupEpochRegister, epoch: string): boolean { return g.epochs.get(g.currentEpoch)! > (g.epochs.get(epoch) ?? 0) }

  /** Whether somebody who isn't let in any more may have the group's newest key: their admission was refused after they had been given it. */
  #heldByRefused(group: string, g: GroupEpochRegister): boolean {
    const members = this.#pending.get(group)
    if (members === undefined) return false
    const readers = new Set(this.recipients_(group).map(m => m.principalHex))
    return [...members].some(([id, epoch]) => !readers.has(id) && !this.#isNewer(g, epoch))
  }

  /**
   * Start a new epoch of every group this device may key that needs one: a declared group with no
   * epoch yet (an excluded creator could not key it), a stale group (a member left it), or one whose
   * current epoch a reader's `until` passed. Whether it started any. One rotation runs at a time: the
   * next starts from what the last one did. `inTurnOnly`: only what it is this device's turn to do (`LogKeyDelivery`).
   */
  rotateStale_(inTurnOnly = false): Promise<boolean> {
    const run = inTurn(this.#rotating, async () => {
      const targets = this.groupsToRotate_().filter(group => !inTurnOnly || this.#parts.delivery.keyTurn_(this.#parts.delivery.epochWork_(group)) <= Date.now())
      if (targets.length > 0) await this.startEpochs_(targets)
      return targets.length > 0
    })
    this.#rotating = run
    return run
  }

  #rotating: Promise<unknown> = Promise.resolve()
  get rotating_(): Promise<unknown> { return this.#rotating }

  /** The groups `rotateStale` would start a new epoch of now. */
  groupsToRotate_(): string[] {
    this.#followPending()
    const at = this.#session.authority?.latest()
    if (at === undefined) return []
    const keyer = this.#parts.rights.can('admit') || this.#parts.rights.can('courier')
    // A writer may rekey stale or expired groups only (the log lets it heal a group a removed or
    // expired device reads), and any member those of its circles
    const may = (group: string): boolean => keyer || isCircle(group) || this.#parts.rights.can('write')
    const groups = new Set<string>(at.registers.staleGroups)
    for (const group of at.registers.groups.keys()) if (this.epochExpired_(group, at)) groups.add(group)
    // The log says of nobody that they were refused, so only who may start a key at any time does it here
    for (const [group, g] of at.registers.groups) if ((keyer || isCircle(group)) && this.#heldByRefused(group, g)) groups.add(group)
    if (keyer) {
      for (const d of this.#session.domains) {
        if (domainLabel(d) !== 'public' && !at.registers.groups.has(domainLabel(d))) groups.add(domainLabel(d))
      }
    }
    return [...groups].filter(group => may(group) && (at.registers.groups.has(group) ? this.mayStart_(group) : this.holdsGroup(group)))
  }

  /**
   * Whether this device is one that starts keys of a group: it reads it and has had a key of it. It need not have the newest one:
   * whoever started that may have given it to nobody, and the group would wait for them.
   */
  mayStart_(group: string): boolean { return this.holdsGroup(group) && this.#session.getGroupKey(group) !== null }

  /** One authority fact starting the next epoch of `groups`, sealed to their entitled members. */
  async startEpochs_(groups: readonly string[], { removed = NO_ONE, before = [], added = NO_ONE, heir, ...rest }: {
    /** The keyring that takes this one's place in the same entry: every key this one holds goes to it with the entry. */
    readonly heir?: { readonly principalHex: PrincipalId; readonly wrapKeyHex: string }
    readonly removed?: ReadonlySet<string>
    readonly before?: readonly AuthorityAssertion[]
    readonly added?: ReadonlySet<string>
    readonly insteadOf?: string
    readonly shown?: ShownWithKeys
    readonly along?: readonly LogPrincipalIdentity[]
  } = {}): Promise<{ readonly factId: string; readonly sent: boolean }> {
    const at = this.#session.authority!.latest()
    const assertions: AuthorityAssertion[] = [...before]
    const lockboxes: GroupLockbox[] = []
    const started: StartingEpochKey[] = []
    const ids: string[] = []
    for (const group of groups) {
      const g = at.registers.groups.get(group)
      const key = generateEpochKey()
      const recipients = this.recipients_(group, removed, null, added)
      const hidden = g !== undefined && (g.pseudonyms.get(g.currentEpoch)?.size ?? 0) > 0
      const to = recipients.map(r => ({ principalHex: r.principalHex, wrapKeyHex: at.registers.wrapKeys.get(r.principalHex)!, writes: this.#session.authority!.writes(r.principalHex) }))
      // (the keyring that takes this one's place is no member yet: it gets what this one gets)
      if (heir !== undefined && !isCircle(group) && this.holdsGroup(group)) to.push({ ...heir, writes: this.#session.authority!.writes(this.#parts.identity.id) })
      // A pseudonym is a right to write without a name: only writers get one (a reader holding one
      // could write unseen), this device included when it may write
      const seeds = new Map(to.map(r => [r.principalHex, hidden && r.writes ? createPseudonym() : null]))
      const mine = seeds.get(this.#parts.identity.id), own = mine !== undefined ? mine : hidden && this.#session.authority!.writes(this.#parts.identity.id) ? createPseudonym() : null
      // Whoever comes in by this very entry stands or falls with it
      const pending = recipients.filter(m => !added.has(m.principalHex) && !this.#finallyAdmitted(group, m.principalHex)).map(m => m.principalHex)
      const spec = groupEpoch(group, key, [...new Set([...seeds.values(), own])].flatMap(p => (p === null ? [] : [p.publicKey])))
      assertions.push({ relation: 'group_epoch', ...spec, ...(pending.length > 0 ? { pending } : {}) })
      for (const { principalHex, wrapKeyHex } of to) {
        const pseudonym = seeds.get(principalHex)
        const lockbox = await this.#parts.delivery.seal_(group, key, principalHex, wrapKeyHex, pseudonym?.seed)
        if (lockbox === null) continue
        lockboxes.push(lockbox)
        ids.push(owedKeyId(group, lockbox.epoch, principalHex, wrapKeyHex))
      }
      started.push({ group, key, ...(own !== null ? { pseudonymSeed: own.seed } : {}) })
    }
    // Its earlier keys go after the new ones: what doesn't fit the entry comes from whoever else holds them
    if (heir !== undefined) {
      for (const [group, g] of at.registers.groups) {
        if (isCircle(group) || !this.holdsGroup(group)) continue
        for (const epoch of g.epochs.keys()) {
          const held = this.#session.getGroupKey(group, epoch)
          const lockbox = held === null ? null : await this.#parts.delivery.seal_(group, held.key, heir.principalHex, heir.wrapKeyHex)
          if (lockbox !== null) lockboxes.push(lockbox)
        }
      }
    }
    // The session holds each key from the fold that shows its epoch (never after: a reader would see
    // this device's own epoch without its key), and not at all when the fact is refused
    // The lockboxes go to the service with it: they are owed where it didn't get there
    this.#parts.delivery.noteDelivered_(ids)
    let sent = false
    try {
      const said = await this.#parts.authority.say_(assertions, { ...rest, lockboxes, epochKeys: started })
      ;({ sent } = said)
      return said
    } finally { if (!sent) this.#parts.delivery.noteDelivered_(ids, false) }
  }

  /** The group keys this device waits for (`LogApplicationStatus.missingKeys`). */
  missingKeys_(): { readonly group: string; readonly epoch: string }[] {
    const out = new Map<string, { readonly group: string; readonly epoch: string }>()
    const add = (group: string, epoch: string) => { out.set(`${group}@${epoch}`, { group, epoch }) }
    // A fact of a group it is entitled to that it stopped reading at
    for (const { group, epoch } of this.#session.awaitingKeys.values()) if (this.#session.authority === null || this.holdsGroup(group)) add(group, epoch)
    const registers = this.#session.authority?.latest().registers
    // The current epoch of every group it is entitled to: what it reads and writes next is under
    // that key (an empty domain held for its checkpoint is not read until it comes)
    if (registers !== undefined) {
      for (const [group, g] of registers.groups) {
        if (this.#session.getGroupKey(group, g.currentEpoch) === null && this.holdsGroup(group)) add(group, g.currentEpoch)
      }
    }
    // Its own writes, queued until it holds the key they go out under
    for (const { group, epoch } of this.#session.writesAwaitingKeys) add(group, epoch)
    return [...out].sort(([x], [y]) => x < y ? -1 : 1).map(([, key]) => key)
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogGroupKeysCalls = Pick<LogGroupKeys, 'holdsGroup' | 'groupOfTopic'>
