import { circleId, isSealedCell, type LogCircle, type SealedCell } from './circles.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { LogAuthorityWriter } from './log-application-authority.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogPeers } from './log-application-peers.js'
import { sealGroupLockbox, type DomainLogGenesis, type GroupLockbox, type LogPrincipalIdentity, type LogSession } from './log-session.js'
import { openCell, sealCell } from './sealed-cell.js'
import { bytesToHex, hexToBytes, principalOf, type PrincipalId } from '@chronolog/canonical'
import { isCircle, type JsonValue } from '@chronolog/protocol'

/** What `LogApplicationSession.openSealed` found. */
export type OpenedCell = { readonly ok: true; readonly value: JsonValue } | { readonly ok: false; readonly reason: 'no-key' | 'damaged' }

/** What `LogCircles` works with. */
export interface LogCirclesParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly groups: Pick<LogGroupKeys, 'epochExpired_' | 'holdsGroup' | 'rotateStale_' | 'startEpochs_'>
  readonly peers: Pick<LogPeers, 'pushLockboxes_'>
}

/** Circles: some members share a key that nobody else on the page has, and seal cells with it. */
export class LogCircles {
  readonly #parts: LogCirclesParts
  readonly #session: LogSession

  constructor(parts: LogCirclesParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** The page's circles and who is in each. Everybody on the page sees that much, and nobody outside a circle what it is for. */
  circles(): readonly LogCircle[] {
    const regs = this.#session.authority?.latest().registers
    if (regs === undefined) return []
    return [...regs.circles].map(([id, circle]) => ({
      id, keepers: [...circle].flatMap(([m, keeps]) => (keeps ? [m] : [])), members: [...circle].flatMap(([m, keeps]) => (keeps ? [] : [m])),
    }))
  }

  /**
   * Start a circle: this device and those named share a key that nobody else on the page has, whoever
   * governs it included. Returns its id, for `sealFor`. Name a person's every device: members are devices.
   */
  async startCircle(others: { readonly keepers?: readonly string[]; readonly members?: readonly string[] } = {}): Promise<string> {
    const id = circleId(this.#parts.identity.id, bytesToHex(crypto.getRandomValues(new Uint8Array(16))))
    await this.changeCircle(id, { ...others, keepers: [this.#parts.identity.id, ...(others.keepers ?? [])] })
    return id
  }

  /**
   * Change who is in a circle: a keeper anybody, a member itself and its own person's other devices. All
   * who stay get a new key with it, so whoever leaves reads nothing sealed later, and whoever comes
   * nothing sealed before. A device that leaves cannot make that key: one of the others does when it next syncs.
   */
  async changeCircle(id: string, change: { readonly keepers?: readonly string[]; readonly members?: readonly string[]; readonly gone?: readonly string[] }): Promise<void> {
    const at = this.#session.authority?.latest()
    if (at === undefined) throw new Error('SESSION_NOT_SYNCED')
    const list = (keys: readonly string[] = []): PrincipalId[] => [...new Set(keys.map(principalOf))].sort()
    const keepers = list(change.keepers), members = list(change.members), gone = list(change.gone)
    const assertion: AuthorityAssertion = { relation: 'circle', circle: id, keepers, members, gone }
    const circle = at.registers.circles.get(id), was = (who: PrincipalId): boolean => circle?.has(who) === true
    const moves = [...keepers, ...members].some(who => !was(who)) || gone.some(was)
    if (!moves || gone.includes(this.#parts.identity.id)) await this.#parts.authority.say_([assertion])
    else await this.#parts.groups.startEpochs_([id], { removed: new Set(gone), before: [assertion], added: new Set([...keepers, ...members]) })
  }

  /** Hand every earlier key of a circle that this device holds to `member`: it then reads what was sealed before it came. */
  async shareCircleHistory(id: string, member: string): Promise<void> {
    const principalHex = principalOf(member)
    const at = this.#session.authority?.latest()
    if (at === undefined || !isCircle(id) || !this.#parts.groups.holdsGroup(id) || !this.#parts.groups.holdsGroup(id, principalHex)) throw Object.assign(new Error(`CIRCLE_NOT_IN:${id}`), { code: 'CIRCLE_NOT_IN' })
    const wrapKey = at.registers.wrapKeys.get(principalHex)
    if (wrapKey === undefined) throw Object.assign(new Error('WRAP_KEY_MISSING'), { code: 'WRAP_KEY_MISSING' })
    const lockboxes: GroupLockbox[] = []
    for (const epoch of at.registers.groups.get(id)!.epochs.keys()) {
      const held = this.#session.getGroupKey(id, epoch)
      if (held !== null) lockboxes.push(await sealGroupLockbox({ logId: this.#parts.genesis.logId, group: id, epochKey: held.key, recipientHex: principalHex, recipientWrapPublicKey: hexToBytes(wrapKey) }))
    }
    await this.#session.storeLockboxes(lockboxes)
    this.#parts.peers.pushLockboxes_(lockboxes)
  }

  /**
   * Seal `value` so that only the circle's members read it, for the one `place` where it will stand (the topic, row and
   * column, say): `openSealed` needs the same. While the circle is due a new key and this device cannot make it, it throws `CIRCLE_KEY_DUE`.
   */
  async sealFor(circle: string, value: JsonValue, place: readonly string[]): Promise<SealedCell> {
    const due = (): boolean => { const at = this.#session.authority?.latest(); return at !== undefined && (at.registers.staleGroups.has(circle) || this.#parts.groups.epochExpired_(circle, at)) }
    if (!isCircle(circle) || !this.#parts.groups.holdsGroup(circle)) throw Object.assign(new Error(`CIRCLE_NOT_IN:${circle}`), { code: 'CIRCLE_NOT_IN' })
    if (due()) await this.#parts.groups.rotateStale_().catch(() => false)
    const held = this.#session.getGroupKey(circle)
    if (due() || held === null || held.epoch !== this.#session.authority?.latest().registers.groups.get(circle)?.currentEpoch) throw Object.assign(new Error(`CIRCLE_KEY_DUE:${circle}`), { code: 'CIRCLE_KEY_DUE' })
    return sealCell(circle, held, value, place)
  }

  /** The look for keys shared with this device (`shareCircleHistory`), until boxes come in or it syncs on request. */
  #sharedKeys: Promise<number> | null = null

  /** What is in a sealed cell, or why this device cannot tell: it has no key for it (`no-key`), or it is no cell sealed for this `place` (`damaged`). */
  async openSealed(cell: unknown, place: readonly string[]): Promise<OpenedCell> {
    if (!isSealedCell(cell)) return { ok: false, reason: 'damaged' }
    let held = this.#session.getGroupKey(cell.circle, cell.epoch)
    // An earlier key somebody shared since: asked for once until there are new boxes, however many cells lack it
    if (held === null && this.#parts.groups.holdsGroup(cell.circle) && this.#session.online) {
      await (this.#sharedKeys ??= this.#session.adoptGroupKeys().catch(() => 0))
      held = this.#session.getGroupKey(cell.circle, cell.epoch)
    }
    if (held === null) return { ok: false, reason: 'no-key' }
    try { return { ok: true, value: await openCell(cell, held.key, place) } } catch { return { ok: false, reason: 'damaged' } }
  }

  /** Boxes came in, or somebody asks for the log: shared keys are looked for again. */
  lookAgain_(): void { this.#sharedKeys = null }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogCirclesCalls = Pick<LogCircles, 'circles' | 'startCircle' | 'changeCircle' | 'shareCircleHistory' | 'sealFor' | 'openSealed'>
