import { worksForPersonOf } from './authority-members.js'
import { isSeatGroup } from './authority-seats.js'
import { inCircle } from './circles.js'
import type { AuthorityRegisters} from './datalog-authority.js';
import type { SignedHostRequest } from './datalog-authority.js'
import { isLogHost } from './log-hosts.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceNotices } from './log-service-notices.js'
import type { ServiceStore } from './log-service-options.js'
import { type HostLogState, idOf, inForce } from './log-service-state.js'
import type { GroupLockbox } from './log-session-identity.js'
import { decodeRecord, LogStoreKeys } from './log-session-storage.js'
import { lockboxTag, MAX_LOCKBOX_PRESENCE, NOTICE_MAX_ENTRIES } from './log-session-wire-limits.js'
import { seatBoxProblem } from './seat-secrets.js'
import { isPrincipalId, type PrincipalId } from '@chronolog/canonical'
import { isCircle } from '@chronolog/protocol'
import type { BytesStoreEntry } from '@chronolog/records'

/** The same over the lockboxes, for another host of the log (`ServiceLockboxes.boxPage_`). */
const BOX_CURSOR = /^([0-9a-f]{8})\.(?:s(\d{15})|b(\d{15})\.(.*))$/u

const BOX_PAGE = 128

/** What `ServiceLockboxes` works with. */
export interface ServiceLockboxesParts {
  readonly store: ServiceStore
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'allows_' | 'checkRequest_'>
  readonly logs: Pick<ServiceLogs, 'getLog_'>
  readonly notices: Pick<ServiceNotices, 'announce_' | 'newIn_'>
}

/** The lockboxes of a log: kept for whom they are sealed to, and given to them and to whoever delivers keys. */
export class ServiceLockboxes {
  readonly #parts: ServiceLockboxesParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceLockboxesParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** Lockboxes after a cursor: first all that are here by their places (`b<seq>.<place>`), then those that came since (`s<seq>`). */
  async boxPage_(log: HostLogState, cursor: string): Promise<{ readonly lockboxes: readonly GroupLockbox[]; readonly more: boolean; readonly next: string }> {
    const { genesis: { logId }, store, authority } = log, at = BOX_CURSOR.exec(cursor), [, , seq, startSeq, place] = at?.[1] === store ? at : []
    const standing = (rows: readonly (GroupLockbox | null)[]) => rows.filter(lb => lb !== null).filter(lb => inForce(authority, lb))
    const page = async (prefix: string, after: string): Promise<{ readonly rows: readonly BytesStoreEntry[]; readonly more: boolean }> => {
      const rows: BytesStoreEntry[] = []
      for await (const row of this.#parts.store.iteratePrefix(prefix, { after: prefix + after, limit: BOX_PAGE + 1 })) if (row.key > prefix + after) { rows.push(row); if (rows.length > BOX_PAGE) break }
      return { rows: rows.slice(0, BOX_PAGE), more: rows.length > BOX_PAGE }
    }
    if (seq === undefined) {
      const start = startSeq ?? String(await this.#calls.lastSeq_()).padStart(15, '0'), prefix = LogStoreKeys.lockboxes(logId), { rows, more } = await page(prefix, place ?? '')
      return { lockboxes: standing(rows.map(({ value }) => decodeRecord<GroupLockbox>(value))), more, next: more ? `${store}.b${start}.${rows.at(-1)!.key.slice(prefix.length)}` : `${store}.s${start}` }
    }
    const prefix = LogStoreKeys.lockboxCame(logId), { rows, more } = await page(prefix, seq)
    const places = [...new Set(rows.map(({ value }) => decodeRecord<string>(value)))]
    return { lockboxes: standing(await this.#calls.getMany_<GroupLockbox>(places)), more, next: rows.length === 0 ? cursor : `${store}.s${rows.at(-1)!.key.slice(prefix.length)}` }
  }

  async putLockbox_(log: HostLogState, lb: GroupLockbox): Promise<void> {
    const logId = log.genesis.logId
    // A secret that the person's seat no longer names opens nothing any more
    if (isSeatGroup(lb.group)) for (const old of await this.#keptFor(log, lb.recipientHex)) if (isSeatGroup(old.group) && !inForce(log.authority, old)) {
      this.#calls.del_(LogStoreKeys.lockbox(logId, old.group, old.epoch, old.recipientHex))
      this.#calls.del_(LogStoreKeys.recipientLockbox(logId, old.recipientHex, old.group, old.epoch))
    }
    this.#calls.put_(LogStoreKeys.lockbox(logId, lb.group, lb.epoch, lb.recipientHex), lb)
    this.#calls.put_(LogStoreKeys.recipientLockbox(logId, lb.recipientHex, lb.group, lb.epoch), lb)
    if (log.authority.hosts !== null) this.#calls.put_(LogStoreKeys.lockboxCame(logId, String(await this.#calls.nextSeq_()).padStart(15, '0')), LogStoreKeys.lockbox(logId, lb.group, lb.epoch, lb.recipientHex))
    const announced = this.#parts.notices.announce_(logId)
    if (announced.lockboxes === null) return
    if (announced.lockboxes.length < NOTICE_MAX_ENTRIES) announced.lockboxes.push(lockboxTag(logId, lb))
    else announced.lockboxes = null
  }

  /**
   * Check lockboxes against the log's epochs: one that names an unknown epoch fails the whole
   * batch. A slot (group, epoch, recipient) is written once: a lockbox for a slot already filled
   * (`inForce`), or filled earlier in the same batch, is
   * answered as present and the box already kept stays (two devices delivering the same key at once
   * both succeed).
   * `fresh` are the lockboxes to keep; `present` the batch indexes of slots already filled.
   */
  async checkLockboxes_(
    log: HostLogState,
    registers: AuthorityRegisters,
    lockboxes: readonly GroupLockbox[],
    senderHex: string,
  ): Promise<
    | { readonly ok: true; readonly fresh: readonly GroupLockbox[]; readonly present: readonly number[] }
    | { readonly ok: false; readonly reason: string }
  > {
    const fresh: GroupLockbox[] = []
    const present: number[] = []
    const slots = new Set<string>()
    for (const [i, lb] of lockboxes.entries()) {
      if (isSeatGroup(lb.group)) {
        const reason = seatBoxProblem(registers, senderHex, lb)
        if (reason !== null) return { ok: false, reason }
      } else {
        // Slots are filled once: nobody else takes them from a circle
        if (isCircle(lb.group) && !inCircle(registers, lb.group, senderHex)) return { ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' }
        if (registers.groups.get(lb.group)?.epochs.has(lb.epoch) !== true) return { ok: false, reason: `LOCKBOX_EPOCH_UNKNOWN:${lb.group}@${lb.epoch}` }
      }
      const slot = LogStoreKeys.lockbox(log.genesis.logId, lb.group, lb.epoch, lb.recipientHex)
      const kept = slots.has(slot) ? lb : await this.#calls.get_<GroupLockbox>(slot)
      if (kept !== null && inForce(registers, kept)) {
        present.push(i)
        continue
      }
      slots.add(slot)
      fresh.push(lb)
    }
    return { ok: true, fresh, present }
  }

  /**
   * Store lockboxes uploaded by a reader of the log (signed `store_lockboxes` request). Each must
   * name an epoch of the log; pre-sealed boxes for future devices are allowed. A
   * slot is written once: `present` lists the indexes of lockboxes whose slot was already filled,
   * which keeps its first box. That is success, not a conflict: the recipient holds the epoch's key.
   */
  storeLockboxes(
    logId: string,
    request: SignedHostRequest<{ readonly lockboxes: readonly GroupLockbox[] }>,
  ): Promise<{ readonly ok: true; readonly present: readonly number[] } | { readonly ok: false; readonly reason: string }> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId, idOf(request.signer))
      const checked = await this.#parts.callers.checkRequest_(log, request, 'store_lockboxes', 'read')
      if (!checked.ok) return checked
      const lockboxes = request.body.lockboxes
      if (isLogHost(log.authority.hosts, checked.signerHex)) return await this.#copyLockboxes(log, lockboxes)
      const canDistribute =
        this.#parts.callers.allows_(log, checked.signerHex, 'admit', logId) ||
        this.#parts.callers.allows_(log, checked.signerHex, 'courier', logId)
      for (const lb of lockboxes) {
        if (!isPrincipalId(lb?.recipientHex)) {
          return { ok: false, reason: 'LOCKBOX_RECIPIENT_INVALID' }
        }
        // A person's secrets go to their own devices, whatever they may do on the page (`seatBoxProblem`), and what works for them gets its keys from them
        if (!canDistribute && lb.recipientHex !== checked.signerHex && !worksForPersonOf(log.authority, lb.recipientHex, checked.signerHex) && !isSeatGroup(lb.group) && !isCircle(lb.group)) {
          return { ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' }
        }
      }
      const boxes = await this.checkLockboxes_(log, log.authority, lockboxes, checked.signerHex)
      if (!boxes.ok) return boxes
      for (const lb of boxes.fresh) await this.putLockbox_(log, lb)
      // A member waiting for its key hears of it as of a new fact (it has no timer while pushed)
      if (boxes.fresh.length > 0) this.#parts.notices.newIn_(logId)
      return { ok: true as const, present: boxes.present }
    })
  }

  /** Lockboxes that another host took: whoever sealed them was judged there. Those in force whose place is empty here come in. */
  async #copyLockboxes(log: HostLogState, lockboxes: readonly GroupLockbox[]): Promise<{ readonly ok: true; readonly present: readonly number[] }> {
    const present: number[] = []
    for (const [i, lb] of lockboxes.entries()) {
      const kept = isPrincipalId(lb?.recipientHex) && inForce(log.authority, lb) ? await this.#calls.get_<GroupLockbox>(LogStoreKeys.lockbox(log.genesis.logId, lb.group, lb.epoch, lb.recipientHex)) : lb
      if (kept !== null && inForce(log.authority, kept)) { present.push(i); continue }
      if (kept === lb) continue
      await this.putLockbox_(log, lb)
      this.#parts.notices.newIn_(log.genesis.logId)
    }
    return { ok: true, present }
  }

  /**
   * A recipient's sealed lockbox for a group epoch, asked by the recipient or a key courier (`deliver_keys`): it opens only for
   * its recipient, but whether there is one says who is in a group.
   */
  fetchLockbox(logId: string, request: SignedHostRequest<{ readonly group: string; readonly epoch: string | null; readonly recipientHex: string }>): Promise<GroupLockbox | null> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      const checked = await this.#parts.callers.checkRequest_(log, request, 'fetch_lockbox', null)
      if (!checked.ok) throw new Error(checked.reason)
      const { group, epoch, recipientHex } = request.body
      if (checked.signerHex !== recipientHex && !this.#parts.callers.allows_(log, checked.signerHex, 'courier', logId)) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
      }
      const kept = epoch !== null ? await this.#calls.get_<GroupLockbox>(LogStoreKeys.lockbox(logId, group, epoch, recipientHex))
        : (await this.#keptFor(log, recipientHex as PrincipalId)).find(lb => lb.group === group) ?? null
      return kept !== null && inForce(log.authority, kept) ? kept : null
    })
  }

  /**
   * Every lockbox sealed to `recipientHex` (one request, however many groups and epochs), asked by
   * the recipient (or a device holding its private keys, as a keyring) or a key courier.
   */
  listLockboxes(logId: string, request: SignedHostRequest<{ readonly recipientHex: string }>): Promise<readonly GroupLockbox[]> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      const checked = await this.#parts.callers.checkRequest_(log, request, 'list_lockboxes', null)
      if (!checked.ok) throw new Error(checked.reason)
      const recipientHex = request.body?.recipientHex
      if (!isPrincipalId(recipientHex)) throw new Error('LOCKBOX_RECIPIENT_INVALID')
      if (checked.signerHex !== recipientHex && !this.#parts.callers.allows_(log, checked.signerHex, 'courier', logId)) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
      }
      return this.lockboxesFor_(log, recipientHex)
    })
  }

  /**
   * Which recipients already hold a lockbox for each group epoch asked about: what a device that
   * delivers keys (`admit`, `deliver_keys`; for a circle, a member; for what works for somebody, their devices) checks before sealing, in one request for up to
   * `MAX_LOCKBOX_PRESENCE` recipients (by the ids of their keys).
   * Returns, for each epoch asked about, those that hold one.
   */
  lockboxPresence(
    logId: string,
    request: SignedHostRequest<{ readonly epochs: readonly { readonly group: string; readonly epoch: string; readonly recipients: readonly string[] }[] }>,
  ): Promise<readonly (readonly string[])[]> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      const checked = await this.#parts.callers.checkRequest_(log, request, 'lockbox_presence', null)
      if (!checked.ok) throw new Error(checked.reason)
      const courier = ['admit', 'courier'].some(a => this.#parts.callers.allows_(log, checked.signerHex, a, logId))
      const epochs: readonly unknown[] = Array.isArray(request.body?.epochs) ? request.body.epochs : []
      const asked = epochs.map(e => {
        const { group, epoch, recipients } = (e ?? {}) as { group?: unknown; epoch?: unknown; recipients?: unknown }
        if (typeof group !== 'string' || typeof epoch !== 'string' || !Array.isArray(recipients)) {
          throw new Error('LOCKBOX_PRESENCE_INVALID')
        }
        const theirs = () => recipients.every(r => isPrincipalId(r) && worksForPersonOf(log.authority, r, checked.signerHex))
        if (!(isCircle(group) ? inCircle(log.authority, group, checked.signerHex) : courier || theirs())) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only a device that delivers keys')
        return { group, epoch, recipients: recipients as readonly unknown[] }
      })
      if (asked.reduce((n, e) => n + e.recipients.length, 0) > MAX_LOCKBOX_PRESENCE) {
        throw new Error(`LOCKBOX_PRESENCE_INVALID: at most ${MAX_LOCKBOX_PRESENCE} recipients`)
      }
      const held: string[][] = []
      for (const { group, epoch, recipients } of asked) {
        // One scan of the epoch's lockboxes, whatever the number of recipients asked about
        const prefix = LogStoreKeys.lockbox(logId, group, epoch, '')
        const present = new Set((await this.#calls.scan_(prefix)).filter(e => inForce(log.authority, decodeRecord<GroupLockbox>(e.value))).map(e => e.key.slice(prefix.length)))
        held.push(recipients.filter((r): r is string => typeof r === 'string' && present.has(r)))
      }
      return held
    })
  }

  async lockboxesFor_(log: HostLogState, principalHex: PrincipalId): Promise<GroupLockbox[]> {
    return (await this.#keptFor(log, principalHex)).filter(lb => inForce(log.authority, lb))
  }

  /** All that are kept, also those that count no more. */
  async #keptFor(log: HostLogState, principalHex: PrincipalId): Promise<GroupLockbox[]> {
    return (await this.#calls.scan_(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))).map(e => decodeRecord<GroupLockbox>(e.value))
  }

  async committedFor_(log: HostLogState, principalHex: PrincipalId): Promise<GroupLockbox[]> {
    const out: GroupLockbox[] = []
    for await (const e of this.#parts.store.iteratePrefix(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))) {
      const lb = decodeRecord<GroupLockbox>(e.value)
      if (inForce(log.authority, lb)) out.push(lb)
    }
    return out
  }
}

/** What of it is called on a `LogService`. */
export type ServiceLockboxesCalls = Pick<ServiceLockboxes, 'storeLockboxes' | 'fetchLockbox' | 'listLockboxes' | 'lockboxPresence'>
