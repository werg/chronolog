/**
 * Entries in a form of their own (docs/ENTRY_FORMAT.md) in a page log. So far the votes have it: the votes
 * on a domain are the entries of `votes/<domain>`, which isn't in the genesis and follows from the domain's
 * own record (`votesRecord`). A service stores such a row like any other, by the digest of its copy, and
 * hands it out along with the domain's own page. Over links it is a domain of its own.
 *
 * What an entry says is no business of this file: it checks that one belongs where it is, that its author's
 * signature holds, and opens it.
 */
import { authorId, bytesToHex, equalBytes, hexToBytes, throwHostFault } from '@chronolog/canonical'
import { decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'
import {
  copyBySealing, decodeAnyEntry, decodeEntry, encodeEntry, encodeSentEntry, entryCopy, entryId, entryRoot, entrySignatureCheck, PREWARM_MIN_CHECKS, readContents, sealEntries, sealHolds, sealingDigest,
  type Entry, type EntryHead, type EntryPart, type EntrySealing, type FactLabel, type SentEntry, type SignatureCheck,
} from '@chronolog/kernel'
import { domainLabel } from './domain-records.js'
import type { DomainRecord, GivenEntry, JointEntry, StoredLogEntry, SubmitEntryResult } from './log-session-types.js'

const VOTES = 'votes/'
/** The domain that holds the votes on `domain`. No domain of a genesis can have such a name. */
export const votesDomain = (domain: string): string => VOTES + domain
/** The domain whose votes `domain` holds, or null for any other. Nobody votes on votes. */
export const votedOn = (domain: string): string | null => domain.startsWith(VOTES) && !domain.startsWith(VOTES + VOTES) ? domain.slice(VOTES.length) : null
/** The record of the votes on `record`'s domain: the same people read them. Who votes and when is always shown, since every reader counts them. */
export const votesRecord = (record: DomainRecord): DomainRecord =>
  ({ ...record, domain: votesDomain(record.domain), topics: [], isDefaultDomain: false, privacy: { ...record.privacy, author: 'shown', authorTime: 'shown' }, uses: [] })

/** An entry that was checked and could be read. */
export interface LogEntry {
  /** What it is known by, whoever sealed it for whom, in hex. */
  readonly id: string
  /** The digest of this copy, in hex: what lists name. */
  readonly copy: string
  readonly head: EntryHead
  readonly parts: readonly EntryPart[]
}

/**
 * An entry opened for somebody who lacks the group's key and may not know its author: its encoding in clear, its author's whole
 * key, and for one that was sealed the digest of its sealing, which leads to the copy that its author signed and lists name.
 */
export interface OpenedEntry { readonly entry: Uint8Array; readonly sealing: Uint8Array | null; readonly key: Uint8Array }

/** What an opened entry is known by. Throws where it is none of this domain. The signature is not looked at. */
export function readOpened(logId: string, domain: string, { entry: bytes, sealing }: Omit<OpenedEntry, 'key'>): OuterEntry & { readonly entry: Entry } {
  const entry = decodeEntry(bytes), { head } = entry
  if (bytesToHex(head.log) !== logId || head.domain !== domain) throw new Error('ENTRY_ELSEWHERE: it names another log or domain')
  const id = entryId(head, entryRoot(entry.seed, entry.parts))
  return { entry, id, copy: sealing === null ? id : copyBySealing(id, sealing) }
}

/** The group `label` as an entry names it: `default` is 32 zero bytes. */
const groupOf = (label: FactLabel): Uint8Array => label === 'default' ? new Uint8Array(32) : hexToBytes(label)

export interface OuterEntry { readonly entry: Entry | SentEntry; readonly id: Uint8Array; readonly copy: Uint8Array }

/** The row of an entry in `record`'s domain, and what everybody can read of it. Throws where it doesn't belong there. The signature is not looked at. */
export function entryRow(logId: string, record: DomainRecord, bytes: Uint8Array): { readonly row: StoredLogEntry; readonly outer: OuterEntry } {
  const entry = decodeAnyEntry(bytes), sealing = 'sealing' in entry ? entry.sealing : null, label = domainLabel(record), { head } = entry
  if (bytesToHex(head.log) !== logId || head.domain !== record.domain) throw new Error('ENTRY_ELSEWHERE: it names another log or domain')
  if (head.at === null) throw new Error('ENTRY_HIDDEN: this domain shows who writes and when')
  // A voter that can't read the domain votes openly: it only knows what everybody may see
  if (sealing === null ? label !== 'public' && votedOn(record.domain) === null : label === 'public' || !equalBytes(sealing.group, groupOf(label))) throw new Error(`ENTRY_GROUP: this domain holds entries for ${label}`)
  const id = entryId(head, 'sealing' in entry ? entry.root : entryRoot(entry.seed, entry.parts)), copy = entryCopy(id, sealing)
  return { row: { domain: record.domain, label, factId: bytesToHex(copy), authorTime: head.at, entry: bytes }, outer: { entry, id, copy } }
}

/** Whether the author's signature holds: `key` is the whole key, and has to be the one the entry names. */
export const entryHolds = ({ entry, id, copy }: OuterEntry, key: Uint8Array): boolean =>
  equalBytes(authorId('ml-dsa-65', key), entry.head.by) && sealHolds(entry.seal, { id, copy }, key)

/** Seals an entry's contents (`entryContents`) for the holders of a group's key. What is sealed is bound to the entry's id. */
export async function sealFor(label: FactLabel, epoch: number, key: Uint8Array, contents: Uint8Array, id: Uint8Array): Promise<EntrySealing> {
  const { nonce, ciphertext } = await encryptEpochPayload(key, BigInt(epoch), contents, id)
  return { group: groupOf(label), epoch, nonce, ciphertext }
}

/** Entries as a session keeps them on the device. `unchecked`: its author's key wasn't known here yet. `unsent`: this device's own, and no service has it yet. */
export interface KeptEntry extends StoredLogEntry { readonly unchecked?: true; readonly unsent?: true }

export interface EntryLogHost {
  readonly logId: string
  /** The record of a domain that holds entries. */
  record(domain: string): DomainRecord
  /** The whole key behind an author's id, or null where this device doesn't know it (yet). */
  keyOf(domain: string, by: Uint8Array): Uint8Array | null
  /** Asks for the keys behind these ids, where they may sign in this domain. Resolves once the service has answered. */
  askKeys(domain: string, by: readonly Uint8Array[]): Promise<void>
  /** The signing seed for one of this device's own keys. */
  seedOf(by: Uint8Array): Uint8Array | null
  /** The key of a group's epoch, or null where nobody gave it to this device yet. `ask`: also the service. */
  groupKey(label: FactLabel, epoch: number, ask: boolean): Promise<Uint8Array | null>
  /** The newest epoch this device holds a key of. */
  newestKey(label: FactLabel): { readonly epoch: number; readonly key: Uint8Array } | null
  /** Dated further ahead than this device takes entries: it waits. */
  isFuture(domain: string, atMs: number): boolean
  /** Have these signatures checked elsewhere first where that is quicker: the checks here then find the answer. */
  precheck(checks: readonly SignatureCheck[]): Promise<void>
  keep(row: KeptEntry): void
  drop(row: StoredLogEntry): void
  /** Resolves once everything kept so far is durable. */
  stored(): Promise<void>
  /** These are new here. */
  taken(domain: string, copies: readonly string[], source: EntrySource, from?: object): void
}
export type EntrySource = 'author' | 'service' | 'peer' | 'store'

/** Most entries from links that wait for their author's key or for their date. Past it they are left out, and come again with the next comparison. */
export const MAX_WAITING_ENTRIES = 4096

interface Held { row: StoredLogEntry; entry: LogEntry | null }

/** Where entries go: those of one domain, each with its answer; or those of several in one request, and false if one of them was refused, which leaves none there. */
export interface EntryTaker {
  one(domain: string, items: readonly GivenEntry[]): Promise<readonly SubmitEntryResult[]>
  all(entries: readonly JointEntry[]): Promise<boolean>
}

/** The entries of a session, by domain. */
export class EntryLogs {
  readonly #host: EntryLogHost
  readonly #held = new Map<string, Map<string, Held>>()
  /** Whose author's key isn't known here, or whose time has not come. */
  readonly #waiting = new Map<string, KeptEntry>()
  readonly #unsent = new Map<string, StoredLogEntry>()
  /** Held for others, and by copy the domain: this device lacks the group's key. */
  readonly #unread = new Map<string, string>()
  #sending: Promise<unknown> = Promise.resolve()
  readonly #listeners = new Set<(domain: string, entries: readonly LogEntry[]) => void>()

  constructor(host: EntryLogHost) { this.#host = host }

  #of(domain: string): Map<string, Held> {
    let held = this.#held.get(domain)
    if (held === undefined) this.#held.set(domain, held = new Map<string, Held>())
    return held
  }

  /** Everything here that was checked and could be read, in no order. */
  of(domain: string): readonly LogEntry[] { return [...this.#held.get(domain)?.values() ?? []].flatMap(({ entry }) => entry ?? []) }

  /** The same as somebody can check them who lacks the group's key: all, or those of `only` by their ids. */
  async opened(domain: string, only?: ReadonlySet<string>): Promise<OpenedEntry[]> {
    const record = this.#host.record(domain), keyOf = this.#keysOf(record, false), out: OpenedEntry[] = []
    for (const { row, entry } of this.#held.get(domain)?.values() ?? []) {
      if (entry === null || only?.has(entry.id) === false) continue
      const { entry: sent, id } = entryRow(this.#host.logId, record, row.entry!).outer, key = this.#host.keyOf(domain, sent.head.by)
      if (key === null) continue
      if (!('sealing' in sent)) { out.push({ entry: row.entry!, sealing: null, key }); continue }
      const secret = await keyOf(sent.sealing.epoch), contents = secret === null ? null : await openSealing(sent, id, secret), inside = contents === null ? null : readContents(sent, contents)
      if (inside !== null) out.push({ entry: encodeEntry({ head: sent.head, ...inside, seal: sent.seal }), sealing: sealingDigest(sent.sealing), key })
    }
    return out
  }

  /** Calls `listener` with what is new and readable. An entry whose group's key comes later is given out then. */
  on(listener: (domain: string, entries: readonly LogEntry[]) => void): () => void {
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  /** What this device can give to others. */
  items(domain: string): { readonly timestamp: number; readonly id: string }[] {
    return [...this.#held.get(domain) ?? []].map(([id, { row }]) => ({ timestamp: row.authorTime, id }))
  }
  bytes(domain: string, copies: readonly string[]): Uint8Array[] { return copies.flatMap(copy => this.#held.get(domain)?.get(copy)?.row.entry ?? []) }

  /**
   * Takes entries. One that doesn't belong here or is not signed by its author is left out and counted
   * (`rejected`): nobody's junk stops the others. One whose author's key isn't known here waits.
   */
  async take(domain: string, given: readonly KeptEntry[], source: EntrySource, from?: object): Promise<{ readonly accepted: readonly string[]; readonly added: readonly string[]; readonly rejected: number }> {
    const record = this.#host.record(domain), held = this.#of(domain), accepted: string[] = [], added: string[] = [], readable: LogEntry[] = []
    const keyOf = this.#keysOf(record, source !== 'store')
    let rejected = 0
    const rows: (ReturnType<typeof entryRow> & { readonly one: KeptEntry; readonly stored: boolean })[] = []
    for (const one of given) {
      try { rows.push({ ...entryRow(this.#host.logId, record, one.entry!), one, stored: source === 'store' && one.unchecked !== true }) } catch (err) { throwHostFault(err); rejected++ }
    }
    if (source !== 'store') {
      const missing = rows.flatMap(({ row, outer: { entry: { head: { by } } } }) => (held.has(row.factId) || this.#host.keyOf(domain, by) !== null ? [] : [by]))
      if (missing.length > 0) {
        const answered = this.#host.askKeys(domain, missing)
        // A link has more to bring meanwhile, and what is missing is looked at again once it came
        if (source === 'service') await answered
      }
    }
    const checks: SignatureCheck[] = rows.flatMap(({ row, outer: { entry, copy }, stored }) => {
      const key = stored || held.has(row.factId) ? null : this.#host.keyOf(domain, entry.head.by), check = key === null ? null : entrySignatureCheck(entry.seal, copy, key)
      return check === null ? [] : [{ mldsa: check }]
    })
    if (checks.length >= PREWARM_MIN_CHECKS) await this.#host.precheck(checks)
    try {
      for (const { row, outer, one, stored } of rows) {
        const { factId: copy } = row, leave = () => { if (source === 'store' || one.unchecked === true) this.#leave(row) }, unsent = one.unsent === true ? { unsent: true as const } : {}
        if (held.has(copy)) { accepted.push(copy); continue }
        if (!stored) {
          const key = this.#host.keyOf(domain, outer.entry.head.by)
          if (key !== null && !entryHolds(outer, key)) { rejected++; leave(); continue }
          if (key === null || this.#host.isFuture(domain, row.authorTime)) { this.#wait({ ...row, ...unsent, unchecked: true }, source); continue }
        }
        const entry = await read(outer, keyOf)
        if (entry === 'broken') { rejected++; leave(); continue }
        this.#waiting.delete(copy)
        accepted.push(copy)
        // It may have come twice while it was opened
        if (held.has(copy)) continue
        held.set(copy, { row, entry })
        if (entry === null) this.#unread.set(copy, domain)
        if (one.unsent === true) this.#unsent.set(copy, row)
        if (!stored) this.#host.keep({ ...row, ...unsent })
        added.push(copy)
        if (entry !== null) readable.push(entry)
      }
    } finally {
      // Also where this device failed at one: those before it are here
      if (source === 'author') await this.#host.stored()
      if (added.length > 0) this.#host.taken(domain, added, source, from)
      this.#tell(domain, readable)
    }
    return { accepted, added, rejected }
  }

  /** Drops copies nobody needs any more, here and in the store. A link or the service may bring one again. */
  forget(domain: string, copies: readonly string[]): void {
    for (const copy of copies) {
      const row = this.#held.get(domain)?.get(copy)?.row
      if (row === undefined) continue
      this.#held.get(domain)!.delete(copy)
      this.#leave(row)
    }
  }

  /** An entry of this device's own. It is durable here before anybody gets it, also when it is given again. */
  async give(domain: string, bytes: Uint8Array): Promise<void> {
    const { row } = entryRow(this.#host.logId, this.#host.record(domain), bytes)
    const { accepted } = await this.take(domain, [{ ...row, unsent: true }], 'author')
    if (accepted.length === 0) { if (this.#waiting.has(row.factId)) this.#leave(row); throw new Error('ENTRY_NOT_TAKEN: its signature is wrong, its author is unknown here, or it is dated too far ahead') }
  }

  /** The authority went on, a group's key came, or time did: looks again at what waits. `ask`: the service too, for the keys missing. */
  async lookAgain(ask = false): Promise<void> {
    if (this.#waiting.size === 0 && this.#unread.size === 0) return
    const again = new Map<string, KeptEntry[]>()
    for (const row of this.#waiting.values()) again.set(row.domain, [...again.get(row.domain) ?? [], row])
    for (const [domain, rows] of again) await this.take(domain, rows, 'service')
    for (const domain of new Set(this.#unread.values())) {
      const readable: LogEntry[] = [], record = this.#host.record(domain), keyOf = this.#keysOf(record, ask), held = this.#of(domain)
      for (const [copy, of] of [...this.#unread]) {
        const one = of === domain ? held.get(copy) : undefined
        if (one === undefined) continue
        const entry = await read(entryRow(this.#host.logId, record, one.row.entry!).outer, keyOf)
        if (one.entry !== null || entry === null) continue
        this.#unread.delete(copy)
        if (entry === 'broken') { held.delete(copy); this.#leave(one.row); continue }
        one.entry = entry
        readable.push(entry)
      }
      this.#tell(domain, readable)
    }
  }

  /** The service gave `given` of a domain, and that was all it has: what is held here beside them goes to it again, at best effort. */
  again(domain: string, given: ReadonlySet<string>): void {
    for (const [copy, { row }] of this.#held.get(domain) ?? []) if (!given.has(copy)) this.#unsent.set(copy, row)
  }

  /** Gives the service what it has not got yet. What it refuses for now stays for the next time; what was sealed for an epoch that is over is sealed again. */
  send(to: EntryTaker): Promise<void> {
    const run = this.#sending.then(() => this.#send(to))
    this.#sending = run.catch(() => undefined)
    return run
  }

  async #send(to: EntryTaker): Promise<void> {
    const byDomain = new Map<string, { row: StoredLogEntry; key: Uint8Array }[]>()
    for (const row of this.#unsent.values()) {
      const key = this.#host.keyOf(row.domain, decodeAnyEntry(row.entry!).head.by)
      if (key !== null) byDomain.set(row.domain, [...byDomain.get(row.domain) ?? [], { row, key }])
    }
    const all = [...byDomain].flatMap(([domain, items]) => items.map(({ row, key }) => ({ row, given: { domain, entry: row.entry!, key } })))
    if (byDomain.size > 1 && all.length <= SENT_TOGETHER && await to.all(all.map(e => e.given))) {
      for (const { row } of all) { this.#unsent.delete(row.factId); this.#host.keep(row) }
      return
    }
    for (const [domain, items] of byDomain) {
      for (let from = 0; from < items.length; from += SENT_TOGETHER) {
        const some = items.slice(from, from + SENT_TOGETHER), results = await to.one(domain, some.map(({ row, key }) => ({ entry: row.entry!, key })))
        for (const [i, { row }] of some.entries()) {
          const result = results[i]
          if (result?.ok === true) { this.#unsent.delete(row.factId); this.#host.keep(row) }
          else if (result?.code === 'EPOCH_ROTATION_REQUIRED' || result?.code === 'EPOCH_EXPIRED') await this.#sealAgain(row)
        }
      }
    }
  }

  /** The same entry for the readers of now: its id stays, its copy is another. */
  async #sealAgain(row: StoredLogEntry): Promise<void> {
    const old = decodeAnyEntry(row.entry!), seed = this.#host.seedOf(old.head.by), newest = this.#host.newestKey(row.label)
    if (!('sealing' in old) || seed === null || newest === null || newest.epoch <= old.sealing.epoch) return
    const key = await this.#host.groupKey(row.label, old.sealing.epoch, true), id = entryId(old.head, old.root)
    const contents = key === null ? null : await openSealing(old, id, key)
    if (contents === null) return
    const sealing = await sealFor(row.label, newest.epoch, newest.key, contents, id), [seal] = sealEntries([entryCopy(id, sealing)], seed)
    await this.give(row.domain, encodeSentEntry({ ...old, sealing, seal: { signatures: [seal!.signatures[0]!, ...old.seal.signatures.slice(1)] } }))
    this.forget(row.domain, [row.factId])
  }

  /** The keys of a domain's group, each asked for once: a missing one costs a question to the service. */
  #keysOf(record: DomainRecord, ask: boolean): (epoch: number) => Promise<Uint8Array | null> {
    const asked = new Map<number, Promise<Uint8Array | null>>()
    return epoch => {
      let key = asked.get(epoch)
      if (key === undefined) asked.set(epoch, key = this.#host.groupKey(domainLabel(record), epoch, ask))
      return key
    }
  }

  #wait(row: KeptEntry, source: EntrySource): void {
    // A copy's digest leaves its signature out, so one from a link may stand there with a false one: the service has checked its own
    if (source === 'peer' && (this.#waiting.has(row.factId) || this.#waiting.size >= MAX_WAITING_ENTRIES)) return
    this.#waiting.set(row.factId, row)
    if (source !== 'store') this.#host.keep(row)
  }

  #leave(row: StoredLogEntry): void {
    this.#unsent.delete(row.factId)
    this.#waiting.delete(row.factId)
    this.#unread.delete(row.factId)
    this.#host.drop(row)
  }

  #tell(domain: string, entries: readonly LogEntry[]): void {
    if (entries.length === 0) return
    for (const listener of this.#listeners) { try { listener(domain, entries) } catch { /* its own trouble */ } }
  }
}

/** Entries one call to a service carries. */
const SENT_TOGETHER = 64

/** The entry for whoever can read it: null while the group's key is missing. */
async function read({ entry, id, copy }: OuterEntry, keyOf: (epoch: number) => Promise<Uint8Array | null>): Promise<LogEntry | null | 'broken'> {
  const known = { id: bytesToHex(id), copy: bytesToHex(copy), head: entry.head }
  if (!('sealing' in entry)) return { ...known, parts: entry.parts }
  const key = await keyOf(entry.sealing.epoch)
  if (key === null) return null
  const contents = await openSealing(entry, id, key), inside = contents === null ? null : readContents(entry, contents)
  return inside === null ? 'broken' : { ...known, parts: inside.parts }
}

/** What is in a sealing, or null where the key doesn't open it: then this copy is none, for every reader alike. */
async function openSealing({ sealing }: SentEntry, id: Uint8Array, key: Uint8Array): Promise<Uint8Array | null> {
  try { return await decryptEpochPayload(key, { epoch: BigInt(sealing.epoch), nonce: sealing.nonce, ciphertext: sealing.ciphertext }, id) } catch (err) { throwHostFault(err); return null }
}
