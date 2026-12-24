/**
 * Entries of keys without a right, in domains where programs decide themselves what a key may do (docs/BATCH_PROGRAMS.md#keys-without-a-right):
 * which ones a session takes, how a voter gets those that the service can't judge, and when its own go to the service again. A session loads
 * this with the first such entry or domain. How one entry is tried is in entry-trials.ts.
 */
import { hexToBytes } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import type { LogEntry } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, signHostRequest } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import type { EntryLogs } from './entry-log.js'
import { EntryTrials, type EntryTrialsHost } from './entry-trials.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { DomainRecord } from './log-session-types.js'
import type { EntryOffer } from './log-session-wire-limits.js'
import type { LogSession } from './log-session.js'

/** Callers of the service that a device which judges tells apart at once. */
const MAX_CALLERS = 1_024

export interface LogSessionTrialsAccess {
  readonly logId: string
  readonly identity: LogSession['identity']
  readonly orderingKey: LogSession['orderingKey']
  readonly host: LogSession['host']
  readonly online: boolean
  now(): number
  hostNow(): number
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  whileRunning<T>(run: () => Promise<T>): Promise<T>
  readonly authorityView: LogAuthorityView | null
  readonly domainSpecs: ReadonlyMap<string, DomainRecord>
  readonly entries: EntryLogs
  readonly trial: EntryTrialsHost
  certifies(domain: string): boolean
  votingPolicy(domain: string): object | null
  /** Who names an entry, by its id or a copy (`LogSession`): `log`, or the member that proposed it. */
  namedBy(domain: string, name: string): 'log' | object | null
  copiesOf(domain: string, ids: readonly string[]): readonly string[]
  /** Whether a write of this device waits to go to the service. */
  waits(id: string): boolean
  /** Ask the links for what was let go here and is named since. */
  askAgain(domain: string): void
  rebuildDomainEngine(domain: string): Promise<unknown>
  sequenceMoved(domain: string, why: 'content'): void
  readonly ingestPeerEntries: LogSession['ingestPeerEntries']
}

export class SessionTrials {
  readonly #s: LogSessionTrialsAccess
  readonly #trials: EntryTrials
  constructor(session: LogSessionTrialsAccess) { this.#s = session; this.#trials = new EntryTrials(session.trial) }

  /** By domain, the entries missing here that a batch being voted on names, each with who answers for it: one object for each member. */
  readonly #proposedNames = new Map<string, Map<string, object>>()
  readonly #answers = new Map<string, object>()

  /** The member whose batch, being voted on, names an entry that is missing here; null: none. */
  proposedBy(domain: string, name: string): object | null { return this.#proposedNames.get(domain)?.get(name) ?? null }
  /** What was put to the vote is decided, or is put to it anew. */
  decided(domains: ReadonlySet<string>): void { for (const domain of domains) this.#proposedNames.delete(domain) }

  /** A member put a batch to the vote with entries that this device doesn't hold. Perhaps it let them go because nothing came of them here. */
  heedProposed(domain: string, missing: readonly string[], by = ''): void {
    const names = this.#proposedNames.get(domain) ?? new Map<string, object>(), news = missing.filter(id => !names.has(id))
    if (news.length === 0) return
    const name = `${domain}/${by}`, member = this.#answers.get(name) ?? {}
    this.#answers.set(name, member)
    for (const id of news) names.set(id, member)
    this.#proposedNames.set(domain, names)
    void this.#s.whileRunning(async () => {
      if ((await this.#s.entries.takeWaiting(domain)).size > 0) await this.#s.rebuildDomainEngine(domain)
      this.#s.askAgain(domain)
    }).catch(() => undefined)
  }

  /** The public domains where this device settles what comes in, and programs decide themselves what a key may do. */
  get #judged(): string[] {
    const registers = this.#s.authorityView?.latest().registers
    return registers === undefined ? [] : [...this.#s.domainSpecs.values()].flatMap(({ domain }) => (domain !== AUTHORITY_DOMAIN &&
      domainLabel(this.#s.domainSpecs.get(domain)) === 'public' && registers.programsDecide(domain, null) && (this.#s.certifies(domain) || this.#s.votingPolicy(domain) !== null) ? [domain] : []))
  }

  /** Who asked the service for what (`#judged`), and the callers it was asked to hold back. */
  #offersAsked = ''
  /** The domains that the service knows of on this signal stream. */
  readonly #offersOpen = new Set<string>()
  readonly #callers = new Map<string, { readonly payer: object; heldBackUntilMs: number }>()

  /**
   * Ask the service for the entries that it can't judge and this device can (`LogService.takeOffers`); they come over the signal stream.
   * `opened`: that stream is a new one. Otherwise only where this device judges other domains than when it asked.
   */
  async takeOffers(opened = false): Promise<void> {
    const { host } = this.#s, domains = this.#judged, now = this.#s.now()
    const notFrom = [...this.#callers].flatMap(([from, { heldBackUntilMs }]) => (heldBackUntilMs > now ? [[from, heldBackUntilMs] as const] : [])), asked = JSON.stringify([domains, notFrom])
    if (host === null || !this.#s.online || (!opened && asked === this.#offersAsked)) return
    this.#offersAsked = asked
    if (opened) this.#offersOpen.clear()
    try {
      for (const domain of domains) {
        const key = this.#s.certifies(domain) ? this.#s.orderingKey! : this.#s.identity
        await this.#s.withHostClock(() => host.takeOffers(this.#s.logId, signHostRequest({
          action: 'take_offers', to: host.address, logId: this.#s.logId, body: { domain, listener: this.#s.identity.id, opened: !this.#offersOpen.has(domain), notFrom }, issuedAtMs: this.#s.hostNow(),
          signer: { publicKey: hexToBytes(key.publicKeyHex), signingSeed: key.signingSeed },
        })))
        this.#offersOpen.add(domain)
      }
    } catch (err) {
      this.#offersAsked = ''
      throw err
    }
  }

  /** An entry the service handed on (`ENTRY_OFFER_SIGNAL`): judged like one from a link, and whoever handed it in answers for it. */
  async ingestOffer({ domain, entry, keys, from }: EntryOffer): Promise<void> {
    if (!this.#judged.includes(domain)) return
    let caller = from === null ? undefined : this.#callers.get(from)
    if (from !== null && caller === undefined) {
      if (this.#callers.size >= MAX_CALLERS) this.#callers.delete(this.#callers.keys().next().value!)
      this.#callers.set(from, caller = { payer: {}, heldBackUntilMs: 0 })
    }
    await this.#s.ingestPeerEntries(domain, [entry], { keys, ...(caller === undefined ? {} : { from: caller.payer }) })
    const spent = caller === undefined ? 0 : this.#trials.spentFor(caller.payer)
    if (spent <= 0) return
    caller!.heldBackUntilMs = this.#s.now() + spent
    await this.takeOffers()
  }

  /**
   * Writes of this device that the service handed on to voters and doesn't keep. Each goes to it again once something changed that could have
   * them judged otherwise: a batch or a vote names it, somebody judges again where nobody did, what it reads changed here, or
   * batches came without it, twice as many each time.
   */
  readonly #offered = new Map<string, { readonly domain: string; readonly batches: number; left: number; told?: true }>()

  noteOffered(domain: string, id: string): void {
    const batches = Math.min(64, 2 * (this.#offered.get(id)?.batches ?? 0.5))
    this.#offered.set(id, { domain, batches, left: batches })
  }
  withVoters(domain: string, id: string): boolean {
    return (this.#offered.get(id)?.left ?? 0) > 0 && !this.#s.copiesOf(domain, [id]).some(copy => this.#s.namedBy(domain, copy) === 'log')
  }
  offerAgain(domain: string, id: string): void {
    const offered = this.#offered.get(id)
    if (offered === undefined || offered.left === 0) return
    offered.left = 0
    this.#s.sequenceMoved(domain, 'content')
  }
  offersMeetBatch(domains: ReadonlySet<string>): void {
    for (const [id, offered] of this.#offered) {
      if (!domains.has(offered.domain) || offered.left === 0) continue
      if (!this.#s.waits(id)) { this.#offered.delete(id); continue }
      if (offered.left === 1 || !this.withVoters(offered.domain, id)) this.offerAgain(offered.domain, id)
      else offered.left--
    }
  }
  /** Somebody judges again what the service can't. Whether a write of this device waited for that. */
  votersCame(): boolean {
    const waited = this.#offered.size > 0
    this.#offered.clear()
    return waited
  }
  /** Whether a write of this device that went to voters goes again with the next sync: said once for each time it goes, so a sync that can't send it asks for no other. */
  offersDue(): boolean {
    let due = false
    for (const [id, offered] of this.#offered) {
      if (offered.left > 0 || offered.told === true) continue
      if (this.#s.waits(id)) due = offered.told = true
      else this.#offered.delete(id)
    }
    return due
  }

  /** Which entries of keys without a right to take: those that something comes of, and those that a member stands for with the batch it proposed. */
  async tried(domain: string, entries: readonly LogEntry[], from: object | undefined): Promise<ReadonlySet<string>> {
    const payers = new Map<object, LogEntry[]>(), good = new Set<string>()
    for (const entry of entries) {
      const by = this.#s.namedBy(domain, entry.id), payer = by === null || by === 'log' ? from ?? this.#nobody : by
      payers.set(payer, [...payers.get(payer) ?? [], entry])
    }
    for (const [payer, some] of payers) {
      const member = payer !== from && payer !== this.#nobody
      let came: ReadonlyMap<string, boolean>
      try { came = await this.#trials.try(domain, some, payer, member) } catch (err) { throwHostFault(err); continue }
      for (const { id, copy } of some) { const covered = came.get(id); if (covered === true || (member && covered === false)) good.add(copy) }
    }
    return good
  }

  /** Answers for entries that no link brought. */
  readonly #nobody = {}
}
