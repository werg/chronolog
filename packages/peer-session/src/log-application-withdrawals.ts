import { MAX_WITHDRAW_FACTS } from './authority-relations.js'
import { domainLabel } from './domain-records.js'
import type { LogAuthorityWriter } from './log-application-authority.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogPageSettings } from './log-application-page-settings.js'
import { subjectOf } from './log-application-rights.js'
import type { LogApplicationSession } from './log-application.js'
import type { DomainLogGenesis, LogSession } from './log-session.js'
import { unpackCertificate } from './settled-sequence.js'

/** What `LogWithdrawals` works with. */
export interface LogWithdrawalsParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly authority: Pick<LogAuthorityWriter, 'say_'>
  readonly publishing: Pick<LogCheckpointPublishing, 'signsStates_' | 'tryPublish_'>
  readonly settings: Pick<LogPageSettings, 'allReplay_'>
}

/** Taking back and hiding what was written. */
export class LogWithdrawals {
  readonly #parts: LogWithdrawalsParts
  readonly #session: LogSession

  constructor(parts: LogWithdrawalsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /**
   * Withdraw facts (needs `moderate`): they never happened. Every device folds the domain again
   * without them, an administrator's device publishes a checkpoint without them at its next sync, and
   * the service hands out neither their bodies nor content only they declared, and never sequences
   * them again. Copies devices took before stay with them (docs/FINALITY.md#bans-and-withdrawal).
   * What was asked for `once` stays asked for: who tries again is told that it counted. That needs the entry on this device.
   * `topic` names the domain of facts this device does not hold (default: the log's only one).
   * Refused in a domain with an order (`AUTHORITY_WITHDRAW_ORDERED`): `hide` is for those.
   * A write of this device that nobody was given yet is taken back at once, and needs no right.
   */
  async withdraw(factIds: readonly string[], options: { readonly topic?: string } = {}): Promise<void> {
    const byDomain = new Map<string, Set<string>>()
    for (const id of factIds) {
      if (await this.#session.takeBack(id)) continue
      const { domain, ids } = await this.#locateFact(id, options.topic)
      for (const each of ids) byDomain.set(domain, (byDomain.get(domain) ?? new Set()).add(each))
    }
    for (const [domain, ids] of byDomain) await this.forget_(domain, [...ids])
  }

  /**
   * Hide the content of settled facts of a domain with an order (needs `moderate`). Their ids, their
   * places in the order and what they did to the state stay, the same on every device: nobody takes a
   * final write out of an order. The service hands out neither their bodies nor content only they
   * declared, this device and its links pass them on no more, and `finalCommands` lists them with
   * `hidden: true` and no `input`. What the domain's program keeps of them in its state stays too: only
   * a command of the program takes that away. Copies devices took before stay with them.
   *
   * No program folds a fact without its body, so a device that never had one goes on from a
   * checkpoint past it: this device publishes one first if it may, else the next administrator's
   * device to sync does, and until then a new device waits there (`HISTORY_PRUNED`).
   */
  async hide(factIds: readonly string[], options: { readonly topic?: string } = {}): Promise<void> {
    const batches = new Map<string, { readonly domain: string; readonly height: number; readonly ids: Set<string> }>()
    for (const id of factIds) {
      const { domain, ids } = await this.#locateFact(id, options.topic)
      const height = await this.#settledHeight(domain, ids)
      const key = `${domain}\0${height}`
      const batch = batches.get(key) ?? { domain, height, ids: new Set() }
      for (const each of ids) batch.ids.add(each)
      batches.set(key, batch)
    }
    for (const domain of new Set([...batches.values()].map(b => b.domain))) {
      if (this.#parts.publishing.signsStates_() && !this.#parts.settings.allReplay_()) await this.#parts.publishing.tryPublish_(domain)
    }
    for (const { domain, height, ids } of batches.values()) await this.forget_(domain, [...ids], height)
  }

  /** One `withdraw` (`hide` with a height) for each `MAX_WITHDRAW_FACTS` of `ids`. */
  async forget_(domain: string, ids: readonly string[], height?: number): Promise<void> {
    const sorted = [...ids].sort()
    for (let i = 0; i < sorted.length; i += MAX_WITHDRAW_FACTS) {
      const some = sorted.slice(i, i + MAX_WITHDRAW_FACTS)
      const sealings = height === undefined ? this.#session.withdrawnSealings(domain, some) : [], requests = height === undefined ? await this.#session.withdrawnRequests(domain, some) : []
      await this.#parts.authority.say_([height === undefined ? { relation: 'withdraw', domain, factIds: some, ...(sealings.length > 0 ? { sealings } : {}), ...(requests.length > 0 ? { requests } : {}) } : { relation: 'hide', domain, height, factIds: some }])
    }
  }

  /** The domain of a fact with every id the log knows it by there. One this device lacks is in that of `topic`, or in the log's only one. */
  async #locateFact(factId: string, topic?: string): Promise<{ readonly domain: string; readonly ids: readonly string[] }> {
    await this.#session.holdFact(factId)
    const held = this.#session.heldAs(factId)
    if (held !== undefined) return held
    const { domains } = this.#session, spec = topic === undefined ? domains.length === 1 ? domains[0] : undefined : this.#session.peerDomain(this.#session.domainOf(topic))
    if (spec === undefined) throw new Error(`FACT_NOT_HELD: ${factId}: name a topic of its domain`)
    // The service knows a sealed entry by an id only a device that holds it can tell
    if (domainLabel(spec) !== 'public') throw new Error(`FACT_NOT_HELD: ${factId} of the private domain ${spec.domain}`)
    return { domain: spec.domain, ids: [factId] }
  }

  /** The height that settled the fact known by `ids`: from the batches held here, else from the service's. */
  async #settledHeight(domain: string, ids: readonly string[]): Promise<number> {
    const height = this.#session.settledHeight(domain, ids)
    if (height !== undefined) return height
    const host = this.#session.host
    for (let after = 0; host !== null;) {
      const page = await host.certificatesAfter(this.#parts.genesis.logId, domain, after, this.#session.reader(domain))
      for (const packed of page.certificates) {
        const { batch } = unpackCertificate(this.#parts.genesis.logId, domain, packed)
        if (batch.ids.some(id => ids.includes(id))) return batch.height
        after = Math.max(after, batch.height)
      }
      if (!page.more) break
    }
    throw new Error(`HIDE_NOT_SETTLED: no batch of ${domain} settled ${ids[0]!}`)
  }

  /**
   * Withdraw the facts this device holds by `subject`: a key (or its id) or `acct:<id>` (the account a
   * guest's credential names). Final facts always; with `provisional`, also those not final yet
   * (its current fold's), so an administrator undoes a vandal at once instead of after finality.
   * With `sinceMs`, only facts dated at or after it ("undo this guest's changes since T"). In a
   * domain with an order nothing is taken back: the content of what settled there is hidden (`hide`).
   * Returns the ids withdrawn and hidden. Pair with `ban` to stop more: a ban judges a fact at its own date, so a key
   * may still deliver facts dated before its ban until the signers have closed that time;
   * a sweep with `provisional` once the domain is final past the ban catches them, and none is taken any more (docs/FINALITY.md#bans-and-withdrawal).
   */
  async withdrawBy(subject: string, options: { readonly sinceMs?: number; readonly provisional?: boolean } = {}): Promise<readonly string[]> {
    const asked = { ...options }
    return (await import('./log-history.js')).withdrawBy(this.#parts.app, subjectOf(subject), asked)
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogWithdrawalsCalls = Pick<LogWithdrawals, 'withdraw' | 'hide' | 'withdrawBy'>
