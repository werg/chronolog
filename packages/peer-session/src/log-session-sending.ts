import { votedOn } from './entry-log.js'
import { idOfKey } from './log-keys.js'
import { contentOf } from './log-programs.js'
import type { SessionAsks } from './log-session-asks.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionTimes } from './log-session-times.js'
import type { GivenEntry, SubmitEntriesParams, SubmitEntryResult, SubmittedEntry } from './log-session-types.js'
import type { NamedContent } from './named-content.js'

/** What `SessionSending` uses of the session. */
export interface SessionSendingParts extends Pick<SessionBase, 'entries' | 'logId' | 'modulePrograms' | 'now'> {
  readonly host: Pick<SessionHost, 'at' | 'host' | 'withHostClock'>
  readonly publishing: Pick<SessionPublishing, 'giveNamed' | 'named'>
  readonly judging: Pick<SessionJudging, 'passKeys'>
  readonly lanes: Pick<SessionBatchLanes, 'giveWanted'>
  readonly asks: Pick<SessionAsks, 'askThrough' | 'asksWaiting' | 'tellDeadlines'>
  readonly times: Pick<SessionTimes, 'noteSent' | 'noteVoterClock'>
}

/** Handing entries to the host, and noting what it then has. */
export class SessionSending {
  readonly #parts: SessionSendingParts

  constructor(parts: SessionSendingParts) {
    this.#parts = parts
  }

  handIn(domain: string, copy: string, entry: Uint8Array): void {
    const on = votedOn(domain) ?? domain, own = this.#parts.host.at.handedIn.get(on) ?? new Map<string, Uint8Array>()
    this.#parts.host.at.handedIn.set(on, own.set(copy, entry))
  }

  /**
   * Give the service what was signed, each key only where it isn't there yet as far as this device knows. Of an entry whose signers' keys
   * it lacks after all, after a restore from an older copy for example, it says so, and that one goes again with them.
   * The same for content that an entry declares: what the service names as missing is sent, and the entry again.
   */
  async #giveSigned<R extends { readonly ok: boolean; readonly code?: unknown; readonly missing?: readonly string[]; readonly reason?: string }>(items: readonly GivenEntry[], send: (items: readonly GivenEntry[], again: boolean) => Promise<readonly R[]>): Promise<readonly R[]> {
    const given = items.map(item => this.withoutKnown(item)), results = [...await send(given, false)]
    const again = [...results.keys()].filter(i => { const res = results[i]!; return !res.ok && res.code === 'KEY_NEEDED' && given[i]!.keys.length < items[i]!.keys.length })
    if (again.length > 0) {
      for (const i of again) for (const key of items[i]!.keys) this.#parts.host.at.keys.delete(idOfKey(key)!)
      for (const [j, res] of (await send(again.map(i => items[i]!), true)).entries()) results[again[j]!] = res
    }
    const giveContent = async (of: readonly number[]): Promise<void> => {
      const cas = this.#parts.modulePrograms?.options.cas
      for (let named: NamedContent | null = null; ;) {
        const refused = of.filter(i => { const res = results[i]!; return !res.ok && res.code === 'CONTENT_UNAVAILABLE' })
        if (refused.length === 0) return
        named ??= cas === undefined ? null : await this.#parts.publishing.named(cas, refused.flatMap(i => contentOf({ label: 'public', entry: given[i]!.entry })))
        const over = named === null ? { why: 'this device keeps no content' } : await this.#parts.publishing.giveNamed(named, [...new Set(refused.flatMap(i => results[i]!.missing ?? []))])
        // One that can't be helped takes no other with it
        if (over !== null && refused.length > 1) { for (const i of refused) await giveContent([i]); return }
        if (over !== null) { const i = refused[0]!, res = results[i]!, { why, ...more } = over; results[i] = { ...res, ...more, reason: `${res.reason ?? ''}; ${why}` }; return }
        for (const [j, res] of (await send(refused.map(i => this.withoutKnown(items[i]!)), true)).entries()) results[refused[j]!] = res
      }
    }
    await giveContent([...results.keys()])
    for (const [i, res] of results.entries()) if (res.ok) this.noteThere(items[i]!)
    return results
  }

  /** `given` without the keys the service has, as far as this device knows. */
  withoutKnown<G extends GivenEntry>(given: G): G {
    return { ...given, keys: given.keys.filter(key => !this.#parts.host.at.keys.has(idOfKey(key)!)) }
  }

  /** The service took an entry with these keys. It answers without them, so one that came from here, such as a keyring's, is kept now. */
  noteThere({ keys }: GivenEntry): void {
    this.#parts.judging.passKeys(keys)
    for (const key of keys) this.#parts.host.at.keys.add(idOfKey(key)!)
  }

  /** Hand entries to the service. */
  async submitEntries(domain: string, items: readonly SubmittedEntry[], { content, ...more }: Omit<SubmitEntriesParams, 'domain' | 'items'> = {}): Promise<readonly SubmitEntryResult[]> {
    let sentMs = this.#parts.now()
    const wants: string[] = []
    this.#parts.asks.tellDeadlines(domain)
    const results = await this.#giveSigned(items, (some, again) => {
      sentMs = this.#parts.now()
      return this.#parts.host.withHostClock(() => this.#parts.host.host!.submitEntries(this.#parts.logId, { domain, items: some, ...more, ...(content !== undefined && !again ? { content } : {}) }))
    })
    for (const [i, res] of results.entries()) if (res.ok) {
      this.handIn(domain, res.entry.copy, items[i]!.entry)
      if (res.entry.wants !== undefined) wants.push(...res.entry.wants)
      this.askNowThere(domain, res.entry.copy)
      this.#parts.times.noteSent([res.entry.copy], sentMs)
      if (res.clock !== undefined) this.#parts.times.noteVoterClock(res.clock.by ?? null, res.entry.copy, res.clock.at)
    }
    if (wants.length > 0) await this.#parts.lanes.giveWanted(votedOn(domain)!, wants)
    return results
  }

  /** The service has an entry now: where somebody waits for its time to be closed, it is asked (`askClosing`). */
  askNowThere(domain: string, copy: string): void {
    const asked = this.#parts.asks.asksWaiting.get(copy), at = asked === undefined ? undefined : this.#parts.entries.known.get(domain)?.get(asked)?.head.at
    if (this.#parts.asks.asksWaiting.delete(copy) && at != null) this.#parts.asks.askThrough(domain, asked!, at)
  }
}
