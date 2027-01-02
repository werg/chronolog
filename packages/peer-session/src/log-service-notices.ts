import { NOTICE_RESULT_BYTES, NOTICE_RESULT_COUNT, packResults, packResultsFromNodes, type ResultNode } from './log-result-nodes.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceNews } from './log-service-news.js'
import type { ServiceSignalListeners } from './log-service-signal-listeners.js'
import type { ServiceSignalRelay } from './log-service-signal-relay.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { GivenEntry, RelayedSignal } from './log-session-types.js'
import { LOG_CHANGED_SIGNAL, type LogChangeNotice } from './log-session-wire-limits.js'
import { bytesToHex } from '@chronolog/canonical'
import type { LogEntry } from '@chronolog/kernel'

/** What a log's next change notice names (`LogService.#announced`). */
interface Announced {
  /** `bytes`: of the entries and of `keyed`, the authors whose keys are beside the first of theirs. */
  publicBatch?: { domain: string; entries: GivenEntry[]; said: LogEntry[]; bytes: number } | null
  inlineNodes?: Map<string, Uint8Array>
  /** Null: not told which. */
  domains: Set<string> | null
  entries: string[] | null
  sealed: Map<string, string[]> | null
  sealedCount: number
  lockboxes: string[] | null
  votes: boolean
  /** Somebody judges entries again, where nobody did (`LogService.takeOffers`). */
  voters?: boolean
  asked: (readonly [domain: string, throughMs: number])[]
}

/** What `ServiceNotices` works with. */
export interface ServiceNoticesParts {
  readonly identity: LogPrincipalIdentity
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly listeners: Pick<ServiceSignalListeners, 'emitSignal_' | 'somebodyListens_'>
  readonly logs: Pick<ServiceLogs, 'loaded_'>
  readonly news: Pick<ServiceNews, 'tellSoon_'>
  readonly relay: Pick<ServiceSignalRelay, 'ring_'>
}

/** What listeners are told of what a call stored. */
export class ServiceNotices {
  readonly #parts: ServiceNoticesParts
  readonly #calls: ServiceCallQueue
  readonly #appended = new Set<string>()
  /**
   * Per log, what its next notice names (`LogChangeNotice`): the tags of the entries stored since the
   * last one, public ones apart from the others (by domain), each part `null` once more than
   * `NOTICE_MAX_ENTRIES` or after a restore (a listener then syncs), those of the lockboxes, and
   * whether votes or certificates were stored.
   */
  readonly #announced = new Map<string, Announced>()

  constructor(parts: ServiceNoticesParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** Tell what the call stored. Whoever misses a notice syncs later. */
  tellStored_(): void {
    try { this.#noticeAppended() } catch { this.#announced.clear() }
  }

  forgetNotices_(): void {
    this.#appended.clear()
    this.#announced.clear()
  }

  /** This log has something new: a notice goes out once the call is stored. */
  newIn_(logId: string): void { this.#appended.add(logId) }

  announce_(logId: string): Announced {
    let a = this.#announced.get(logId)
    if (a === undefined) this.#announced.set(logId, a = { domains: new Set(), entries: [], sealed: new Map(), sealedCount: 0, lockboxes: [], votes: false, asked: [] })
    return a
  }

  /**
   * Tell a host's pushed listeners (`signalListener`) that these logs hold new facts, votes or
   * key lockboxes (and run this service's duty as a voter for them): a `$log`
   * signal from the service, which no participant can send (their topics start with a letter or
   * digit). It is not kept in the ring, so it never displaces participants' signals; a listener
   * that misses one syncs when its stream reconnects. It carries a fresh mark: the ring's cursor
   * does not move for it, so a public pull names the mark
   * to get a page made after the notice from a cache in front of the service.
   */
  #noticeAppended(): void {
    if (this.#appended.size === 0) return
    const logs = [...this.#appended]
    this.#appended.clear()
    this.#parts.news.tellSoon_()
    if (!this.#parts.listeners.somebodyListens_()) {
      for (const logId of logs) this.#announced.delete(logId)
      return
    }
    for (const logId of logs) {
      const ring = this.#parts.relay.ring_(logId)
      const log = this.#parts.logs.loaded_.get(logId)
      const announced = this.#announced.get(logId)
      this.#announced.delete(logId)
      const payload: LogChangeNotice | null = log === undefined ? null : {
        mark: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(12))),
        // Votes are entries like others. Certificates go by a flag alone: a linked member that took none since syncs for them
        entries: announced === undefined ? [] : announced.entries,
        ...(announced === undefined || (announced.sealed !== null && announced.sealed.size === 0) ? {} : { sealed: announced.sealed === null ? null : [...announced.sealed] }),
        ...(announced === undefined || announced.lockboxes?.length === 0 ? {} : { lockboxes: announced.lockboxes }),
        ...(announced?.votes === true ? { votes: true } : {}),
        ...(announced?.domains === null ? {} : { domains: [...announced?.domains ?? []] }),
        ...(announced?.voters === true ? { voters: true } : {}),
        ...(announced === undefined || announced.asked.length === 0 ? {} : { asked: announced.asked }),
      }
      const batch = announced?.publicBatch
      let liveBatch: RelayedSignal['publicBatch']
      if (batch && batch.entries.length === announced?.entries?.length) {
        const remaining = Math.min(NOTICE_RESULT_BYTES, Math.max(0, 48 * 1024 - batch.bytes))
        let results: ResultNode[] = []
        if (remaining > 0) {
          if (announced.inlineNodes !== undefined && announced.inlineNodes.size > 0) {
            results = packResultsFromNodes(batch.said, announced.inlineNodes, remaining, NOTICE_RESULT_COUNT)
          }
          if (results.length === 0) {
            results = packResults(this.#calls.callCas_, batch.said, remaining, { maxNodes: NOTICE_RESULT_COUNT })
          }
        }
        liveBatch = { domain: batch.domain, entries: batch.entries, ...(results.length > 0 ? { results } : {}) }
      }
      this.#parts.listeners.emitSignal_(logId, {
        seq: ring.seq, from: this.#parts.identity.id, to: null, topic: LOG_CHANGED_SIGNAL, payload, sentAtMs: this.#parts.now(),
        ...(liveBatch !== undefined ? { publicBatch: liveBatch } : {}),
      })
    }
  }
}
