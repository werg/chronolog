import type { SignedHostRequest } from './datalog-authority.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceSignalRelay } from './log-service-signal-relay.js'
import type { HostLogState } from './log-service-state.js'
import type { RelayedSignal } from './log-session-types.js'
import { LOG_CHANGED_SIGNAL, type LogChangeNotice, noticeForGuest } from './log-session-wire-limits.js'
import { LOG_VOTES_TOPIC } from './log-signal-constants.js'
import { packTagMail, placeOf, sortTagMail, type TagMail } from './tag-mail.js'
import type { PrincipalId } from '@chronolog/canonical'

/** What `ServiceSignalListeners` works with. */
export interface ServiceSignalListenersParts {
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'allows_'>
  readonly logs: Pick<ServiceLogs, 'getLog_' | 'loaded_'>
  readonly relay: Pick<ServiceSignalRelay, 'authorizeSignalWatch' | 'canUseSignals_' | 'hearsSignals_'>
}

/** Who hears the signals of a log, and what each of them may see. */
export class ServiceSignalListeners {
  readonly #parts: ServiceSignalListenersParts
  readonly #calls: ServiceCallQueue
  /**
   * Called with every signal relayed, so a host can push it to listeners it holds (hibernating
   * WebSockets, say) instead of their polling. `false`: nobody listens there whom the signal is for.
   */
  signalListener: ((logId: string, signal: RelayedSignal) => unknown) | null = null
  /** In-process signal streams (`watchSignals`): each hears what is relayed after its request for it. */
  readonly #watchers = new Set<{ readonly logId: string; readonly signerHex: PrincipalId; readonly push: (signal: RelayedSignal) => void; readonly end: () => void }>()
  /** By the mail as it came: who gets what of it. */
  readonly #sorted = new WeakMap<object, ReturnType<typeof sortTagMail>>()

  constructor(parts: ServiceSignalListenersParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  somebodyListens_(): boolean { return this.signalListener !== null || this.#watchers.size > 0 }

  /** Nothing happens in this log any more. */
  endWatches_(logId: string): void { for (const watcher of this.#watchers) if (watcher.logId === logId) watcher.end() }

  /** A relayed signal to the host's listener and to in-process watchers: a change notice as each watcher may see it (`#seenBy`). Whether somebody may have heard it. */
  emitSignal_(logId: string, signal: RelayedSignal): boolean {
    let heard = false
    try {
      heard = this.signalListener !== null && this.signalListener(logId, signal) !== false
    } catch {
      // A host's push failure is its own
    }
    const log = this.#parts.logs.loaded_.get(logId)
    for (const w of this.#watchers) {
      if (w.logId !== logId || signal.from === w.signerHex || (signal.to !== null && signal.to !== w.signerHex)) continue
      // Who was removed since hears no more, also of that
      if (log === undefined || log.state !== 'open') { if (signal.topic === LOG_CHANGED_SIGNAL) w.push(signal) } else if (this.#parts.relay.hearsSignals_(log, w.signerHex)) { const seen = this.#seenBy(log, w.signerHex, signal); if (seen !== null) { heard = true; w.push(seen) } }
    }
    return heard
  }

  /** A signal as `principalHex` may see it. A change notice: whole for a reader of the log, `noticeForGuest` otherwise. Votes by tag: its own part, null if there is none. */
  #seenBy(log: HostLogState, principalHex: PrincipalId, signal: RelayedSignal): RelayedSignal | null {
    if (signal.topic === LOG_VOTES_TOPIC) {
      const { m } = signal.payload as { readonly m?: readonly TagMail[] }
      // The signed frame that begins a chain: nobody but its author has a use for it
      if (m === undefined) return null
      let sorted = this.#sorted.get(m)
      if (sorted === undefined) this.#sorted.set(m, sorted = sortTagMail(m))
      const own = sorted.get(placeOf(principalHex))
      return own === undefined ? null : { ...signal, payload: { m: packTagMail(own) } }
    }
    if (signal.topic !== LOG_CHANGED_SIGNAL || signal.payload === null || this.#parts.callers.allows_(log, principalHex, 'read', log.genesis.logId)) return signal
    return { ...signal, payload: noticeForGuest(signal.payload as LogChangeNotice) }
  }

  /**
   * A signal stream in process (a host across a network serves one over a socket instead): checks
   * the signed `signal_poll` request, answers the signals not yet heard, then pushes each signal
   * relayed for the listener until `signal` aborts. A refusal rejects.
   */
  async watchSignals(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ): Promise<void> {
    if (signal.aborted) return
    const first = await this.#parts.relay.authorizeSignalWatch(request)
    if (signal.aborted) return
    let cursor = first.cursor, end!: () => void
    const ended = new Promise<void>(resolve => { end = resolve })
    signal.addEventListener('abort', end, { once: true })
    const watcher = {
      end,
      logId: request.logId, signerHex: first.signerHex,
      push: (item: RelayedSignal) => {
        cursor = Math.max(cursor, item.seq)
        const batch = { ring: first.ring, cursor, signals: [item] }
        // Delivered after the relay call returns, as a socket would
        queueMicrotask(() => { if (!signal.aborted) onSignals(batch) })
      },
    }
    this.#watchers.add(watcher)
    try {
      onSignals({ ring: first.ring, cursor: first.cursor, signals: first.signals })
      // The listener may stop on its first batch
      if (!signal.aborted) await ended
    } finally {
      signal.removeEventListener('abort', end)
      this.#watchers.delete(watcher)
    }
  }

  /**
   * Operator: a signal `signalListener` reported, as the host pushes it to `principalHex`'s socket:
   * `null` when it may no longer receive signals on `logId`; a change notice without what only
   * readers of the log may learn (`noticeForGuest`) when it may not read the log.
   */
  async signalFor(logId: string, principalHex: PrincipalId, signal: RelayedSignal): Promise<RelayedSignal | null> {
    return this.#calls.run_(async () => this.#pushed(await this.#parts.logs.getLog_(logId), principalHex, signal))
  }

  async #pushed(log: HostLogState, principalHex: PrincipalId, signal: RelayedSignal): Promise<RelayedSignal | null> {
    const seen = this.#seenBy(log, principalHex, signal)
    return seen !== null && await this.#parts.relay.canUseSignals_(log, principalHex, 'signal_poll') ? seen : null
  }

  /**
   * Operator: the same checks as signalFor for every intended listener, in input order.
   * One push reads one authority head. Recheck on every push, and fail closed for an
   * individual listener if its account lookup fails. Hosts still select recipients by key id.
   */
  async signalForMany(logId: string, principals: readonly PrincipalId[], signal: RelayedSignal): Promise<readonly (RelayedSignal | null)[]> {
    if (!principals.length) return []
    const listeners = [...principals]
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      const views = await Promise.all(listeners.map(key => this.#pushed(log, key, signal).catch(() => null)))
      if (signal.topic === LOG_VOTES_TOPIC) return views
      // Of any other signal #seenBy has exactly two non-null views, the original and the
      // public projection. Preserve object identity for one encoding per view.
      const guest = views.find(view => view !== null && view !== signal)
      return guest ? views.map(view => view === null || view === signal ? view : guest) : views
    })
  }
}

/** What of it is called on a `LogService`. */
export type ServiceSignalListenersCalls = Pick<ServiceSignalListeners, 'signalListener' | 'watchSignals' | 'signalFor' | 'signalForMany'>
