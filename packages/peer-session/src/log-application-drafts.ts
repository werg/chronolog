import type { LogLife } from './log-application-life.js'
import { OPERATION_ID } from './log-application-operations.js'
import type { LogLiveSignals } from './log-application-signals.js'
import type { LogOperation } from './log-application-write-types.js'
import type { LogWrites } from './log-application-writes.js'
import type { LogApplicationSession } from './log-application.js'
import type { LogDraft, LogDraftOptions, LogDrafts, LogDraftsApi } from './log-drafts.js'
import type { DomainLogGenesis, LogSession } from './log-session.js'
import { bytesToHex } from '@chronolog/canonical'
import type { BytesStore } from '@chronolog/records'

/** What `LogDraftDesk` works with. */
export interface LogDraftDeskParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly store: BytesStore
  readonly life: LogLife
  readonly clock: () => number
  readonly signals: Pick<LogLiveSignals, 'load_'>
  readonly writes: Pick<LogWrites, 'domainOf_' | 'ranAt_' | 'target_'>
}

/** Writes that are still open (docs/DRAFTS.md). Their code loads with the first one, whoever opens it. */
export class LogDraftDesk {
  readonly #parts: LogDraftDeskParts
  readonly #session: LogSession

  constructor(parts: LogDraftDeskParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** Loaded with the first draft, whoever opens it. */
  #drafts: Promise<LogDrafts<LogOperation>> | null = null

  get #draftsPrefix(): string { return `la/${this.#parts.genesis.logId}/draft/` }

  get open_(): Promise<LogDrafts<LogOperation>> {
    if (this.#drafts !== null) return this.#drafts
    const drafts = Promise.all([import(/*! @chronolog-lazy */ './log-drafts.js'), this.#parts.signals.load_()]).then(([{ draftsOf }, signals]) => draftsOf(this.#parts.app, {
      store: this.#parts.store,
      prefix: this.#draftsPrefix,
      now: this.#parts.clock,
      signals,
      family: this.#parts.writes.target_ === 'family',
      domainOfWrite: updates => this.#parts.writes.domainOf_(updates),
      ranAt: (request, atMs) => { this.#parts.writes.ranAt_(request, atMs) },
    }))
    drafts.catch(() => { if (this.#drafts === drafts) this.#drafts = null })
    this.#session.onWritten((author, request, atMs) => { drafts.then(all => { all.written(author, request, atMs) }, () => undefined) })
    return this.#drafts = drafts
  }

  /** Writes what an earlier session of this device left open. */
  async takeUp_(): Promise<void> {
    if ((await this.#parts.store.keys?.(this.#draftsPrefix) ?? []).length > 0) await (await this.open_).takeUp()
  }

  /**
   * A write that is still open (docs/DRAFTS.md): what somebody types, drags or draws, before it is finished. The others see at once what it will come to, and see
   * each change (`amend`). It becomes one entry when it ends: with `end()`, or by itself soon after nobody changes it any more.
   */
  draft({ operationId = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), ...draftText }: LogDraftOptions): LogDraft<LogOperation> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    if (!OPERATION_ID.test(operationId)) throw Object.assign(new Error('OPERATION_ID_INVALID'), { code: 'OPERATION_ID_INVALID' })
    const draft = this.open_.then(drafts => drafts.open({ ...draftText, operationId })), ended = draft.then(open => open.ended)
    ended.catch(() => undefined)
    return {
      operationId,
      ended,
      amend: async next => (await draft).amend(next),
      end: async () => (await draft).end(),
      drop: () => { draft.then(open => { open.drop() }, () => undefined) },
    }
  }

  /** Everybody's writes that are still open, and the state as it will be once they are written. */
  get api_(): LogDraftsApi {
    const all = () => this.open_
    return {
      list: async () => (await all()).list(),
      query: async (topic, input) => (await all()).query(topic, input),
      topic: async name => (await all()).topic(name),
      onChange: listener => {
        let stop: (() => void) | null = null, over = false
        all().then(drafts => { if (!over) stop = drafts.onChange(listener) }, () => undefined)
        return () => { over = true; stop?.() }
      },
    }
  }

  /** The state moved under them. */
  moved_(): void { this.#drafts?.then(drafts => { drafts.moved() }, () => undefined) }
  /** Somebody came who has not seen them. */
  showAgain_(): void { this.#drafts?.then(drafts => { drafts.showAgain() }, () => undefined) }
  /** Somebody else's. */
  receive_(...given: Parameters<LogDrafts<LogOperation>['receive']>): void { this.open_.then(drafts => { drafts.receive(...given) }, () => undefined) }
  /** End them all, where there are any. */
  endAll_(): Promise<unknown> | undefined { return this.#drafts?.then(all => all.endAll()).catch(() => undefined) }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogDraftDeskCalls = Pick<LogDraftDesk, 'draft'>
