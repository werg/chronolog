import type { LogLife } from './log-application-life.js'
import type { LogApplicationSession } from './log-application.js'
import type { GivenEntry } from './log-session-types.js'
import type { LogSession } from './log-session.js'

/** What `LogFamilyFacts` works with. */
export interface LogFamilyFactsParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly life: LogLife
}

/** Facts that go between a log and its copies (docs/FORKS.md). */
export class LogFamilyFacts {
  readonly #parts: LogFamilyFactsParts
  readonly #session: LogSession

  constructor(parts: LogFamilyFactsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /**
   * Family-targeted command facts this device holds final, across the public domains, exactly as
   * signed: what a copy following this log, or a parent merging from it, imports. `after` is the
   * per-domain place a previous call returned (`next`).
   */
  familyFacts(after: Readonly<Record<string, { readonly authorTimeMs: number; readonly factId: string }>> = {}, limit = 256): {
    readonly facts: readonly { readonly domain: string; readonly factId: string; readonly entry: GivenEntry }[]
    readonly next: Readonly<Record<string, { readonly authorTimeMs: number; readonly factId: string }>>
  } {
    const facts: { domain: string; factId: string; entry: GivenEntry }[] = []
    const next: Record<string, { authorTimeMs: number; factId: string }> = { ...after }
    for (const { domain, privacy } of this.#session.domains) {
      if (privacy.content !== 'public') continue
      const page = this.#session.familyFacts(domain, { ...(after[domain] !== undefined ? { after: after[domain] } : {}), limit })
      for (const f of page) {
        facts.push({ domain, factId: f.factId, entry: { entry: f.entry, keys: f.keys } })
        next[domain] = { authorTimeMs: f.authorTimeMs, factId: f.factId }
      }
    }
    return { facts, next }
  }

  /**
   * `familyFacts` that also reaches before a domain's checkpoint, fetching those facts from the
   * service, or from this device's store where it has them (`LogSession.fetchFamilyFacts`): what
   * following and merging use, since a session holds only the facts after the state it started from.
   */
  async fetchFamilyFacts(after: Readonly<Record<string, { readonly authorTimeMs: number; readonly factId: string }>> = {}, limit = 256): Promise<{
    readonly facts: readonly { readonly domain: string; readonly factId: string; readonly entry: GivenEntry }[]
    readonly next: Readonly<Record<string, { readonly authorTimeMs: number; readonly factId: string }>>
  }> {
    const facts: { domain: string; factId: string; entry: GivenEntry }[] = []
    const next: Record<string, { authorTimeMs: number; factId: string }> = { ...after }
    for (const { domain, privacy } of this.#session.domains) {
      if (privacy.content !== 'public') continue
      const page = await this.#session.fetchFamilyFacts(domain, { ...(after[domain] !== undefined ? { after: after[domain] } : {}), limit })
      for (const f of page) {
        facts.push({ domain, factId: f.factId, entry: { entry: f.entry, keys: f.keys } })
        next[domain] = { authorTimeMs: f.authorTimeMs, factId: f.factId }
      }
    }
    return { facts, next }
  }

  /**
   * Admit another family log's commands (`familyFacts`' `entry`) with their original signatures (following a parent,
   * merging from a copy): each enters as an import this device signs now, folded at the import's
   * place under this log's own rules, so an author it does not let write is refused, and a command
   * final in its own log is never refused here as late. They are grouped by the domain of their
   * topic here. `admitAuthors` (an admin's choice, a copy keeping its parent's writers) first admits,
   * as that role, each author that does not write here as a member (`LogSession.importFamilyFacts`).
   * A result is `ok` only when this log keeps the fact.
   */
  async importFamilyFacts(given: readonly GivenEntry[], options?: { readonly admitAuthors?: string }): Promise<readonly { readonly factId: string; readonly ok: boolean; readonly known?: boolean; readonly importId?: string; readonly code?: string; readonly reason?: string }[]> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    const entries = [...given]
    return (await import('./log-session-family.js')).importByDomain(this.#parts.app, entries, options)
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogFamilyFactsCalls = Pick<LogFamilyFacts, 'familyFacts' | 'fetchFamilyFacts' | 'importFamilyFacts'>
