import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { ShownWithKeys } from './log-session-types.js'
import { decodeCheckpointBundle, type BootCheckpoint, type DomainLogGenesis, type LogSession } from './log-session.js'
import type { ShowRow, ShowRowsOptions, SignedState } from './show-rows.js'
import type { ShownBinding } from './shown-binding.js'
import { throwHostFault } from '@chronolog/canonical'

/** What `LogShowing` works with. */
export interface LogShowingParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly publishing: Pick<LogCheckpointPublishing, 'publishCheckpoint' | 'signsStates_'>
  readonly starts: Pick<LogCheckpointStarts, 'readBundle_'>
}

/** Rows of this log as another one takes them (docs/SHOWN.md). */
export class LogShowing {
  readonly #parts: LogShowingParts
  readonly #session: LogSession

  constructor(parts: LogShowingParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /**
   * Rows of this log for another one (docs/SHOWN.md), under the newest state that enough of its signers signed: this device's own where it signs states, or
   * the last one published. They go into a write there as `shown`. A row with an `entry` is about what came of that one: its `path` begins there, with `id` or
   * `parts`. Null while nothing signed can be shown, or a row that is to be taken, or an entry, doesn't stand there yet: a write counts for others once it is final.
   */
  async show(name: string, rows: readonly ShowRow[], options?: ShowRowsOptions): Promise<ShownWithKeys | null> {
    try { return await this.#showNewest(this.#session.domainOf(name), rows, options) } catch (error) {
      if ((error as { code?: unknown }).code === 'SHOW_ROW_MISSING') return null
      throw error
    }
  }

  /**
   * Which program runs `topic`, for somebody outside this log (docs/SHOWN.md §8): they check it with `checkBinding` by the log's id alone. Null while the log's signers have not
   * signed the authority's newest state yet. Throws `UNKNOWN_TOPIC` if nothing is bound to that name; a topic that a command makes goes by its template (`account/*`).
   */
  async showBinding(topic: string): Promise<ShownBinding | null> {
    const { BindingRefused, bindingRows, checkBinding, SHOWN_BINDING_FORMAT } = await import('./shown-binding.js'), registers = this.#session.authority?.latest().registers
    const bound = registers === undefined ? null : bindingRows(registers, topic)
    if (bound === null) throw Object.assign(new Error(`UNKNOWN_TOPIC: nothing is bound to ${topic}`), { code: 'UNKNOWN_TOPIC' })
    const shown = await this.show(AUTHORITY_DOMAIN, bound.rows)
    if (shown === null) return null
    const said: ShownBinding = { format: SHOWN_BINDING_FORMAT, topic, program: bound.program, shown }
    // The signed state can be of a time before the last change, when another program was bound
    try { checkBinding(said, { log: this.#parts.genesis.logId, topic }) } catch (error) { if (error instanceof BindingRefused) return null; throw error }
    return said
  }

  async #showNewest(domain: string, rows: readonly ShowRow[], options?: ShowRowsOptions): Promise<ShownWithKeys | null> {
    const session = this.#session, { host } = session
    const shown = async (checkpoint: BootCheckpoint, hints: SignedState) => {
      try { await session.signedRoot(checkpoint, checkpoint.steps) } catch (error) { throwHostFault(error); return null }
      return session.showRows(checkpoint, hints, rows, options)
    }
    const made = this.#parts.publishing.signsStates_() ? await session.exportCheckpoint(domain) : null
    if (made !== null) {
      const { base } = made, now = `${base.stateRoot} ${base.cut.throughMs} ${session.authority!.latest().registers.signers.step.hash}`
      let own = this.#shown.get(domain)
      if (own?.now !== now) {
        const checkpoint = await session.signCheckpoint(base)
        if (checkpoint !== null) this.#shown.set(domain, own = { now, checkpoint })
      }
      const mine = own?.now === now ? await shown(own.checkpoint, base) : null
      if (mine !== null) return mine
      // Where it takes others too, they add their word at the service
      if (host !== null) await this.#parts.publishing.publishCheckpoint(domain)
    }
    const latest = await host?.getLatestCheckpoint(this.#parts.genesis.logId, domain, session.reader(domain)), bundle = latest && await this.#parts.starts.readBundle_(latest, false)
    return latest && bundle ? shown(latest, decodeCheckpointBundle(bundle)) : null
  }

  /** What this device signed last of each domain to show it: the same state isn't signed twice. */
  readonly #shown = new Map<string, { readonly now: string; readonly checkpoint: BootCheckpoint }>()
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogShowingCalls = Pick<LogShowing, 'show' | 'showBinding'>
