import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { ShownWithKeys } from './log-session-types.js'
import { decodeCheckpointBundle, type BootCheckpoint, type DomainLogGenesis, type LogSession } from './log-session.js'
import type { ShowRow, ShowRowsOptions, SignedState } from './show-rows.js'
import type { ShownBinding } from './shown-binding.js'
import { throwHostFault, AUTHORITY_DOMAIN } from '@chronolog/canonical'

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
    const hostLatest = host === null
      ? null
      : await host.getLatestCheckpoint(this.#parts.genesis.logId, domain, session.reader(domain)).catch((error: unknown) => {
          throwHostFault(error)
          return null
        })
    const localHeld = session.heldCheckpoint(domain) ?? null
    const candidates: Array<{ readonly checkpoint: BootCheckpoint; readonly localOnly: boolean }> = []
    if (localHeld !== null) candidates.push({ checkpoint: localHeld, localOnly: true })
    if (hostLatest !== null) candidates.push({ checkpoint: hostLatest, localOnly: false })
    // Try the newest verified checkpoint first; on equal `throughMs`, prefer the locally held copy so a
    // lying, stale, or offline log service cannot stall or downgrade `show()`.
    candidates.sort((a, b) => b.checkpoint.throughMs - a.checkpoint.throughMs || (a.localOnly === b.localOnly ? 0 : a.localOnly ? -1 : 1))
    for (const { checkpoint, localOnly } of candidates) {
      const bundle = await this.#parts.starts.readBundle_(checkpoint, localOnly).catch((error: unknown) => {
        throwHostFault(error)
        return null
      })
      if (bundle === null) continue
      let decoded: SignedState
      try {
        decoded = decodeCheckpointBundle(bundle)
      } catch (error) {
        throwHostFault(error)
        continue
      }
      try {
        const res = await shown(checkpoint, decoded)
        if (res !== null) return res
      } catch (error) {
        if ((error as { code?: unknown }).code === 'SHOW_ROW_MISSING') throw error
        throwHostFault(error)
        const msg = error instanceof Error ? error.message : String(error)
        if (msg.startsWith('SHOW_STATE:') || msg.startsWith('SHOW_STEP_OLD:') || msg.startsWith('CHECKPOINT_VOTES_INVALID')) continue
        throw error
      }
    }
    return null
  }

  /** What this device signed last of each domain to show it: the same state isn't signed twice. */
  readonly #shown = new Map<string, { readonly now: string; readonly checkpoint: BootCheckpoint }>()
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogShowingCalls = Pick<LogShowing, 'show' | 'showBinding'>
