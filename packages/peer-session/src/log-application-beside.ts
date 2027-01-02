import type { DueWork } from './due-work.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogLife } from './log-application-life.js'
import type { LogRights } from './log-application-rights.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogApplicationSession } from './log-application.js'
import type { DomainLogGenesis, LogPrincipalIdentity, LogSession } from './log-session.js'
import type { FollowedLine } from './release-lines.js'
import { decodeUtf8, perfCount, throwHostFault, utf8 } from '@chronolog/canonical'
import type { BytesStore, ContentAddressedStore } from '@chronolog/records'

/** A binding that follows a release line of another log, as this device knows it (docs/SHOWN.md §3). */
export interface FollowedRelease {
  readonly topics: readonly string[]
  readonly domain: string
  readonly line: FollowedLine
  /** Why the line took back what runs here. It goes on running until the line has another one, or an administrator binds one. */
  readonly withdrawn: string | null
  /** Why the release put in last couldn't take over the state here: the program before it runs on, with the state as it was. */
  readonly refused: string | null
  /** A release that is out and needs what only an administrator gives, as far as this device has both logs open. */
  readonly waits: { readonly seq: number; readonly needs: readonly string[] } | null
}

/** Within this time a device says what it has heard of another log, unless somebody else does. */
const HEAR_SPREAD_MS = 2000

/** When a release is looked at again that the line's signers haven't signed yet. */
const RELEASE_AGAIN_MS = 30_000

/** What `LogBeside` works with. */
export interface LogBesideParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly cas: ContentAddressedStore
  readonly life: LogLife
  readonly due: DueWork
  readonly publishing: Pick<LogCheckpointPublishing, 'signRights_'>
  readonly rights: Pick<LogRights, 'can'>
  readonly status: Pick<LogStatusFeed, 'emit_' | 'onStatus'>
}

/** Other logs open beside this one: what this log hears from them of rights, releases and messages. */
export class LogBeside {
  readonly #parts: LogBesideParts
  readonly #session: LogSession

  constructor(parts: LogBesideParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** The bindings that follow a release line, and how it stands with each. */
  followedReleases(): readonly FollowedRelease[] {
    return [...this.#session.authority?.latest().registers.bindings.values() ?? []].flatMap(binding => {
      const { topics, domain, follows } = binding, waits = this.#releasesWaiting.get(topics[0]!)
      if (follows === undefined) return []
      const { withdrawn = null, ...line } = follows
      return [{
        topics, domain, line, withdrawn, refused: this.#session.refusedPrograms(domain).find(r => r.binding === binding)?.reason ?? null,
        waits: waits !== undefined && waits.seq > line.seq ? waits : null,
      }]
    })
  }

  /**
   * Of these, the ones that people should hear of and this device hasn't given out yet: the line took back what runs, a release couldn't take over the
   * state, or one waits for an administrator. Each is given once, whatever is opened again.
   */
  releaseNotices(): Promise<readonly FollowedRelease[]> {
    return this.#noticing = this.#noticing.catch(() => []).then(async () => {
      const now = this.followedReleases().flatMap(r => (r.withdrawn === null && r.refused === null && r.waits === null ? [] :
        [{ r, name: `${r.topics[0]!} ${r.waits?.seq ?? r.line.seq} ${r.withdrawn !== null ? 'withdrawn' : r.refused !== null ? 'refused' : 'waits'}` }]))
      if (now.length === 0) return []
      const key = `la/${this.#parts.genesis.logId}/release-notices`, raw = await this.#parts.store.get(key), given = raw === null ? [] : JSON.parse(decodeUtf8(raw)) as string[]
      const fresh = now.filter(({ name }) => !given.includes(name))
      if (fresh.length > 0) await this.#parts.store.put(key, utf8(JSON.stringify(now.map(({ name }) => name))))
      return fresh.map(({ r }) => r)
    })
  }

  #noticing: Promise<readonly FollowedRelease[]> = Promise.resolve([])

  /** By a binding's first topic. */
  readonly #releasesWaiting = new Map<string, { readonly seq: number; readonly needs: readonly string[] }>()

  readonly #beside = new Map<LogBeside, { readonly stop: () => void; heard: readonly unknown[] }>()

  /**
   * Go by `there` from now on while both are open here: this log goes by its authority (`source`), and hears from this device who
   * lost a right there, and that this device's person has one (docs/SHOWN.md §1). A service that holds both logs does the same
   * without anybody; so this waits a little, and says only what nobody has said. Where bindings here follow a release line in it, this
   * device puts in what is out there, if it may write (§9). Returns how to stop.
   */
  hearFrom_(there: LogBeside): () => void {
    this.#beside.get(there)?.stop()
    const off = there.#parts.status.onStatus(() => { this.hearSoon_() }), stop = (): void => { off(); this.#beside.delete(there) }
    this.#beside.set(there, { stop, heard: [] })
    this.hearSoon_()
    return stop
  }

  hearSoon_(afterMs = 0): void {
    if (this.#beside.size > 0) this.#parts.due.in('hear', afterMs + Math.random() * HEAR_SPREAD_MS, () => {
      void this.#hearNow().catch((error: unknown) => { throwHostFault(error); perfCount('session.rights.not-heard') })
    })
  }

  /**
   * Whose time here is over because the word of the other log aged (`age`) shows their seat anew before what they wrote meanwhile goes out, or
   * that would be refused. This device does it alone, as long as it has the other log.
   */
  async hearFirst_(): Promise<void> {
    if (this.#beside.size === 0 || !this.#session.owesSeat) return
    for (const there of this.#beside.keys()) if (!there.#parts.life.closed) {
      await there.#session.syncWithHost()
      await there.#parts.publishing.signRights_()
    }
    await this.#hearNow()
    // What was written in between is dated now, or its date would be one at which they were out
    await this.#session.writeLateAgain()
  }

  async #hearNow(): Promise<void> {
    for (const [there, at] of this.#beside) {
      // Nothing is looked at twice: neither log has moved since
      const now = [there.#session.rightsMark, this.#session.authority?.latest().registers]
      if (this.#parts.life.closed || there.#parts.life.closed || !(this.#parts.rights.can('read') || this.#session.owesSeat) || now.every((v, i) => v === at.heard[i])) continue
      try {
        if (await this.#session.hearFrom(there.#session) > 0) { this.hearSoon_(); continue }
      } catch (error) {
        // Refused is refused until something changes; what the network lost comes with the next sync
        if (!String((error as { readonly code?: unknown }).code).startsWith('AUTHORITY_')) throw error
      }
      at.heard = now
    }
    // Last: who lost a right is never kept waiting by a release that can't be fetched
    for (const there of this.#beside.keys()) {
      await this.#hearReleases(there)
      if (!this.#parts.life.closed && !there.#parts.life.closed) {
        const { ackDeliveredOutbox, deliverPendingOutbox } = await import('./outbox-courier.js'), fails = (): void => { perfCount('session.outbox.failed') }
        const went = await deliverPendingOutbox(there.#parts.app, { to: this.#parts.app }).catch(fails)
        if (went !== undefined && went.delivered > 0) this.hearSoon_()
        await ackDeliveredOutbox(there.#parts.app, { to: this.#parts.app }).catch(fails)
      }
    }
  }

  /** Put in what the lines in `there` have out for bindings here. */
  async #hearReleases(there: LogBeside): Promise<void> {
    const here = this.#session.authority?.latest().registers
    if (this.#parts.life.closed || there.#parts.life.closed || here === undefined || ![...here.bindings.values()].some(b => b.follows !== undefined)) return
    const { releaseNews } = await import('./release-news.js')
    for (const { binding, seq, needs, says, shown, content } of await releaseNews(here, there.#parts.app)) {
      if (needs.length > 0) {
        if (this.#releasesWaiting.get(binding.topics[0]!)?.seq !== seq) { this.#releasesWaiting.set(binding.topics[0]!, { seq, needs }); this.#parts.status.emit_() }
        continue
      }
      if (!binding.topics.every(topic => this.#session.authority!.can(this.#parts.identity.id, 'write', `topic:${topic}`, Number.MAX_SAFE_INTEGER))) continue
      // Signed a little after it was written: nothing here changes when that happens
      if (says === null || shown === null) { this.hearSoon_(RELEASE_AGAIN_MS); continue }
      await there.#session.fetchContent(content)
      await this.#parts.cas.putManyVerified(await there.#parts.cas.collectSubgraph(content, { allowedPartition: 'public' }))
      if (this.#session.host) await this.#session.publishContent(content)
      const res = await this.#session.submitAuthority([says], { shown })
      // Another device was first, or the page has changed since: looked at again with the next change
      if (!res.ok) perfCount(`session.release.refused.${res.code}`)
    }
  }

  /** Hear from no other log any more. */
  close_(): void { for (const { stop } of [...this.#beside.values()]) stop() }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogBesideCalls = Pick<LogBeside, 'followedReleases' | 'releaseNotices'>
