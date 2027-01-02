import type { ContentHost } from './content-host.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import { CONTENT_DROP_PARALLEL, NO_CONTENT, type NodeRead } from './log-service-content-marks.js'
import type { ServiceContentReads } from './log-service-content-reads.js'
import type { ServiceCopies } from './log-service-copies.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { HostLogState } from './log-service-state.js'
import { type ContentMark, ContentState, decodeRecord, LogStoreKeys } from './log-session-storage.js'
import { contentNamedIn } from '@chronolog/materializer/named-content'
import { decodeCasNode } from '@chronolog/records'

/** How long an upload may take until a root takes its nodes in. */
const LOOSE_CONTENT_MS = 24 * 60 * 60 * 1000

/** Nodes a log notes as lost at most: the rest it notes as it finds these again. */
const MAX_LOST_CONTENT = 4096

/** What a log lacks is named up to this many at once (`compareCopies`). */
const MAX_LACKS_NAMED = 1024

/** What `ServiceContentNames` works with. */
export interface ServiceContentNamesParts {
  readonly now: () => number
  readonly shared: ContentHost | null
  readonly calls: ServiceCallQueue
  readonly content: Pick<ServiceContentReads, 'invalidateTransfers_'>
  readonly copies: Pick<ServiceCopies, 'dropGiven_'>
  readonly logs: Pick<ServiceLogs, 'loaded_' | 'saveMeta_'>
}

/** Which content a log holds, by what in the log names it: it goes with the last that does. */
export class ServiceContentNames {
  readonly #parts: ServiceContentNamesParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceContentNamesParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** One more names each of `hashes`: a root is kept for its upload no longer, it goes with the last that names it. */
  async #useContent(logId: string, hashes: readonly string[]): Promise<void> {
    const keys = hashes.map(hash => LogStoreKeys.content(logId, hash))
    for (const [i, mark] of (await this.#calls.getMany_<ContentMark>(keys)).entries()) {
      const [state, uses] = mark ?? NO_CONTENT
      this.#calls.put_(keys[i]!, [state, uses + 1, 0] satisfies ContentMark)
    }
  }

  /** Mark nodes whose whole graph the log holds: from here on each counts as naming what it links, and what a program only names (`contentNamedIn`): that stays as long, but may come later. */
  async markWhole_(logId: string, nodes: ReadonlyMap<string, NodeRead>): Promise<void> {
    const hashes = [...nodes.keys()]
    const marks = await this.#calls.getMany_<ContentMark>(hashes.map(hash => LogStoreKeys.content(logId, hash)))
    const links = new Map<string, number>(), fresh: string[] = [], named: string[] = []
    for (const [i, hash] of hashes.entries()) {
      const [state, uses, kept] = marks[i] ?? NO_CONTENT
      if (state >= ContentState.WHOLE) continue
      this.#calls.put_(LogStoreKeys.content(logId, hash), [ContentState.WHOLE, uses, kept] satisfies ContentMark)
      const node = nodes.get(hash)!, names = contentNamedIn(node.bytes)
      for (const link of [...node.links, ...names]) links.set(link, (links.get(link) ?? 0) + 1)
      fresh.push(hash); named.push(...names)
    }
    const linked = [...links]
    for (const [i, mark] of (await this.#calls.getMany_<ContentMark>(linked.map(([hash]) => LogStoreKeys.content(logId, hash)))).entries()) {
      const [state, uses, kept] = mark ?? NO_CONTENT
      this.#calls.put_(LogStoreKeys.content(logId, linked[i]![0]), [state, uses + linked[i]![1], kept] satisfies ContentMark)
    }
    this.lacksNoMore_(logId, fresh)
    await this.noteLacks_(logId, named)
  }

  /** Roots put before anything names them stay until something has: then they go with the last that does. */
  async keepRoots_(logId: string, roots: readonly string[]): Promise<void> {
    const keys = [...new Set(roots)].map(root => LogStoreKeys.content(logId, root))
    for (const [i, mark] of (await this.#calls.getMany_<ContentMark>(keys)).entries()) {
      if (mark !== null && mark[1] === 0 && mark[2] === 0) this.#calls.put_(keys[i]!, [mark[0], 0, 1] satisfies ContentMark)
    }
  }

  /** `namer` names these roots and no others: what nothing names any more is the log's no longer. */
  async nameContent_(logId: string, namer: string, roots: readonly string[]): Promise<void> {
    const key = LogStoreKeys.contentNames(logId, namer)
    const before = new Set(await this.#calls.get_<readonly string[]>(key) ?? []), now = new Set(roots)
    if (now.size > 0) this.#calls.put_(key, [...now])
    else if (before.size > 0) this.#calls.del_(key)
    await this.#useContent(logId, [...now].filter(root => !before.has(root)))
    await this.#dropContent(logId, [...before].filter(root => !now.has(root)))
  }

  /**
   * Take one naming of each of `hashes` away. A node without any is the log's no longer, nor is what
   * only it linked; its bytes go if no other log of the store holds it. Costs what goes, however much
   * the log holds. `loose`: nothing named them, and those that something names by now stay.
   */
  async #dropContent(logId: string, hashes: readonly string[], loose = false): Promise<number> {
    let deleted = 0
    const dropped: string[] = []
    for (let level = hashes; level.length > 0;) {
      const taken = new Map<string, number>()
      for (const hash of level) taken.set(hash, (taken.get(hash) ?? 0) + 1)
      const names = [...taken]
      const marks = await this.#calls.getMany_<ContentMark>(names.map(([hash]) => LogStoreKeys.content(logId, hash)))
      const gone: { readonly hash: string; readonly state: number }[] = []
      for (const [i, [hash, times]] of names.entries()) {
        const mark = marks[i]
        if (mark == null) continue
        const uses = mark[1] - (loose ? 0 : times)
        if (uses > 0 || mark[2] === 1) {
          if (!loose) this.#calls.put_(LogStoreKeys.content(logId, hash), [mark[0], uses, mark[2]] satisfies ContentMark)
        } else gone.push({ hash, state: mark[0] })
      }
      loose = false
      const next: string[] = []
      for (let at = 0; at < gone.length; at += CONTENT_DROP_PARALLEL) {
        const batch = gone.slice(at, at + CONTENT_DROP_PARALLEL)
        const read = await Promise.all(batch.map(({ hash, state }) => Promise.all([
          state === ContentState.WHOLE ? this.#calls.callCas_.getRaw(hash, 'public') : null,
          state === ContentState.NONE ? true : this.#heldElsewhere(logId, hash),
        ])))
        for (const [i, { hash }] of batch.entries()) {
          const [encoded, elsewhere] = read[i]!
          if (encoded !== null) { const node = decodeCasNode(encoded); next.push(...node.links, ...contentNamedIn(node.bytes)) }
          this.#calls.del_(LogStoreKeys.content(logId, hash))
          dropped.push(hash)
          if (!elsewhere) { this.#calls.del_(`cas/pub/${hash}`); deleted++ }
        }
      }
      level = next
    }
    if (deleted > 0) this.#contentGone()
    await this.foundContent_(logId, dropped)
    this.lacksNoMore_(logId, dropped)
    return deleted
  }

  /** The log names this content: what isn't here with all it links is noted until it comes (`lacksNoMore_`). */
  async noteLacks_(logId: string, hashes: readonly string[]): Promise<void> {
    const log = this.#parts.logs.loaded_.get(logId)
    if (log === undefined || hashes.length === 0) return
    const marks = await this.#calls.getMany_<ContentMark>(hashes.map(hash => LogStoreKeys.content(logId, hash))), left = hashes.filter((_, i) => { const state = marks[i]?.[0]; return state !== ContentState.LEAF && state !== ContentState.WHOLE })
    const shared = await this.sharedManyWhole_(left)
    for (const [i, hash] of left.entries()) {
      if (shared[i]) continue
      this.#calls.put_(LogStoreKeys.lackedContent(logId, hash), 1)
      if (!log.lacks) { log.lacks = true; this.#parts.logs.saveMeta_(log) }
    }
  }

  lacksNoMore_(logId: string, hashes: readonly string[]): void {
    if (this.#parts.logs.loaded_.get(logId)?.lacks === true) for (const hash of hashes) this.#calls.del_(LogStoreKeys.lackedContent(logId, hash))
  }

  /** Content that the log names and that isn't here: what never came, and nodes that were lost. */
  async lacking_(log: HostLogState): Promise<readonly string[]> {
    const { logId } = log.genesis, prefix = LogStoreKeys.lackedContent(logId), lacks = [...await this.lost_(logId)]
    if (log.lacks) {
      const rows = (await this.#calls.keysUnder_(prefix)).map(key => key.slice(prefix.length)), came = await this.sharedManyWhole_(rows), never = rows.filter((_, i) => !came[i])
      // Shared content has got it since
      this.lacksNoMore_(logId, rows.filter((_, i) => came[i]))
      if (never.length === 0) { log.lacks = false; this.#parts.logs.saveMeta_(log) }
      lacks.push(...never)
    }
    return lacks.slice(0, MAX_LACKS_NAMED)
  }

  /**
   * A read found these nodes missing, though the log holds them, or shared content vouched for them (`vouched`).
   * Until they are back no `WHOLE` counts as held
   * (`heldWhole`), so a device that has them finds its way down to them and sends them again. The marks stay: they
   * say who names what.
   */
  async loseContent_(logId: string, hashes: readonly string[], vouched = false): Promise<void> {
    const marks = await this.#calls.getMany_<ContentMark>(hashes.map(hash => LogStoreKeys.content(logId, hash)))
    const before = await this.lost_(logId), lost = new Set(before)
    for (const [i, hash] of hashes.entries()) {
      if ((vouched || (marks[i]?.[0] ?? ContentState.NONE) !== ContentState.NONE) && lost.size < MAX_LOST_CONTENT && (await this.#calls.callCas_.getRaw(hash, 'public')) === null) lost.add(hash)
    }
    if (lost.size > before.size) this.#calls.put_(LogStoreKeys.lostContent(logId), [...lost])
  }

  async lost_(logId: string): Promise<Set<string>> {
    return new Set(await this.#calls.get_<readonly string[]>(LogStoreKeys.lostContent(logId)) ?? [])
  }

  /** These nodes are stored again, or the log's no longer. */
  async foundContent_(logId: string, hashes: readonly string[]): Promise<void> {
    const lost = hashes.length === 0 ? null : await this.lost_(logId)
    if (lost === null || !hashes.some(hash => lost.has(hash))) return
    for (const hash of hashes) lost.delete(hash)
    const left = [...lost]
    if (left.length > 0) this.#calls.put_(LogStoreKeys.lostContent(logId), left)
    else this.#calls.del_(LogStoreKeys.lostContent(logId))
  }

  async #heldElsewhere(logId: string, hash: string): Promise<boolean> {
    const own = LogStoreKeys.content(logId, hash)
    return (await this.#calls.scan_(LogStoreKeys.contentHolders(hash))).some(e => e.key !== own && decodeRecord<ContentMark>(e.value)[0] !== ContentState.NONE)
  }

  #contentGone(): void {
    this.#calls.startContentAnew_()
    this.#parts.content.invalidateTransfers_()
  }

  /** Delete all content of a log, but for the nodes another log of the store holds: `shared` counts those. */
  async deleteContent_(logId: string): Promise<{ readonly deleted: number; readonly shared: number }> {
    let deleted = 0, shared = 0
    const mine: string[] = [], others = new Set<string>()
    for (const { key, value } of await this.#calls.scan_('content/')) {
      const [, hash, holder] = key.split('/') as [string, string, string]
      const held = decodeRecord<ContentMark>(value)[0] !== ContentState.NONE
      if (holder === logId) this.#calls.del_(key)
      if (held) { if (holder === logId) mine.push(hash); else others.add(hash) }
    }
    for (const hash of mine) {
      if (others.has(hash)) shared++
      else { this.#calls.del_(`cas/pub/${hash}`); deleted++ }
    }
    if (deleted > 0) this.#contentGone()
    return { deleted, shared }
  }

  /**
   * Delete what was broken off more than a day ago: nodes that no root took in, and entries of an authority that its giver didn't
   * give to the end (`giveCopy`). A host runs it now and then. What an entry named goes when the last entry naming it is withdrawn, without a sweep.
   */
  sweepContent(): Promise<{ readonly deleted: number }> {
    return this.#calls.run_(async () => {
      let deleted = 0
      for (const { key, value } of await this.#calls.scan_('loose/')) {
        const [, at, logId] = key.split('/') as [string, string, string]
        if (Number(at) > this.#parts.now() - LOOSE_CONTENT_MS) break
        deleted += await this.#dropContent(logId, decodeRecord<readonly string[]>(value), true)
        this.#calls.del_(key)
      }
      const begun = (await this.#calls.scan_('given/')).map(({ key }) => ({ key, at: Number(key.split('/')[1]), who: key.split('/').slice(2).join('/') }))
      const going = new Set(begun.filter(({ at }) => at > this.#parts.now() - LOOSE_CONTENT_MS).map(({ who }) => who))
      for (const { key, at, who } of begun) {
        if (at > this.#parts.now() - LOOSE_CONTENT_MS) break
        if (!going.has(who)) await this.#parts.copies.dropGiven_(...who.split('/') as [string, string])
        this.#calls.del_(key)
      }
      return { deleted }
    })
  }

  /** Of which of them shared content has all (`ContentHost.whole`). */
  async sharedManyWhole_(hashes: readonly string[], shared = this.#parts.shared): Promise<readonly boolean[]> {
    return shared === null || hashes.length === 0 ? hashes.map(() => false) : shared.whole(hashes)
  }
}

/** What of it is called on a `LogService`. */
export type ServiceContentNamesCalls = Pick<ServiceContentNames, 'sweepContent'>
