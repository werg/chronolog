import type { AuthorityRegisters } from './authority-registers.js'
import { historyRetentionOf } from './authority-asked.js'
import { domainFactKey, factsNamedIn } from './authority-registers.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { domainLabel } from './domain-records.js'
import { laneSegments } from './lane-records.js'
import { logTimeKey } from './log-entries.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import { CONTENT_DROP_PARALLEL } from './log-service-content-marks.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import type { ServiceEntries } from './log-service-entries.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceStore } from './log-service-options.js'
import type { HostLogState } from './log-service-state.js'
import { domainRecordOf } from './log-session-genesis.js'
import { type ContentMark, contentNamer, decodeRecord, LogStoreKeys } from './log-session-storage.js'
import type { LogCheckpoint, StoredLogEntry } from './log-session-types.js'
import { isSequencePolicy, type PackedCertificate, unpackCertificate } from './settled-sequence.js'
import { decodeAnyEntry } from '@chronolog/kernel'
import { decodeStateNode } from '@chronolog/materializer/state-node'
import { decodeCasNode } from '@chronolog/records'

/** So many nodes of content below a state's parts are looked at for what was withdrawn (`ServiceForgetting.#stateWithout`). */
const STATE_CONTENT_LOOKED_AT = 2_000

/** What `ServiceForgetting` works with. */
export interface ServiceForgettingParts {
  readonly store: ServiceStore
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly entries: Pick<ServiceEntries, 'stored_'>
  readonly names: Pick<ServiceContentNames, 'nameContent_'>
}

/** What a log no longer keeps of its entries: content it withdrew or hid, and bodies behind a checkpoint. */
export class ServiceForgetting {
  readonly #parts: ServiceForgettingParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceForgettingParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * `prunedAt`: the time the entry is indexed by. A hidden author time shows as 0, which a reader
   * would take for one behind whatever checkpoint it started from; the time it was indexed by is no
   * earlier than its own, and behind the checkpoint that let the body go.
   */
  #stripBody(key: string, entry: StoredLogEntry, prunedAt?: number): void {
    const { entry: _entry, ...stub } = entry
    this.#calls.put_(key, prunedAt !== undefined ? { ...stub, at: prunedAt, pruned: true } : stub)
  }

  /**
   * Nobody gets the content of these entries of `domain` any more: their bodies go, and with them what
   * only they named and the domain's checkpoints, whose state may hold it. The current one's bundle stays
   * until the next is there. `withdrawn`: no device starts from the current one any more, so what these
   * entries named goes though its state names it too; hidden content stays as long as a state names it.
   * `again`: asked before, so what has nothing left to take is passed over.
   */
  async #forgetEntries(log: HostLogState, domain: string, ids: readonly string[], options: { readonly withdrawn?: boolean; readonly again?: boolean } = {}): Promise<void> {
    const logId = log.genesis.logId
    const roots = new Set<string>()
    let forgot = false
    for (const { key, row: entry } of (await Promise.all(ids.map(id => this.#parts.entries.stored_(logId, domain, id)))).flat()) {
      const namer = contentNamer.entry(entry.copy), body = entry.entry !== undefined
      const results = contentNamer.results(entry.copy), named = await this.#calls.getMany_<readonly string[]>([namer, results].map(by => LogStoreKeys.contentNames(logId, by)))
      if (options.again === true && !body && named.every(names => names === null)) continue
      for (const root of named.flatMap(names => names ?? [])) roots.add(root)
      if (body) this.#stripBody(key, entry)
      await this.#parts.names.nameContent_(logId, namer, [])
      await this.#parts.names.nameContent_(logId, results, [])
      forgot = true
    }
    if (!forgot) return
    const current = await this.#calls.get_<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
    if (current !== null) {
      // The states of the earlier ones, and the pictures, may show what these entries said. Whoever starts from the current one does without its picture
      const { picture, ...rest } = current
      if (picture !== undefined) this.#calls.put_(EntryKeys.checkpoint(logId, domain), rest)
      await this.#parts.names.nameContent_(logId, contentNamer.checkpoint(domain, current.throughMs), rest.bundle?.roots ?? [])
      this.#calls.put_(EntryKeys.outdatedCheckpoint(logId, domain), 1)
      await this.dropCheckpoints_(logId, domain, current.throughMs)
    }
    if (options.withdrawn === true && roots.size > 0) {
      const marks = await this.#calls.getMany_<ContentMark>([...roots].map(root => LogStoreKeys.content(logId, root))), namer = contentNamer.state(domain)
      const state = marks.some(mark => mark !== null && mark[1] > 0) ? await this.#calls.get_<readonly string[]>(LogStoreKeys.contentNames(logId, namer)) : null
      if (state !== null) await this.#parts.names.nameContent_(logId, namer, await this.#stateWithout(state, new Map([...roots].map((root, i) => [root, marks[i]?.[1] ?? 0]))))
    }
  }

  /**
   * What is still to be kept of a state under `names` once nobody may have the content `gone` that its parts lead to: all but the parts that name it and those
   * above them. That may be some way down, in a list or a map of content (`content-map.mjs`), and there it looks until it has everybody who names it (`gone`: how
   * many still do), at `most` nodes: what it finds nothing of goes when the next state comes. Other content of the state may have lost its entries already, so the state alone still keeps it. The next state takes over what is left.
   */
  async #stateWithout(names: readonly string[], gone: ReadonlyMap<string, number>, most = STATE_CONTENT_LOOKED_AT): Promise<readonly string[]> {
    // Each with those it names. The parts come first, then the content from the top down
    const parts = new Map<string, readonly string[]>(), content: string[] = []
    let left = [...gone.values()].reduce((sum, uses) => sum + uses, 0) - names.filter(name => gone.has(name)).length
    for (let next = [...names]; next.length > 0 || content.length > 0;) {
      if (next.length === 0) {
        if (most <= 0 || left <= 0) break
        next = content.splice(0, Math.min(CONTENT_DROP_PARALLEL, most))
        most -= next.length
      }
      const batch = [...new Set(next.splice(0, CONTENT_DROP_PARALLEL))].filter(hash => !parts.has(hash) && !gone.has(hash))
      const read = await Promise.all(batch.map(hash => this.#calls.callCas_.getRaw(hash, 'public')))
      for (const [i, hash] of batch.entries()) {
        const encoded = read[i] ?? null, node = encoded === null ? null : decodeCasNode(encoded), part = node === null ? null : decodeStateNode(node)
        const below = part === null ? [] : part.links.map(link => link.hash), named = part === null ? node?.links ?? [] : part.content
        parts.set(hash, [...below, ...named])
        for (const name of [...below, ...named]) if (gone.has(name)) left--
        next.push(...below)
        content.push(...named)
      }
    }
    // From the content up to the top, by who names whom
    const above = new Map<string, string[]>()
    for (const [hash, below] of parts) for (const name of below) { const by = above.get(name); if (by === undefined) above.set(name, [hash]); else by.push(hash) }
    const lost = new Set(gone.keys())
    for (const hash of lost) for (const parent of above.get(hash) ?? []) lost.add(parent)
    const kept = new Set<string>(), way = new Set(names)
    for (const hash of way) {
      if (gone.has(hash)) continue
      if (!lost.has(hash)) kept.add(hash)
      else for (const name of parts.get(hash) ?? []) way.add(name)
    }
    return [...kept]
  }

  /** Drop the bundles of a domain's checkpoints but for the one through `current`. */
  async dropCheckpoints_(logId: string, domain: string, current: number): Promise<void> {
    const all = LogStoreKeys.contentNames(logId, contentNamer.checkpoints(domain))
    for (const key of await this.#calls.keysUnder_(all)) {
      const through = Number(key.slice(all.length))
      if (through !== current) await this.#parts.names.nameContent_(logId, contentNamer.checkpoint(domain, through), [])
    }
  }

  /**
   * The entries of `domain` whose content the log hid, once a batch settled them (at a height; 0: once a
   * checkpoint of the time before the order covers them): those hidden since `before`, or at one height.
   */
  async forgetHidden_(log: HostLogState, domain: string, which: AuthorityRegisters | number): Promise<void> {
    const { hidden } = log.authority
    if (hidden.size === 0) return
    const byHeight = new Map<number, string[]>()
    for (const id of factsNamedIn(hidden, domain)) {
      const at = hidden.get(domainFactKey(domain, id))!
      if (typeof which === 'number' ? at === which : !which.hidden.has(domainFactKey(domain, id))) byHeight.set(at, [...byHeight.get(at) ?? [], id])
    }
    const logId = log.genesis.logId, spec = domainRecordOf(log.authority.began, domain), again = typeof which === 'number'
    for (const [at, ids] of byHeight) {
      if (at === 0) {
        const from = log.authority.domainFinality.get(domain)?.find(s => isSequencePolicy(s.verifier.policy))?.from ?? Number.POSITIVE_INFINITY
        const checkpoint = await this.#calls.get_<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
        if (checkpoint !== null && checkpoint.throughMs >= from - 1) await this.#forgetEntries(log, domain, ids, { again })
        continue
      }
      const settled = new Set<string>()
      for (const { value } of await this.#calls.scan_(`${EntryKeys.certificates(logId, domain)}${logTimeKey(at)}-`)) {
        for (const id of unpackCertificate(logId, domain, decodeRecord<PackedCertificate>(value)).batch.ids) settled.add(id)
      }
      if (settled.size === 0) continue
      // A private batch may name the facts inside the sealed entries, which only members can match
      await this.#forgetEntries(log, domain, spec !== undefined && domainLabel(spec) === 'public' ? ids.filter(id => settled.has(id)) : ids, { again })
    }
  }

  /**
   * Drop replay bodies of a domain's entries dated at or before an earlier checkpoint's final cut
   * (every one of them is decided there) and older than the log's retention, a batch per call.
   * The content they name stays: the state they made may show it.
   */
  async pruneBehindCheckpoint_(log: HostLogState, domain: string, previous: LogCheckpoint): Promise<void> {
    if (domain === AUTHORITY_DOMAIN) return
    // A domain is kept whole, so it goes by whichever of its places wants the most
    const { historyRetention } = log.authority, wanted = [domain, ...[...historyRetention.keys()].filter(at => !at.includes(' ') && log.authority.domainOf(at) === domain)].map(at => historyRetentionOf(log.authority, at))
    if (wanted.some(({ keep }) => keep === 'all')) return
    const retention = { minAgeMs: Math.max(...wanted.map(r => r.minAgeMs)), minEntries: Math.max(...wanted.map(r => r.minEntries)) }
    const logId = log.genesis.logId
    // As long as a device goes back by itself when the log changes who orders a domain, it finds here what it needs for that
    const ordered = laneSegments(log.authority.domainFinality.get(domain) ?? []).some(l => l.lane === 'settled-sequence')
    const cutoff = Math.min(previous.throughMs, this.#parts.now() - Math.max(retention.minAgeMs, ordered ? log.authority.signers.waitMs : 0))
    if (cutoff < 0) return
    const scan = this.#parts.store.iteratePrefix.bind(this.#parts.store)
    let count = 0
    for await (const _ of scan(EntryKeys.entries(logId, domain), {limit: retention.minEntries})) if (++count >= retention.minEntries) break
    if (count < retention.minEntries) return
    const prefix = EntryKeys.byTime(logId, domain)
    const cursor = EntryKeys.pruned(logId, domain)
    const after = await this.#calls.get_<string>(cursor)
    const end = prefix + logTimeKey(cutoff) + '-~'
    let last: string | undefined, visited = 0
    for await (const row of scan(prefix, after ? {after} : {})) {
      if (after && row.key <= after) continue
      if (row.key > end) break
      const key = decodeRecord<string>(row.value)
      const entry = await this.#calls.get_<StoredLogEntry>(key)
      const body = entry?.entry === undefined ? null : decodeAnyEntry(entry.entry)
      // What the log's family may take over stays
      if (entry && body && ('sealing' in body || body.parts.every(([name]) => name !== 'family'))) this.#stripBody(key, entry, Number(row.key.slice(prefix.length).split('-')[0]))
      last = row.key
      if (++visited === 256) break
    }
    if (last) this.#calls.put_(cursor,last)
  }

  /** What the authority withdrew or hid since `before` goes from every domain. */
  async forgetWithdrawn_(log: HostLogState, before: AuthorityRegisters): Promise<void> {
    if (log.authority.withdrawn.size <= before.withdrawn.size && log.authority.hidden.size <= before.hidden.size) return
    for (const { domain } of log.authority.began.records) {
      await this.#forgetEntries(log, domain, [...factsNamedIn(log.authority.withdrawn, domain)].filter(id => !before.withdrawn.has(domainFactKey(domain, id))), { withdrawn: true })
      await this.forgetHidden_(log, domain, before)
    }
  }
}
