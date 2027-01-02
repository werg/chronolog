import type { CommandOutcomeRecord, LogEntry } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { credentialOf } from './authority-credentials.js'
import { domainLabel } from './domain-records.js'
import { namedIn, shownOpenly, type WholeEntry } from './entry-log.js'
import { reachedBy } from './lane-records.js'
import { compareAuthored } from './log-entries.js'
import { wholeKeys } from './log-keys.js'
import { type FoldedEntry, type LogRows, logRowsAfter, NO_LOG_ROWS } from './log-rows.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionChanges } from './log-session-changes.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { FamilyEntry, FamilyImportResult, LogSessionFamilyAccess } from './log-session-family.js'
import type { SessionFolding } from './log-session-folding.js'
import { familyListing } from './log-session-genesis.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionSending } from './log-session-sending.js'
import type { SessionStatus } from './log-session-status.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { SessionTimes } from './log-session-times.js'
import type { BootResponse, FoldedCommand, GivenEntry, ImportedCommand, LogSessionSnapshot, SettledCommand, SettledCommandRecord } from './log-session-types.js'

/** What goes between logs: loaded with the first. */
const family = () => import('./log-session-family.js')

/**
 * How an entry reads as a command: one that takes another over (`takes`) as the family command it carries (its
 * author, its parts), naming the original and its importer; any other entry as itself.
 */
function commandView(entry: LogEntry): { readonly writing: LogEntry; readonly imported?: ImportedCommand } {
  const { takes } = entry
  return takes === null ? { writing: entry } : { writing: takes.entry, imported: { factId: takes.entry.id, authorTimeMs: takes.entry.head.at!, importerHex: entry.by } }
}

/** The commands of an entry as they are listed, each with what became of it. `hidden`: without what they asked for. */
function commandParts({ commands }: LogEntry, hidden: boolean, outcomeOf: (index: number) => CommandOutcomeRecord | undefined): SettledCommand['parts'] {
  return commands.map(({ topic, command, input }, index) => {
    const outcome = outcomeOf(index)
    return { topic, command, ...(hidden ? {} : { input }), ...(outcome === undefined ? {} : { outcome: outcome.status, ...(outcome.reason !== undefined ? { reason: outcome.reason } : {}), ...(outcome.lacks !== undefined ? { lacks: outcome.lacks } : {}), ...(outcome.at !== undefined ? { at: outcome.at } : {}) }) }
  })
}

/** What `SessionCommands` uses of the session. */
export interface SessionCommandsParts extends Pick<SessionBase, 'entries' | 'genesis' | 'identity' | 'keyOf' | 'logId'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'hostNow_'>
  readonly changes: Pick<SessionChanges, 'submitAuthority'>
  readonly authority: Pick<SessionAuthority, 'authority' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly judging: Pick<SessionJudging, 'contentGone'>
  readonly lanes: Pick<SessionBatchLanes, 'laneRecord_' | 'lanes_' | 'sequenceCertificates'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_'>
  readonly status: Pick<SessionStatus, 'finality'>
  readonly own: Pick<SessionOwnWrites, 'refusalOf' | 'rowOf_'>
  readonly times: Pick<SessionTimes, 'authorNow_'>
  readonly folding: Pick<SessionFolding, 'settledEngines_' | 'settledFactIds_' | 'settledHistory_' | 'shownFolds_'>
  readonly live: Pick<SessionLiveFolds, 'withdrawnNow_'>
  readonly earlier: Pick<SessionOwnBases, 'holdEarlier'>
  readonly sending: Pick<SessionSending, 'submitEntries_'>
  readonly sync: Pick<SessionSyncing, 'syncWithHost'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'whileOpen_'>
}

/** The commands a domain holds, final and provisional, and those of a related log. */
export class SessionCommands {
  readonly #parts: SessionCommandsParts

  constructor(parts: SessionCommandsParts) {
    this.#parts = parts
  }

  /**
   * A domain's final commands in authored order, after `after` and before `before` (`(authorTimeMs,
   * factId)` places), at most `limit`: who wrote each, when, its command parts (decrypted, for a
   * private domain this session holds the key of) and each part's outcome in the final fold (absent
   * until folded). `last`: the last `limit` of them rather than the first (a tail). Places are found
   * by bisection, so a page costs its own commands, not the history before it. One the log withdrew is
   * listed no more, on a device that holds it too: take it back out of a copy made before
   * (`finalCommand` knows it no longer).
   */
  finalCommands(
    name: string,
    { after, before, limit = 100, last = false }: {
      readonly after?: { readonly authorTimeMs: number; readonly factId: string }
      readonly before?: { readonly authorTimeMs: number; readonly factId: string }
      readonly limit?: number
      readonly last?: boolean
    } = {},
  ): readonly SettledCommand[] {
    const domain = this.#parts.domains.domainOf(name)
    const history = this.#parts.folding.settledHistory_.get(domain)
    if (history === undefined) return []
    /** The first index whose command sorts after `place` (or at it, with `inclusive`). */
    const laned = this.#parts.lanes.laneRecord_(domain) !== undefined
    const bisect = (place: { readonly authorTimeMs: number; readonly factId: string }, inclusive: boolean): number => {
      if (laned) {
        // A settled order is not by author time: the place is the command itself
        const at = history.findIndex(r => r.factId === place.factId)
        return at < 0 ? (inclusive ? history.length : 0) : inclusive ? at : at + 1
      }
      let lo = 0, hi = history.length
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        const rec = history[mid]!
        const c = compareAuthored({ t: rec.entry.head.at!, id: rec.factId }, { t: place.authorTimeMs, id: place.factId })
        if (c > 0 || (inclusive && c === 0)) hi = mid
        else lo = mid + 1
      }
      return lo
    }
    const start = after === undefined ? 0 : bisect(after, false)
    const end = before === undefined ? history.length : bisect(before, true)
    const count = Math.max(0, Math.min(limit, end - start))
    const out: SettledCommand[] = []
    for (let i = last ? end - count : start; out.length < count; i++) out.push(this.#describeSettled(domain, history, i))
    return out
  }

  /**
   * The final command entries of a public domain that target this log's fork family,
   * in authored order and exactly as their authors signed them: what another log of the family imports
   * (`importFamilyFacts`) to follow this log or to merge from it. Entries this device verified on pull.
   * Those written here are listed at their author time; those this log imported, at the import's
   * (their place here, so `after` pages through this log's order), with their own id and signature.
   */
  familyFacts(
    name: string,
    { after, limit = 100 }: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number } = {},
  ): readonly FamilyEntry[] {
    const domain = this.#parts.domains.domainOf(name)
    const spec = this.#parts.domains.specs_.get(domain)
    if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (domainLabel(spec) !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
    const history = this.#parts.folding.settledHistory_.get(domain) ?? []
    const out: FamilyEntry[] = []
    const listing = ({ factId, entry }: SettledCommandRecord): FamilyEntry | null => {
      const row = this.#parts.entries.rows(domain, factId)[0]
      return row?.entry === undefined ? null : familyListing(entry, row.entry, this.#parts.keyOf)
    }
    if (this.#parts.lanes.laneRecord_(domain) !== undefined) {
      // In the settled order: an entry settled later may be dated earlier, and a page by time would miss it
      const all = history.flatMap(rec => this.#parts.judging.contentGone(domain, rec.factId) ? [] : listing(rec) ?? [])
      const start = after === undefined ? 0 : all.findIndex(l => l.factId === after.factId) + 1
      return all.slice(start, start + limit)
    }
    for (const rec of history) {
      const listed = listing(rec)
      if (listed === null) continue
      if (after !== undefined && compareAuthored({ t: listed.authorTimeMs, id: listed.factId }, { t: after.authorTimeMs, id: after.factId }) <= 0) continue
      out.push(listed)
    }
    // An import is listed under the original's id at its own place: put the page in that order
    return out.sort((a, b) => compareAuthored({ t: a.authorTimeMs, id: a.factId }, { t: b.authorTimeMs, id: b.factId })).slice(0, limit)
  }

  /**
   * `familyFacts`, reaching before the domain's checkpoint when the session started from one: the
   * entries the checkpoint stands in for are fetched from the service (a page at a time), each entry's
   * signature checked. They are returned, not folded or kept. After the checkpoint, the local
   * history answers.
   */
  fetchFamilyFacts(
    name: string,
    options: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number } = {},
  ): Promise<readonly FamilyEntry[]> {
    const domain = this.#parts.domains.domainOf(name)
    return this.#parts.life.whileOpen_(async () => (await family()).fetchFamilyFacts(this.#familyAccess, domain, options))
  }

  /**
   * Take over command entries of another log of this log's fork family, with their original signatures
   * (a union merge): following a parent, or merging from a copy. A command written in
   * another log enters as an import this device signs now, folded at the import's place under this
   * log's rules for the command's author, once, on every replica alike; so a command final in its
   * own log is never refused here as late. Only `family`-targeted public command entries of this
   * family qualify. An entry this log already holds is admitted once (`known`). An entry is `ok` only
   * when this log keeps it (log-session-family.ts `importFamilyFacts`).
   */
  importFamilyFacts(
    name: string,
    entries: readonly GivenEntry[],
    options?: {
      /**
       * Admit, as this role, each author that does not write here as a member (a copy following its
       * parent's writers; needs `admit`), authored now and so before the imports that follow it.
       */
      readonly admitAuthors?: string
    },
  ): Promise<readonly FamilyImportResult[]> {
    const domain = this.#parts.domains.domainOf(name)
    return this.#parts.life.whileOpen_(async () => (await family()).importFamilyFacts(this.#familyAccess, domain, entries, options))
  }

  #describeSettled(domain: string, history: readonly SettledCommandRecord[], i: number): SettledCommand {
    const rec = history[i]!
    const engine = this.#parts.folding.settledEngines_.get(domain)
    const folded = engine === undefined ? 0 : engine.applied
    const hidden = this.#parts.authority.view_?.hidden(domain, rec.factId) !== undefined
    const { writing, imported } = commandView(rec.entry)
    const credential = credentialOf(writing)
    return {
      domain,
      factId: rec.factId,
      authorHex: writing.by,
      authorTimeMs: rec.entry.head.at,
      ...(credential !== null ? { credentialAccount: credential.accountId } : {}),
      ...(hidden ? { hidden: true as const } : {}),
      ...(imported !== undefined ? { imported } : {}),
      parts: commandParts(writing, hidden, index => i < folded ? engine!.engine.getOutcome(rec.factId, index) : undefined),
    }
  }

  /**
   * The provisional commands of a domain's current fold (not final yet; what it shows on top of
   * the final prefix), in authored order after `after`. Each part carries its outcome in the
   * current fold, which a later-arriving earlier-authored entry can still change.
   */
  provisionalCommands(
    name: string,
    { after }: { readonly after?: { readonly authorTimeMs: number; readonly factId: string } } = {},
  ): readonly SettledCommand[] {
    const domain = this.#parts.domains.domainOf(name)
    const live = this.#parts.folding.shownFolds_.get(domain)
    const engine = this.#parts.domains.engines_.get(domain)
    if (live === undefined || engine === undefined) return []
    const finals = this.#parts.folding.settledFactIds_.get(domain)
    const out: SettledCommand[] = []
    for (const entry of live.provisional) {
      const factId = entry.id
      if (finals?.has(factId) === true) continue
      if (after !== undefined && compareAuthored({ t: entry.head.at!, id: factId }, { t: after.authorTimeMs, id: after.factId }) <= 0) continue
      const { writing, imported } = commandView(entry)
      const credential = credentialOf(writing)
      out.push({
        domain,
        factId,
        authorHex: writing.by,
        authorTimeMs: entry.head.at,
        ...(credential !== null ? { credentialAccount: credential.accountId } : {}),
        ...(imported !== undefined ? { imported } : {}),
        parts: commandParts(writing, false, index => engine.getOutcome(factId, index)),
      })
    }
    return out.sort((a, b) => compareAuthored({ t: a.authorTimeMs ?? 0, id: a.factId }, { t: b.authorTimeMs ?? 0, id: b.factId }))
  }

  /** One final entry as `finalCommands` describes it, or undefined if it is not final here. */
  finalCommand(name: string, factId: string): SettledCommand | undefined {
    const domain = this.#parts.domains.domainOf(name)
    const history = this.#parts.folding.settledHistory_.get(domain)
    if (history === undefined || this.#parts.folding.settledFactIds_.get(domain)?.has(factId) !== true) return undefined
    const index = history.findIndex(rec => rec.factId === factId)
    return index < 0 ? undefined : this.#describeSettled(domain, history, index)
  }

  /**
   * The commands a snapshot's domain state folded, in fold order: its final prefix (from the
   * domain's checkpoint, when it started from one), then the provisional entries on top. Each part
   * carries its outcome in that state. Entries this device cannot read are not folded, so not listed.
   */
  foldedCommands(snapshot: LogSessionSnapshot, domain: string): readonly FoldedCommand[] {
    const captured = snapshot.domains.get(domain)
    if (captured === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const { settled, settledCount, provisional, engine } = captured.folded
    const describe = (factId: string, entry: LogEntry, final: boolean): FoldedCommand => {
      const { writing, imported } = commandView(entry)
      const hidden = this.#parts.authority.view_?.hidden(domain, factId) !== undefined
      return {
      domain,
      factId,
      authorHex: writing.by,
      authorTimeMs: entry.head.at,
      operationId: writing.request!.id,
      ...(hidden ? { hidden: true as const } : {}),
      ...(imported !== undefined ? { imported } : {}),
      final,
      parts: commandParts(writing, hidden, index => engine.getOutcome(factId, index)),
      }
    }
    const out: FoldedCommand[] = []
    for (let i = 0; i < settledCount; i++) {
      const rec = settled[i]!
      out.push(describe(rec.factId, rec.entry, true))
    }
    for (const entry of provisional) {
      const id = entry.id
      out.push(describe(id, entry, false))
    }
    return out
  }

  /** The outcome of part `part` of entry `factId` in the domain's final fold. */
  settledOutcome(name: string, factId: string, part: number): CommandOutcomeRecord | undefined {
    const domain = this.#parts.domains.domainOf(name)
    return this.#parts.folding.settledEngines_.get(domain)?.engine.getOutcome(factId,part)
  }

  /** The domains where `response` starts from a signed state that lies ahead of all this device has: install it with `rebase`. */
  signedAhead(response: BootResponse): readonly string[] {
    return Object.entries(response.bestCheckpoints).flatMap(([domain, best]) => domain !== AUTHORITY_DOMAIN && best?.bundle !== undefined && response.votes[domain] !== undefined &&
      this.#parts.host.at_.cursors.has(domain) && this.#parts.domains.specs_.has(domain) && best.throughMs > (this.#parts.status.finality(domain).finalThroughMs ?? Number.NEGATIVE_INFINITY) ? [domain] : [])
  }

  /** Domains this device fell behind the service's kept history on: install a newer checkpoint with `rebase`. */
  prunedBehind(): readonly string[] {
    // A batch waits for an entry whose content the log hid since: nobody hands that out any more
    for (const domain of this.#parts.domains.specs_.keys()) {
      const waiting = this.#parts.lanes.laneRecord_(domain)?.waiting
      if (waiting?.kind === 'facts' && waiting.missing.some(id => this.#parts.authority.view_?.hidden(domain, id) !== undefined)) this.#parts.host.at_.prunedBehind.add(domain)
    }
    return [...this.#parts.host.at_.prunedBehind]
  }

  /** Where `domain`'s order settled the entry known by `ids`: its batch's height, 0 before the order began; undefined: not settled, or behind this device's checkpoint. */
  settledHeight(domain: string, ids: readonly string[]): number | undefined {
    if (this.#parts.folding.settledFactIds_.get(domain)?.has(ids[0]!) !== true) return undefined
    return this.#parts.lanes.sequenceCertificates(domain).find(c => c.batch.ids.some(id => ids.includes(id)))?.batch.height ?? (this.#parts.bases.checkpointBases_.get(domain)?.height === undefined ? 0 : undefined)
  }

  /**
   * Every entry this device holds for `domain`, in clear and with its signers' whole keys (the
   * authority domain's entries too), or `null` when the device lacks the domain's earlier history:
   * it started the domain from a checkpoint, fell behind pruned history, or has not read the
   * earlier entries from its store yet (`holdEarlier`).
   */
  heldEntries(domain: string): readonly WholeEntry[] | null {
    this.#parts.life.assertOpen_()
    const whole = (entries: Iterable<LogEntry>): WholeEntry[] => [...entries].map(entry => {
      return { ...shownOpenly(this.#parts.own.rowOf_(domain, entry.id)), keys: wholeKeys(namedIn(entry), this.#parts.keyOf), said: entry }
    })
    if (domain === AUTHORITY_DOMAIN) return whole(this.#parts.authority.view_?.entries().values() ?? [])
    const known = this.#parts.entries.known.get(domain)
    if (known === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (this.#parts.bases.checkpointBases_.has(domain) || this.#parts.host.at_.prunedBehind.has(domain)) return null
    return whole(known.values())
  }

  /**
   * Author time of the first entry held of `domain` past `afterMs` that is not refused, or null. The
   * authority's checkpoint is cut before the first entry no checkpoint of its own domain covers.
   */
  firstFactAfter(domain: string, afterMs: number): number | null {
    const decided = this.#parts.decisions.byDomain_.get(domain)?.decisions
    let first: number | null = null
    for (const [id, entry] of this.#parts.entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      if (t > afterMs && (first === null || t < first) && decided?.get(id) !== 'refused') first = t
    }
    return first
  }

  /** The last rows made for each domain, and of what: the next ones go on from there. */
  readonly #logRowsMade = new Map<string, { readonly from: LogRows; readonly ids: readonly string[]; readonly rows: LogRows }>()

  /** What the log goes by once the first `count` settled entries of `domain` since its base are folded, with what is withdrawn and where the chain stands now (log-rows.ts). */
  logRows_(domain: string, count: number): LogRows {
    const from = this.#parts.bases.checkpointBases_.get(domain)?.log ?? NO_LOG_ROWS, history = (this.#parts.folding.settledHistory_.get(domain) ?? []).slice(0, count)
    if (history.length !== count) throw new Error(`SETTLED_HISTORY_SHORT: ${domain} has ${history.length} of ${count}`)
    const made = this.#logRowsMade.get(domain), on = made !== undefined && made.from === from && made.ids.length <= count && made.ids.every((id, i) => history[i]!.factId === id) ? made : undefined
    const fresh = history.slice(on?.ids.length ?? 0)
    const now = { withdrawn: this.#parts.live.withdrawnNow_(domain).size, chain: this.#parts.lanes.laneRecord_(domain) === undefined ? from.chain : this.#parts.lanes.lanes_.chainRow(domain) }
    const lane = this.#parts.lanes.laneRecord_(domain), at = new Map(lane?.order.map((id, i) => [id, i]))
    const rows = logRowsAfter(on?.rows ?? from, fresh.map(({ factId, entry }): FoldedEntry => {
      const t = entry.head.at!, place = at.get(factId)
      return { id: factId, t, ...(place === undefined ? {} : { batch: { reachedMs: reachedBy(lane!, place) } }) }
    }), now)
    this.#logRowsMade.set(domain, { from, ids: history.map(r => r.factId), rows })
    return rows
  }

  /** An entry of `domain` this device holds, by id. */
  knownFact(name: string, factId: string): LogEntry | undefined {
    const domain = this.#parts.domains.domainOf(name)
    return this.#parts.entries.known.get(domain)?.get(factId)
  }

  #familyAccessView?: LogSessionFamilyAccess

  get #familyAccess(): LogSessionFamilyAccess {
    if (this.#familyAccessView !== undefined) return this.#familyAccessView
    const parts = this.#parts
    return this.#familyAccessView = {
      get host() { return parts.host.host },
      get authority() { return parts.authority.authority },
      logId: parts.logId,
      identity: parts.identity,
      domainSpecs: parts.domains.specs_,
      submitAuthority: (...args) => parts.changes.submitAuthority(...args),
      authorNow: domain => parts.times.authorNow_(domain),
      hostNow: () => parts.host.hostNow_(),
      holdEarlier: domain => parts.earlier.holdEarlier(domain),
      checkpointBases: parts.bases.checkpointBases_,
      submitEntries: (domain, items) => parts.sending.submitEntries_(domain, items),
      familyFacts: (...args) => this.familyFacts(...args),
      entries: parts.entries,
      syncWithHost: (...args) => parts.sync.syncWithHost(...args),
      keyOf: parts.keyOf,
      genesis: parts.genesis,
      domainOf: name => parts.domains.domainOf(name),
      importedHere: (domain, factId) => parts.domains.engines_.get(domain)?.hasImported(factId) === true || parts.folding.settledEngines_.get(domain)?.engine.hasImported(factId) === true,
      outcomeOf: (domain, factId, part) => parts.domains.engines_.get(domain)?.ahead.getOutcome(factId, part),
      refusalOf: factId => parts.own.refusalOf(factId),
    }
  }
}

/** What `LogSession` hands on to `SessionCommands`. */
export type SessionCommandsCalls = Pick<SessionCommands, 'finalCommands' | 'familyFacts' | 'fetchFamilyFacts' | 'importFamilyFacts' | 'provisionalCommands' | 'finalCommand' | 'foldedCommands' | 'settledOutcome' | 'signedAhead' | 'prunedBehind' | 'settledHeight' | 'heldEntries' | 'firstFactAfter' | 'knownFact'>
