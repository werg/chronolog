import { contentRootOf } from './content-bytes.js'
import type { ContentHost } from './content-host.js'
import { entersNamed } from './authority-asked.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { votesDomain, votesTogether } from './entry-log.js'
import { logTimeKey } from './log-entries.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentReads } from './log-service-content-reads.js'
import type { ServiceEntries } from './log-service-entries.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLockboxes } from './log-service-lockboxes.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { LogServiceOptions } from './log-service-options.js'
import { type HostLogState, readTogether, sinceOf, standingCheckpoint } from './log-service-state.js'
import { isOpen } from './log-session-genesis.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { LogStoreKeys } from './log-session-storage.js'
import { type BootRequest, type BootResponse, HAS_DIGITS, type LogCheckpoint, type OfferedCheckpoint, type StoredLogEntry } from './log-session-types.js'
import { BOOT_DELTA_ENTRIES, SIGNED_AHEAD_ENTRIES } from './log-session-wire-limits.js'
import { checkpointBeside } from './signed-root.js'
import type { PrincipalId } from '@chronolog/canonical'
import { parseCasRef } from '@chronolog/records'

/** What `ServiceBoot` works with. */
export interface ServiceBootParts {
  readonly identity: LogPrincipalIdentity
  readonly now: () => number
  readonly sharedWithAll: ContentHost | null
  readonly prefetch: LogServiceOptions['prefetch'] | null
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'allows_' | 'reads_' | 'requestProblem_' | 'takeRequest_'>
  readonly content: Pick<ServiceContentReads, 'contentOf_'>
  readonly entries: Pick<ServiceEntries, 'entryPage_' | 'votePage_'>
  readonly keys: Pick<ServiceKeys, 'keysBesides_'>
  readonly lockboxes: Pick<ServiceLockboxes, 'committedFor_'>
  readonly logs: Pick<ServiceLogs, 'getLog_' | 'loaded_'>
}

/** The one answer a device opens a log with. */
export class ServiceBoot {
  readonly #parts: ServiceBootParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceBootParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * Serve genesis, eligible checkpoints, each readable domain's first page of entries (after the
   * device's cursor, else past the checkpoint's cut) and of the votes on them, and, for authenticated
   * members, their epoch lockboxes.
   */
  async boot(request: BootRequest): Promise<BootResponse> {
    const { reader } = request
    // The signature is checked outside the write queue: it takes time and changes nothing
    const problem = reader === undefined ? null : this.#parts.callers.requestProblem_(reader, 'read', request.logId)
    if (problem !== null) throw new Error(problem)
    return await (async () => {
      let log: HostLogState
      let authenticated = false
      let principalHex: PrincipalId | null = null
      let seqNow: number

      if (reader === undefined) {
        // Unauthenticated public boot is strictly read-only: await committed writes and read concurrently.
        await this.#calls.awaitCommitted_()
        const cached = this.#parts.logs.loaded_.get(request.logId)
        log = cached !== undefined && cached.state === 'open' ? cached : await this.#calls.run_(() => this.#parts.logs.getLog_(request.logId))
        seqNow = await this.#calls.committedSeq_()
      } else {
        const auth = await this.#calls.run_(async () => {
          const loaded = await this.#parts.logs.getLog_(request.logId)
          const taken = await this.#parts.callers.takeRequest_(loaded, reader, null)
          if (!taken.ok) throw new Error(taken.reason)
          const candidateHex = taken.signerHex
          const canRead = this.#parts.callers.allows_(loaded, candidateHex, 'read', request.logId)
          const seq = await this.#calls.lastSeq_()
          return { log: loaded, authenticated: canRead, principalHex: canRead ? candidateHex : null, seqNow: seq }
        })
        log = auth.log
        authenticated = auth.authenticated
        principalHex = auth.principalHex
        seqNow = auth.seqNow
      }

      if (!this.#parts.callers.reads_(log, principalHex)) throw new Error('LOG_PRIVATE: only a key on it reads this log; `standing` says what the log holds of one')
      const prefetch = this.#parts.prefetch?.(request.logId)
      const groupEpochs = Object.fromEntries([...log.authority.groups].map(([group, { currentEpoch }]) => [group, currentEpoch]))

      const bestCheckpoints: Record<string, OfferedCheckpoint | null> = {}
      const deltaEntries: Record<string, readonly StoredLogEntry[]> = {}
      const cursors: Record<string, string> = {}
      const votes: Record<string, readonly StoredLogEntry[]> = {}
      const voteCursors: Record<string, string> = {}
      const logId = request.logId
      const firstPages: Record<string, BootResponse['firstPages'][string]> = {}
      const visibleSpecs = log.authority.began.all.filter(spec => authenticated || isOpen(log.authority.began, spec.domain))
      const [domainResults, lockboxes] = await readTogether(
        Promise.all(visibleSpecs.map(async spec => {
          const domain = spec.domain
          const best = request.checkpoints === false || !entersNamed(log.authority)
            ? null : standingCheckpoint(log, await this.#calls.getCommitted_<LogCheckpoint>(EntryKeys.checkpoint(logId, domain)))
          // A device that holds a cursor goes on from it; one starting from a checkpoint gets the entries
          // dated past its cut, then everything stored since this answer; any other replays from the start
          // One of a store before this one is as good as none
          const at = request.cursors?.[domain], own = at === undefined || at === '' || at.startsWith(log.store) ? at : undefined
          // One that lacks many entries under the signed state is answered as a new one is. It follows the authority by its entries, wherever it is
          const missed = own === undefined || domain === AUTHORITY_DOMAIN || best?.bundle === undefined ? undefined : await this.#parts.entries.entryPage_(log, domain, own, BOOT_DELTA_ENTRIES, true)
          const known = missed !== undefined && missed.entries.filter(entry => entry.at <= best!.throughMs).length > SIGNED_AHEAD_ENTRIES ? undefined : own
          const cursor = known ?? (best !== null ? `${log.store}.t${logTimeKey(seqNow)}.${logTimeKey(best.throughMs)}-~` : '')
          // Read independent indexes together from committed storage without holding the write queue
          const [page, voted] = await readTogether(
            known !== undefined && missed !== undefined ? Promise.resolve(missed) : this.#parts.entries.entryPage_(log, domain, cursor, BOOT_DELTA_ENTRIES, true),
            // As the entries: past the checkpoint's cut. A device that holds a cursor pulls them from its own
            this.#parts.entries.votePage_(log, domain, known === undefined ? cursor : undefined, BOOT_DELTA_ENTRIES, true),
          )
          const before = known !== undefined ? [] : await Promise.all((best?.before ?? []).map(async ([, copy]) => {
            const key = await this.#calls.getCommitted_<string>(LogStoreKeys.fact(logId, votesDomain(domain), copy))
            return key && this.#calls.getCommitted_<StoredLogEntry>(key)
          }))
          return { domain, best, known, back: own !== undefined, page, voted: { ...voted, entries: [...before.flatMap(vote => vote || []), ...voted.entries] } }
        })),
        principalHex ? this.#parts.lockboxes.committedFor_(log, principalHex) : Promise.resolve([]),
      )
      const offered = domainResults.flatMap(({ best, known }) => known === undefined && best !== null ? [best] : [])
      const roots = [...(request.pictures === true ? offered.flatMap(({ picture }) => picture === undefined ? [] : [contentRootOf(picture)]) : []), ...offered.flatMap(({ bundle }) => bundle?.roots ?? [])]
      // Who comes back has the programs from when it was here
      const has = new Set(Array.isArray(request.has) ? request.has : []), omitted = new Set<string>()
      const lacked = (hash: string): boolean => !has.has(hash.slice(0, HAS_DIGITS)) || (omitted.add(hash), false)
      const parts = domainResults.flatMap(({ best, known, back }) => (known === undefined && best?.bundle !== undefined ? [...best.bundle.first ?? [], ...back ? [] : best.bundle.programs ?? []] : [])).filter(lacked)
      // On a cold boot of an uncheckpointed domain with entries (e.g. a fresh small page before its
      // first checkpoint), bring its active bound public reducer modules along in the boot answer so
      // the new device does not pay an extra serial `getContent` round trip before it can fold.
      // Skip lazy OS/source/system topics (`source`, `vfs`, `procs`, `$*`) that don't fold on open.
      const coldDomains = new Set(domainResults.filter(({ best, known, back, page }) => known === undefined && !back && best === null && page.entries.length > 0).map(({ domain }) => domain))
      const coldPrograms: string[] = []
      if (coldDomains.size > 0) {
        const seen = new Set<string>(parts)
        const addRef = (ref: string | undefined): void => {
          if (typeof ref !== 'string' || !ref.startsWith('cas:sha256-')) return
          try {
            const hash = parseCasRef(ref)
            if (!seen.has(hash)) { seen.add(hash); if (lacked(hash)) coldPrograms.push(hash) }
          } catch { /* ignore malformed ref */ }
        }
        for (const [topic, binding] of log.authority.bindings.entries()) {
          if (!coldDomains.has(binding.domain)) continue
          if (topic === 'source' || topic === 'vfs' || topic === 'procs' || topic.startsWith('$')) continue
          addRef(binding.module)
          for (const ref of Object.values(binding.imports)) addRef(ref)
        }
      }
      // Without it the device asks for the same, one round later
      const give = async (hashes: readonly string[], closure: boolean, maxBytes?: number) =>
        (hashes.length === 0 ? [] : (await this.#parts.content.contentOf_(logId, hashes, { encodings: ['deflate-raw'], closure, ...(maxBytes !== undefined ? { maxBytes } : {}) }).catch(() => ({ nodes: [] }))).nodes)
      const content = (await Promise.all([give(roots, true), give([...new Set(parts)], false), give(coldPrograms, true, 262_144)])).flat()
      const signed: Record<string, readonly StoredLogEntry[]> = {}
      const told = new Map(domainResults.flatMap(({ domain, known, voted }) => (known === undefined ? [[domain, votesTogether(voted.entries)] as const] : []))), ofAuthority = told.get(AUTHORITY_DOMAIN)
      // A vote that one on the authority is signed for comes with that one, also where the authority starts later
      if (ofAuthority !== undefined) for (const [by, copy] of [...told.values()].flatMap(({ bare }) => bare)) {
        const signing = await this.#calls.getCommitted_<string>(EntryKeys.signedBy(logId, by, copy))
        if (signing === null || ofAuthority.rows.some(row => row.copy === signing)) continue
        const key = await this.#calls.getCommitted_<string>(LogStoreKeys.fact(logId, votesDomain(AUTHORITY_DOMAIN), signing)), row = key && await this.#calls.getCommitted_<StoredLogEntry>(key)
        if (row) { ofAuthority.rows.push(row); ofAuthority.signed.push(row) }
      }
      for (const { domain, best, known, page, voted } of domainResults) {
        bestCheckpoints[domain] = best === null || known !== undefined ? best : checkpointBeside(best, voted.entries)
        deltaEntries[domain] = page.entries
        cursors[domain] = page.next
        if (known === undefined) { ({ rows: votes[domain], signed: signed[domain] } = told.get(domain)!); voteCursors[domain] = voted.next }
        // Completeness belongs to a domain. A partial sibling must not force another
        // authority read, or another pull of a complete application history.
        if (known === undefined && best === null) {
          firstPages[domain] = { entries: page.entries.length, votes: voted.entries.length, more: page.more || voted.more, ...sinceOf(log, domain) }
        }
      }
      // Who goes on from a cursor has the keys that came first before it. Those of the roots go to who starts from one.
      // On a cold boot, also include bare vote signers and (for small device sets) active device/notary keys so the
      // client does not pay a serial `POST /keys` round trip right after boot for keys behind a checkpoint or sealed entry.
      const coldBoot = Object.keys(request.cursors ?? {}).length === 0
      const coldExtraKeys: PrincipalId[] = coldBoot
        ? [
            this.#parts.identity.id,
            ...(log.authority.devices.size <= 16 ? [...log.authority.devices.keys()].filter(id => id !== principalHex) : []),
          ]
        : []
      const keys = await this.#parts.keys.keysBesides_(
        log,
        domainResults.map(({ domain, known, page }) => ({ after: known, rows: [...page.entries, ...(votes[domain] ?? signed[domain] ?? [])] })),
        offered.flatMap(cp => cp.votes),
        coldExtraKeys,
      )
      const startless = request.checkpoints === false ? [] : domainResults.flatMap(({ domain, best }) => (best === null && log.since[domain] !== undefined ? [domain] : []))
      return {
        authenticated, principalHex, genesis: log.genesis, keys,
        firstPages, bestCheckpoints, content, ...(omitted.size > 0 ? { omitted: [...omitted] } : {}), deltaEntries, cursors, votes, voteCursors, nowMs: this.#parts.now(), groupEpochs, ...(prefetch ? { prefetch } : {}), ...(this.#parts.sharedWithAll === null ? {} : { givesContent: true as const }), ...(startless.length > 0 ? { startless } : {}), ...(log.restored ? { restored: log.store } : {}),
        lockboxes,
      }
    })()
  }
}
