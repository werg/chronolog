import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { signersOf as entrySigners } from './entry-log.js'
import { type KeyOf, MAX_KEYS_ASKED, type WholeKey } from './log-keys.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { LogReader } from './log-service-options.js'
import { type HostLogState, idOf, readUpTo } from './log-service-state.js'
import { LogStoreKeys } from './log-session-storage.js'
import type { StoredLogEntry } from './log-session-types.js'
import { bytesToHex, isPrincipalId, KEY_SCHEME, type PrincipalId } from '@chronolog/canonical'
import type { ShownEntry } from '@chronolog/state-tree/signers'

/** A signer's key as it is stored with a log. `first`: the storage position of the first thing it signed there, null as long as that is only requests. */
type StoredKey = readonly [scheme: string, key: Uint8Array, first: string | null]

interface KnownKey { readonly key: Uint8Array; readonly first: string | null; readonly stored: boolean }

/** How many keys a service remembers, for all its logs. */
const KEYS_REMEMBERED = 4096

/** What `ServiceKeys` works with. */
export interface ServiceKeysParts {
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'checkDomainRead_'>
  readonly logs: Pick<ServiceLogs, 'getLog_'>
}

/** The whole keys of those who signed something in a log. */
export class ServiceKeys {
  readonly #parts: ServiceKeysParts
  readonly #calls: ServiceCallQueue
  /** The keys of logs' signers as they were read, stored or heard a moment ago, by their place in the store. The oldest go. */
  readonly #knownKeys = new Map<string, KnownKey>()
  /** Those the running call stores: they go if it fails. */
  readonly #keysPut = new Set<string>()

  constructor(parts: ServiceKeysParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  forgetKeysPut_(): void { for (const place of this.#keysPut) this.#knownKeys.delete(place) }

  keysStored_(): void { this.#keysPut.clear() }

  /** The key at this place in the store, if it is remembered. */
  knownKey_(place: string): KnownKey | undefined { return this.#knownKeys.get(place) }

  rememberKey_(place: string, key: KnownKey): void {
    this.#knownKeys.delete(place)
    if (this.#knownKeys.size >= KEYS_REMEMBERED) this.#knownKeys.delete(this.#knownKeys.keys().next().value!)
    this.#knownKeys.set(place, key)
  }

  /** The keys of `ids` that this log has: of whoever signed something in it, asked something of it that takes a right, or created it. */
  async keysOf_(logId: string, ids: readonly PrincipalId[]): Promise<Map<PrincipalId, KnownKey>> {
    const out = new Map<PrincipalId, KnownKey>(), missing: PrincipalId[] = []
    for (const id of ids) { const known = this.#knownKeys.get(LogStoreKeys.key(logId, id)); if (known === undefined) missing.push(id); else out.set(id, known) }
    const found = missing.length === 0 ? [] : await this.#calls.getMany_<StoredKey>(missing.map(id => LogStoreKeys.key(logId, id)))
    for (const [i, id] of missing.entries()) {
      const place = LogStoreKeys.key(logId, id), row = found[i] ?? null
      if (row === null) continue
      const known = { key: row[1], first: row[2], stored: true }
      out.set(id, known)
      // One that is being stored counts once it is
      if (!this.#calls.wrote_(place) && !this.#knownKeys.has(place)) this.rememberKey_(place, known)
    }
    return out
  }

  /** Keep a key with the log: others name it by its id, and ask for it here (`keys`). `first`: where what it signed was stored, null for a request. Returns whether that was its first. */
  async keepKey_(logId: string, key: Uint8Array, first: string | null): Promise<boolean> {
    const id = idOf(key), known = (await this.keysOf_(logId, [id])).get(id)
    if (known?.stored === true && (known.first !== null || first === null)) return false
    const place = LogStoreKeys.key(logId, id)
    this.#calls.put_(place, [KEY_SCHEME, key, first] satisfies StoredKey)
    this.#keysPut.add(place)
    this.rememberKey_(place, { key, first, stored: true })
    return first !== null
  }

  /**
   * The keys of `ids` that are here, for whoever may read who is on the log. The asker hashes each one against the id it asked
   * for (`LogKeys.takeAnswer`), so a wrong answer is as good as none.
   */
  async keys(logId: string, ids: readonly string[], options?: LogReader): Promise<readonly WholeKey[]> {
    return this.#calls.run_(async () => {
      if (!Array.isArray(ids) || ids.length > MAX_KEYS_ASKED || !ids.every(isPrincipalId)) throw new Error('KEYS_INVALID')
      await this.#parts.callers.checkDomainRead_(await this.#parts.logs.getLog_(logId), AUTHORITY_DOMAIN, options?.reader)
      return [...(await this.keysOf_(logId, ids)).values()].map(({ key }) => [KEY_SCHEME, key])
    })
  }

  /**
   * The whole keys that an answer brings along, each once: of who signed the rows of `parts` and the roots `shown`. `after`: the asker's cursor for a part. They
   * have everything stored up to there, and with it the keys that came first with that.
   */
  async keysBesides_(log: HostLogState, parts: readonly { readonly after: string | undefined; readonly rows: readonly StoredLogEntry[] }[], shown: readonly ShownEntry[] = [], extra: readonly PrincipalId[] = []): Promise<WholeKey[]> {
    const wanted = new Map<PrincipalId, string>(shown.map(({ head }) => [bytesToHex(head.by) as PrincipalId, '']))
    for (const id of extra) wanted.set(id, '')
    for (const { after, rows } of parts) {
      const upTo = readUpTo(log, after)
      for (const by of entrySigners(rows.flatMap(({ entry }) => entry ?? []))) {
        const id = bytesToHex(by) as PrincipalId, had = wanted.get(id)
        if (had === undefined || upTo < had) wanted.set(id, upTo)
      }
    }
    return [...await this.keysOf_(log.genesis.logId, [...wanted.keys()])].flatMap(([id, { key, first }]) => (first === null || first > wanted.get(id)! ? [[KEY_SCHEME, key] as const] : []))
  }

  /** The keys behind the ids in `votes` and `steps`, as far as this log has them. */
  async keysOfShown_(logId: string, shown: readonly ShownEntry[]): Promise<KeyOf> {
    const known = await this.keysOf_(logId, [...new Set(shown.map(({ head }) => bytesToHex(head.by) as PrincipalId))])
    return id => known.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null
  }
}

/** What of it is called on a `LogService`. */
export type ServiceKeysCalls = Pick<ServiceKeys, 'keys'>
