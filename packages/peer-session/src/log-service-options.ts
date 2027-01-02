import { type ContentHost, contentInStore } from './content-host.js'
import type { AuthorityRegisters} from './datalog-authority.js';
import type { SignedHostRequest } from './datalog-authority.js'
import { heldWhole, lostIn } from './log-service-content-marks.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { type ContentMark, ContentState, decodeRecord, LogStoreKeys } from './log-session-storage.js'
import { optionKeys } from '@chronolog/canonical'
import { type BytesStore, readBytesMany } from '@chronolog/records'

/**
 * Who asks for what is not open to anybody (`isOpen`): a signed `read` request by a reader of the log. One serves for every
 * read of the log until it is `REQUEST_FRESHNESS_MS` old. Each read asks anew whether its signer may read that domain.
 */
export interface LogReader {
  readonly reader?: SignedHostRequest<null>
}

/** `new LogService(options)`. An unknown key is refused (`OPTION_UNKNOWN:<key>`). */
export interface LogServiceOptions {
  readonly identity?: LogPrincipalIdentity
  readonly store?: BytesStore
  readonly now?: () => number
  /**
   * Where devices reach this service over a network: its web origins (`https://pages.example`), or a rule for them.
   * A signed request names the place it was made for, and is refused anywhere else (`REQUEST_ELSEWHERE`), so that nobody
   * who gets one can use it here. Name only what leads to this service. In process none is needed (`address`).
   */
  readonly origins?: readonly string[] | ((origin: string) => boolean)
  /**
   * Accounts this service no longer serves on a log (say, an agent whose grant was revoked):
   * requests signed by their devices and entries they sign, changes of the authority and votes included, are refused at once
   * (`PRINCIPAL_SUSPENDED`), before an administrator removes them on the log itself.
   */
  readonly suspendedAccount?: (logId: string, accountId: string) => boolean
  /**
   * The heavy builtins a log's page uses, as the hosting service knows it (a SQL page, a VM page):
   * sent in the boot answer (`BootResponse.prefetch`) so clients start loading them with the boot.
   */
  readonly prefetch?: (logId: string) => readonly string[] | undefined
  /**
   * Vote in logs whose settlement policy names this service's key, after they change and when a
   * window closes (default true). `false`: only when `vote` is called.
   */
  readonly autoVote?: boolean
  /**
   * Where this service notes what it signed, before a vote goes out: a store that is not lost, or set back, together
   * with `store`. After that it knows by it whether a log came back with all its votes, and goes on, or asks for
   * another key (docs/FINALITY.md). Without one the notes lie in `store` beside the log.
   */
  readonly voteStore?: BytesStore
  /**
   * Where public content is that belongs to no log here, each asked for what those before it don't have: an operator's images
   * (docs/PERFORMANCE.md#shared-content-one-copy-per-host), the log that one is a copy of (`contentOfLog`), another host
   * (`contentAt`). `getContent` reads there first, `holdsContent` and the declared-content check take what is whole there as held,
   * and `putContent` accepts its roots. The service writes and deletes nothing there. Whoever asks without naming a log gets this and
   * nothing else, and no part of it that may be taken back (`ContentHost.passing`).
   */
  readonly content?: readonly ContentHost[]
  /**
   * Optional bounded cache of immutable `(logId, authorityVersion)` register + evaluation snapshots
   * (`createLogAuthorityCache`), shared across stateless per-request `LogService` instances in one
   * isolate so repeated requests skip scanning register rows and re-evaluating Datalog authority.
   */
  readonly authorityCache?: LogAuthorityCache
}

/** Opaque isolate-scoped cache of immutable `(logId, authorityVersion)` authority snapshots. */
export interface LogAuthorityCache {
  readonly maxEntries: number
  readonly entries: Map<string, {
    readonly registers: AuthorityRegisters
    fold?: { readonly times: readonly number[]; readonly registers: readonly AuthorityRegisters[]; readonly latestTimeMs: number }
  }>
}

/** Create a bounded cache of immutable `(logId, authorityVersion)` authority snapshots for stateless hosts. */
export function createLogAuthorityCache(maxEntries = 64): LogAuthorityCache {
  return { maxEntries: Math.max(1, Math.floor(maxEntries)), entries: new Map() }
}

/** The public content of a log, in the store of its service: what its copies build on, such as warm processes (`LogServiceOptions.content`). Only content is read there. */
export function contentOfLog({ logId, store }: { readonly logId: string; readonly store: BytesStore }): ContentHost {
  const marked = (hashes: readonly string[], ...more: readonly string[]) => readBytesMany(store, [...more, ...hashes.map(h => LogStoreKeys.content(logId, h))])
  const all = contentInStore({
    store,
    async whole(hashes) {
      if (hashes.length === 0) return []
      const [gone = null, ...marks] = await marked(hashes, LogStoreKeys.lostContent(logId)), lost = lostIn(gone)
      return marks.map((raw, at) => raw !== null && heldWhole(decodeRecord<ContentMark>(raw)[0], hashes[at]!, lost))
    },
  })
  return {
    whole: all.whole,
    // The store has other logs' content as well
    async read(hashes, ...how) {
      const [nodes, marks] = await Promise.all([all.read(hashes, ...how), marked(hashes)])
      return nodes.map((node, at) => { const raw = marks[at] ?? null; return raw !== null && decodeRecord<ContentMark>(raw)[0] !== ContentState.NONE ? node : { ok: true, value: null } })
    },
  }
}

export const LOG_SERVICE_OPTIONS = optionKeys<LogServiceOptions>()(['identity', 'store', 'now', 'origins', 'suspendedAccount', 'prefetch', 'autoVote', 'voteStore', 'content', 'authorityCache'])

/** What a service needs of its store: a batch goes in one step, and keys are read in order. */
export type ServiceStore = BytesStore & Required<Pick<BytesStore, 'conditionalBatch' | 'iteratePrefix'>>
