/**
 * The hosts that keep a log, as its authority lists them (`hosts`), in order of preference. A device talks to the first that answers.
 * A host can delay, never decide: what holds in the log is in the entries, whoever hands them on.
 */
import { hexToBytes, principalOf, type PrincipalId } from '@chronolog/canonical'

export type LogHost =
  /** Keeps the whole log: entries, votes, keys in lockboxes and content. `key` signs what it asks the others for; it opens nothing. */
  | { readonly address: string; readonly keeps: 'all'; readonly key: PrincipalId }
  /** Has content by its hash, and nothing else. */
  | { readonly address: string; readonly keeps: 'content' }

/** How a host of the log misbehaved, as caught by this device's own checks (`LogApplicationStatus.hostFaults`). */
export type HostFaultKind = 'wrong-root' | 'withholding' | 'invalid-response' | 'stalled'

/** One verified fault observed from a host of the log. */
export interface HostFault {
  /** The host's address (its URL, or its connection address in process). */
  readonly address: string
  readonly kind: HostFaultKind
  readonly reason: string
  readonly atMs: number
  readonly domain?: string
  readonly stateRoot?: string
  readonly throughMs?: number
}

/** Result of cross-checking and reconciling with the log's other listed hosts (`LogApplicationSession.checkHosts`). */
export interface HostCheckResult {
  /** Other hosts that answered and were compared. */
  readonly checked: readonly string[]
  /** Verified entries pulled from other hosts. */
  readonly pulledEntries: number
  /** Verified votes pulled from other hosts. */
  readonly pulledVotes: number
  /** Entries pushed to other hosts that lacked them. */
  readonly pushedEntries: number
  /** New faults noticed during this check. */
  readonly faults: readonly HostFault[]
}

export const MAX_HOSTS = 8
const MAX_ADDRESS = 512

/** `address` where devices can reach it, written the one way a URL is written. */
export function isHostAddress(address: unknown): address is string {
  if (typeof address !== 'string' || address.length > MAX_ADDRESS || !URL.canParse(address)) return false
  const url = new URL(address)
  return ['https:', 'http:'].includes(url.protocol) && url.username === '' && url.password === '' && url.hash === '' && url.search === '' && url.href === address
}

/** How a list is written: `[address, 'all', key]` or `[address, 'content']` each. */
export const writeHosts = (hosts: readonly LogHost[]): unknown => hosts.map(h => (h.keeps === 'all' ? [h.address, h.keeps, hexToBytes(principalOf(h.key))] : [h.address, h.keeps]))

/** Null where it is no list: one host twice, or none that keeps the whole log. */
export function readHosts(value: unknown, keyOf: (v: unknown) => string | undefined): readonly LogHost[] | null {
  if (!Array.isArray(value) || value.length > MAX_HOSTS) return null
  const hosts: LogHost[] = []
  for (const row of value as unknown[]) {
    if (!Array.isArray(row) || !isHostAddress(row[0])) return null
    const [address, keeps, given] = row as unknown as readonly [string, unknown, unknown]
    if (keeps === 'content' && row.length === 2) { hosts.push({ address, keeps }); continue }
    const key = keyOf(given)
    if (keeps !== 'all' || row.length !== 3 || key === undefined) return null
    hosts.push({ address, keeps, key: key as PrincipalId })
  }
  const whole = hosts.flatMap(h => (h.keeps === 'all' ? [h.key] : []))
  return whole.length > 0 && new Set(whole).size === whole.length && new Set(hosts.map(h => h.address)).size === hosts.length ? hosts : null
}

/** Whether `key` is that of a host which keeps the whole log. */
export const isLogHost = (hosts: readonly LogHost[] | null, key: string): boolean => hosts?.some(h => h.keeps === 'all' && h.key === key) === true

/** Whether a checkpoint refusal or bundle read error indicates an objective fault of the serving host. */
export const isHostCheckpointFault = (reason: string): boolean =>
  /^(?:CHECKPOINT_(?:VOTES_INVALID|STATE_INVALID|CUT_INVALID|NOT_THIS_LOG|BUNDLE_UNAVAILABLE)|PATH_|CAS_NODE_HASH_MISMATCH|CONTENT_FETCH_RESPONSE_INVALID|CONTENT_MISSING:)/u.test(reason)
