import type { LogServiceApi } from './log-service-runtime.js'
import type { SignedHostRequest } from './datalog-authority.js'
import type { BootResponse } from './log-session-types.js'
import type { ChainEnd } from './sequence-runtime.js'

/**
 * What this device knows of one host that keeps the log: where it stood reading there, what that host has, and its clock. Nothing
 * of it holds for another host, so a session that goes to the next one begins with a new one of these.
 */
export class AtHost {
  constructor(
    /** Null for a session that has no host at all. */
    readonly api: LogServiceApi | null,
  ) {}

  /** Per domain, this host's own page cursor (it only pages: nothing rests on it). */
  readonly cursors = new Map<string, string>()
  /** Per domain, its cursor over the votes. */
  readonly voteCursors = new Map<string, string>()
  /**
   * Content it has: what this session put there (`publishContent`), what it said it holds whole (`holdsContent`), and the nodes it
   * served. Later publications send only what lies outside it. That it served a node says nothing of what the node links: it may
   * still be filling that graph. What this device lacks itself it doesn't send and doesn't ask about (a demand-faulted machine tree
   * fetches a few branches and publishes its next state without its untouched siblings). Where any of this is wrong, the host names
   * the missing nodes when it refuses (`CONTENT_UNAVAILABLE`, `putContent` or `submitEntries`): the set is cleared and they are
   * sent (`NamedContent`).
   */
  readonly holds = new Set<string>()
  /** Whose keys it has, as far as this device knows: what they signed goes to it without. */
  readonly keys = new Set<string>()
  /** What this device handed to it and didn't get back yet, by the domain it goes with, then by copy: a pull leaves out its bytes. */
  readonly handedIn = new Map<string, Map<string, Uint8Array>>()
  /** Domains whose certificates it was asked for. */
  readonly certificates = new Set<string>()
  /** Where each domain's certificates end there, as it last said (`CertificatePage.tip`). */
  readonly tips = new Map<string, ChainEnd | null>()
  /** Domains whose history it dropped past what this device has read: they start again from a checkpoint. */
  readonly prunedBehind = new Set<string>()

  /** How far its clock is ahead of this device's: requests are signed in its time. */
  skewMs = 0
  /** The signed read request in use: only here, never in the store or in a message. */
  reading: SignedHostRequest<null> | null = null
  lastBoot: BootResponse | null = null
  /** Whether its votes were read by a pull. */
  pulledVotes = false
  /** Whether it answered this session's last requests: only then does a new write count as given to it at once. */
  answers = true
  /** It got the log back from a copy and signs nothing in it: the name of its store (`StoredLogMeta.store`). */
  restored: string | null = null
}
