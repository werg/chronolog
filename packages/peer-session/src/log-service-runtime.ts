import { contentFrom } from './content-host.js'
import type { SignedHostRequest } from './datalog-authority.js'
import type { WholeKey } from './log-keys.js'
import type { ServiceAuthorityChangesCalls } from './log-service-authority-changes.js'
import type { ServiceCallersCalls } from './log-service-callers.js'
import { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceCallQueueCalls } from './log-service-calls.js'
import type { ServiceCertificatesCalls } from './log-service-certificates.js'
import type { ServiceCheckpointsCalls } from './log-service-checkpoints.js'
import type { ServiceContentNamesCalls } from './log-service-content-names.js'
import type { ServiceContentReadsCalls } from './log-service-content-reads.js'
import type { ServiceContentUploadsCalls } from './log-service-content-uploads.js'
import type { ServiceCopiesCalls } from './log-service-copies.js'
import type { ServiceHostsCalls } from './log-service-hosts.js'
import type { ServiceKeysCalls } from './log-service-keys.js'
import type { ServiceLockboxesCalls } from './log-service-lockboxes.js'
import type { ServiceLogsCalls } from './log-service-logs.js'
import type { ServiceNewsCalls } from './log-service-news.js'
import type { ServiceOffersCalls } from './log-service-offers.js'
import { LOG_SERVICE_OPTIONS, type LogServiceOptions, type ServiceStore } from './log-service-options.js'
import type { ServiceOutboxCalls } from './log-service-outbox.js'
import { serviceParts, type ServiceParts } from './log-service-parts.js'
import type { ServicePullsCalls } from './log-service-pulls.js'
import type { ServiceSignalListenersCalls } from './log-service-signal-listeners.js'
import type { ServiceSignalRelayCalls } from './log-service-signal-relay.js'
import type { ServiceSubmittingCalls } from './log-service-submitting.js'
import type { ServiceVotingCalls } from './log-service-voting.js'
import { passOn } from './log-session-calls.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'
import type { BootRequest, BootResponse, RelayedSignal } from './log-session-types.js'
import type { LogServiceMethod } from './log-session-wire-limits.js'
import type { PublicName } from './public-name.js'
import { assertKnownOptions } from '@chronolog/canonical'
import { type FactLabel, flowRulePermitsRead } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'

export { HANDED_ON, type TakeOffersBody } from './log-service-offers.js'
export type { CopySize } from './log-service-content-reads.js'
export { contentOfLog, createLogAuthorityCache, type LogAuthorityCache, type LogReader, type LogServiceOptions } from './log-service-options.js'
export { SIGNAL_RING_SIZE, SIGNAL_TTL_MS } from './log-service-signal-relay.js'
export type { ServiceVote } from './log-service-voting.js'

type AnyFunction = (...args: never[]) => unknown

/** What a service gives of the content it was asked for. */
export type ContentAnswer = Awaited<ReturnType<LogService['getContent']>>

/** A log service in process (`LogService`) or across a network (`connectLogService`). */
export type LogServiceApi = {
  readonly [K in Exclude<LogServiceMethod, 'getContent' | 'holdsContent'>]: LogService[K] extends AnyFunction
    ? (...args: Parameters<LogService[K]>) => ReturnType<LogService[K]> | Promise<Awaited<ReturnType<LogService[K]>>>
    : never
} & {
  readonly getContent: (logId: string | null, hashes: readonly PublicName[], options?: Parameters<LogService['getContent']>[2]) => ReturnType<LogService['getContent']>
  readonly holdsContent: (logId: string | null, hashes: readonly PublicName[]) => ReturnType<LogService['holdsContent']>
  /** Whom requests over this connection are made out to (`SignedHostRequest.to`): the web origin it goes to, or in process the short name of the service's key. */
  readonly address: string
  /** Where it goes, as a log's list of hosts names it (`hosts`). None in process. */
  readonly url?: string
  /** The same kind of connection to another host (`url`). */
  readonly at?: (url: string) => LogServiceApi
  /**
   * Relay a signed signal frame (`LogService.relaySignalFrame`). Across a network it goes on the
   * open signal stream, never by request. A connection without signals has neither this nor
   * `watchSignals`: its sessions sync facts only.
   */
  readonly relaySignalFrame?: (logId: string, frame: Uint8Array, to?: string | null, keys?: readonly WholeKey[]) => Promise<{ readonly ring: string; readonly seq: number }>
  /**
   * The signal stream (a hibernating WebSocket to the service; in process, the service's own
   * listener): sends the signed `signal_poll` request, then calls `onSignals` for each batch until
   * `signal` aborts or the stream ends (resolving) or fails (rejecting). A session whose stream is
   * down waits and opens another; its links carry signals among members meanwhile.
   */
  readonly watchSignals?: (
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ) => Promise<void>
  /**
   * Stream a single public CAS blob, `chronolog-blob/v1` DAG, `MerklePageFile` image, or generic
   * `CLPK` v1 CAS subgraph pack (`mediaType: 'pack'`) rooted at `rootHash` as one immutable HTTP
   * response. Callers MUST cryptographically verify streamed bytes against `rootHash` before use.
   * Returns `null` when the host does not serve blob streams or the root is absent.
   */
  readonly fetchBlob?: (
    logId: string | null,
    rootHash: PublicName,
    options?: {
      readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'
      readonly encoding?: 'gzip'
      readonly signal?: AbortSignal
    },
  ) => Promise<Response | null>
}

/** What the service's parts answer, each documented where it is made. */
type ServiceAnswers = ServiceCallQueueCalls & ServiceLogsCalls & ServiceHostsCalls & ServiceNewsCalls & ServiceLockboxesCalls & ServiceCallersCalls & ServiceKeysCalls & ServiceAuthorityChangesCalls & ServiceSubmittingCalls & ServiceOffersCalls & ServicePullsCalls & ServiceCertificatesCalls & ServiceVotingCalls & ServiceCopiesCalls & ServiceContentNamesCalls & ServiceContentUploadsCalls & ServiceContentReadsCalls & ServiceCheckpointsCalls & ServiceOutboxCalls & ServiceSignalRelayCalls & ServiceSignalListenersCalls
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging, @typescript-eslint/no-empty-object-type -- see the class
export interface LogService extends ServiceAnswers {}

/**
 * The service stores and relays signed facts and serves content, checkpoints and views. It
 * orders nothing and finalizes nothing: readers fold facts in authored order and decide finality from
 * the votes of the voters its settlement policy names (docs/FINALITY.md). The service votes itself
 * only where the policy names its key; its storage sequence is an unsigned paging cursor.
 *
 * What it does is in its parts (`log-service-*.ts`, put together in `log-service-parts.ts`), each with its
 * own state; here are the calls that lead to them (documented where they are made).
 */
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging -- `passOn` takes every name of `ServiceAnswers`
export class LogService {
  /** Zero `blindHostMode`: the service is simply a participant holding only `'public'`! */
  readonly heldLabels: ReadonlySet<FactLabel> = new Set<FactLabel>(['public'])

  readonly capabilities = Object.freeze({
    sequence: true,
    index: true,
    store: true,
    deliver: true,
  })

  /** Same flow rule as every other participant — no `blindHostMode` flag anywhere. */
  canReadLabel(label: FactLabel): boolean {
    return flowRulePermitsRead('public', label) && this.heldLabels.has(label)
  }

  readonly identity: LogPrincipalIdentity
  readonly store: ServiceStore
  private readonly parts: ServiceParts

  constructor(options?: LogServiceOptions) {
    assertKnownOptions(options, LOG_SERVICE_OPTIONS, 'LogService')
    const store = options?.store ?? new MemoryBytesStore()
    if (!store.conditionalBatch || !store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must write a batch in one step and iterate prefixes')
    this.identity = options?.identity ?? createLogIdentity()
    this.store = store as ServiceStore
    const calls = new ServiceCallQueue(this.store), origins = options?.origins ?? []
    const content = options?.content ?? [], lasting = content.filter(host => host.passing !== true)
    this.parts = serviceParts({
      calls,
      identity: this.identity,
      store: this.store,
      now: options?.now ?? Date.now,
      shared: content.length === 0 ? null : contentFrom(content),
      sharedWithAll: lasting.length === 0 ? null : contentFrom(lasting),
      authorityCache: options?.authorityCache ?? null,
      isOrigin: typeof origins === 'function' ? origins : origin => origins.includes(origin),
      suspendedAccount: options?.suspendedAccount ?? null,
      prefetch: options?.prefetch ?? null,
      autoVote: options?.autoVote ?? true,
      voteStore: options?.voteStore ?? calls.conditionalStore_(),
    })
    if (options?.autoVote ?? true) void this.parts.voting.resumeVotes_().catch(() => undefined)
  }

  /** `ServiceBoot.boot`. A method of its own, which a subclass may answer otherwise. */
  boot(request: BootRequest): Promise<BootResponse> {
    return this.parts.boot.boot(request)
  }

  static {
    passOn<ServiceAnswers, LogService, ServiceParts>(this.prototype, service => service.parts, pass => pass
      .of<ServiceCallQueueCalls>(parts => parts.calls, { cas: 0 })
      .of<ServiceLogsCalls>(parts => parts.logs, { openLog: 1, deleteLog: 1, authorityRegisters: 1, heldGenesis: 1 })
      .of<ServiceHostsCalls>(parts => parts.hosts, { hostsListener: 0, copiedLogs: 1, hostsOf: 1, lacksOf: 1, heardFrom: 1, boxesRead: 1, noteBoxesRead: 1 })
      .of<ServiceNewsCalls>(parts => parts.news, { tell: 1 })
      .of<ServiceLockboxesCalls>(parts => parts.lockboxes, { storeLockboxes: 1, fetchLockbox: 1, listLockboxes: 1, lockboxPresence: 1 })
      .of<ServiceCallersCalls>(parts => parts.callers, { info: 1, address: 0, standing: 1, issueJoinAttestation: 1 })
      .of<ServiceKeysCalls>(parts => parts.keys, { keys: 1 })
      .of<ServiceAuthorityChangesCalls>(parts => parts.changes, { selfAdmit: 1, authorityListener: 0 })
      .of<ServiceSubmittingCalls>(parts => parts.submitting, { submitEntries: 1, submitTogether: 1 })
      .of<ServiceOffersCalls>(parts => parts.offers, { takeOffers: 1 })
      .of<ServicePullsCalls>(parts => parts.pulls, { pullAfter: 1, newsSince: 1, compareCopies: 1, entriesNamed: 1, genesisOf: 1 })
      .of<ServiceCertificatesCalls>(parts => parts.certificates, { putCertificates: 1, certificatesAfter: 1 })
      .of<ServiceVotingCalls>(parts => parts.voting, { vote: 1, nextVoteAt: 1, askClosing: 1 })
      .of<ServiceCopiesCalls>(parts => parts.copies, { giveCopy: 1 })
      .of<ServiceContentNamesCalls>(parts => parts.names, { sweepContent: 1 })
      .of<ServiceContentUploadsCalls>(parts => parts.uploads, { putContent: 1 })
      .of<ServiceContentReadsCalls>(parts => parts.content, { copySize: 1, contentSize: 1, holdsContent: 1, getContent: 1, hasCasNode: 1 })
      .of<ServiceCheckpointsCalls>(parts => parts.checkpoints, { getLatestCheckpoint: 1, publishCheckpoint: 1, publishedPictures: 1 })
      .of<ServiceOutboxCalls>(parts => parts.outbox, { deliverPublicOutbox: 1 })
      .of<ServiceSignalRelayCalls>(parts => parts.relay, { relaySignalFrame: 1, authorizeSignalWatch: 1, canReadLog: 1 })
      .of<ServiceSignalListenersCalls>(parts => parts.listeners, { signalListener: 0, watchSignals: 1, signalFor: 1, signalForMany: 1 }))
  }
}
