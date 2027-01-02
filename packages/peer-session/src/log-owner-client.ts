import type { WriteResult } from '@chronolog/kernel'
import { branchWrite } from './branch-write.js'
import type { LogDraft, LogDraftOptions, LogDraftsApi } from './log-drafts.js'
import { errorDetails, operationError, SessionError, unknownTopic } from './operation-error.js'
import { otherBuild } from './port-protocol.js'
import { assertKnownOptions, bytesToHex, domainLookup, optionKeys, ROOT_TOPIC, type PrincipalId, type StepName } from '@chronolog/canonical'
import { askedRight, type AskingRight, isInWith, mayByWire, mayWithout, onPage } from './asked-right.js'
import type { BlobReference } from './content.js'
import type {
  LogApplicationSession,
  LogApplicationStatus,
  LogChange,
  LogContentGetOptions,
  LogContentPutOptions,
  LogEvents,
  LogReadEventsOptions,
  LogSimulation,
  LogAnswer,
  LogAsking,
  LogTrial,
  LogInvitation,
  LogMaterialized,
  LogOperationInspection,
  LogReadView,
  ReadViewOptions,
  ReadTopicSource,
  LogReadViewQuery,
  LogReadViewQueryResult,
  LogMomentView,
  LogRevision,
  LogPeerInfo,
  LogPresenceEntry,
  LogPresenceMember,
  LogSignal,
  LogSignalSendOptions,
  LogSubmission,
  RemovalOptions,
  Removed,
} from './log-application.js'
import type { LogSqlBranch, SqlStatement } from './log-sql-branch.js'
import type {
  LogBranch,
  LogBranchEntry,
  LogBranchExportCasOptions,
  LogBranchExportedCasNode,
  LogBranchOptions,
  LogBranchRebaseResult,
  LogBranchSubmitResult,
} from './log-branch.js'
import type { DomainLogGenesis, FactAttestation, LogHistoryExport, LogHistoryRequest, LogMomentTarget } from './log-session.js'
import type { DerivationEvidence, DomainReadEvidence } from './log-session-types.js'
import type { DerivationAttestation } from '@chronolog/materializer/derivation-table'
import type { LogRefusal } from './log-own-writes.js'
import type { SignersAnswer, WhoSigns } from './signer-steps.js'
import type { SignerChange } from '@chronolog/authority'
import type { DemandTarget, VerifyResult } from './log-demand.js'
import type { IdleHandle } from './idle-prefetch.js'
import type { TopicAffinityMode } from './log-topic-affinity.js'
import type { LogPreview, PreviewAttachment } from './log-previews.js'
import type { ContentProgress } from './log-content-progress.js'
import { costSnapshot, type SessionCostSnapshot, type SessionCosts } from './log-costs.js'
import type { JsonValue } from '@chronolog/protocol'
import type { SqlJoinResult, SqlJoinSources } from './sql-join.js'
import {
  approverPort,
  asksSomebody,
  LOG_OWNER_PROTOCOL,
  PLAIN,
  type ApprovedBy,
  type LogOwnerPort,
  type OwnerMessage,
  type PlainCalls,
  type Request,
  type SignersBy,
  type Snapshot,
  type WireLease,
  type WireOperation,
  type WireRights,
} from './log-owner-protocol.js'

/** A lease the owner holds for this client (`LogDemand`): the same calls, each a round trip. */
export interface RemoteDemandLease {
  readonly domain: string
  readonly topic: string | undefined
  readonly acting: boolean
  readonly released: boolean
  act(): Promise<void>
  observe(): Promise<void>
  release(): Promise<void>
}

/** A submitted write as a client sees it. */
export interface RemoteLogOperation {
  readonly id: string
  readonly operationId: string
  /** `tx.opId` of each command (`LogOperation.commandIds`). */
  readonly commandIds: readonly string[]
  readonly stored: true
  inspect(): Promise<LogOperationInspection>
  materialized(options?: { readonly signal?: AbortSignal }): Promise<LogMaterialized>
  finalized(options?: { readonly signal?: AbortSignal }): Promise<LogMaterialized>
}

/** A live branch served by the owner over a message port. */
export interface RemoteLogBranch extends Omit<LogBranch, 'topic' | 'content' | 'publish'> {
  topic<T = unknown>(name: string): Promise<T | undefined>
  readonly content: Pick<RemoteLogApplication['content'], 'put' | 'get' | 'has'>
  exportCas(roots: readonly string[], options?: LogBranchExportCasOptions): Promise<readonly LogBranchExportedCasNode[]>
  publish(options?: Parameters<LogBranch['publish']>[0]): Promise<readonly RemoteLogOperation[]>
}

/** The client of a served session: the session's application API. */
export interface RemoteLogApplication extends Omit<PlainCalls, 'results' | 'createInvite' | 'removeDevice' | 'removePerson'> {
  readonly logId: string
  readonly applicationId: string
  readonly publicKeyHex: string
  /** Aborts when the client closes. */
  readonly signal: AbortSignal
  readonly revision: LogRevision
  topic<T = unknown>(name: string): T | undefined
  /** The fact id of `topic`'s last accepted write (`LogApplicationSession.topicLastOpId`). */
  topicLastOpId(topic: string): string | null
  query<T = unknown>(topic: string, input?: unknown): Promise<T>
  /** `LogApplicationSession.results`. */
  results<T = unknown>(topic: string, options?: { readonly limit?: number }): Promise<readonly WriteResult<T>[]>
  readView(options?: ReadViewOptions): Promise<LogReadView>
  /** `LogApplicationSession.readViewAt`, served by the owner. */
  readViewAt(target: LogMomentTarget): Promise<LogMomentView>
  onChange(listener: (change: LogChange) => void): () => void
  submit(submission: LogAsking): Promise<RemoteLogOperation | LogAnswer>
  submit(submission: LogSubmission): Promise<RemoteLogOperation>
  write(topic: string, command: string, input: unknown, options?: Pick<LogSubmission, 'operationId' | 'once' | 'authorTimeMs' | 'target' | 'refs' | 'shown'>): Promise<RemoteLogOperation>
  sqlJoin<T = Record<string, unknown>>(sources: SqlJoinSources, sql: string, params?: readonly JsonValue[]): Promise<SqlJoinResult<T>>
  /** `LogApplicationSession.draft`. Where the owner refuses it, `ended` says so. */
  draft(draft: LogDraftOptions): LogDraft<RemoteLogOperation>
  readonly drafts: LogDraftsApi
  readonly operations: {
    get(operationId: string): Promise<RemoteLogOperation | null>
    retry(operationId: string): Promise<RemoteLogOperation | null>
    subscribe(params: { readonly operationId: string; readonly signal?: AbortSignal }): AsyncIterable<LogOperationInspection>
  }
  /**
   * `LogApplicationSession.can`, at once, from what the owner told this client: of its own device everywhere, of others on the whole page. Of others at one
   * topic, of a place where nothing is, and of an account that the log hasn't met, it knows nothing and throws `RIGHTS_NOT_HERE`: `rights` asks the owner. It hears of a right that ran
   * out with the next change of the log's authority or topics.
   */
  can(word: string, asking?: AskingRight): boolean
  isMember(who?: string): boolean
  /** The log's signed facts with the statements that settled them, for `verifyLogHistory` (`LogApplicationSession.exportHistory`). */
  exportHistory(request: LogHistoryRequest): Promise<LogHistoryExport>
  /** What a submission would do, without making it (`LogApplicationSession.simulate`). */
  simulate(submission: Parameters<LogApplicationSession['simulate']>[0]): Promise<LogTrial>
  /** Who signs for the log (`LogApplicationSession.whoSigns`), and who began it: an approval window has a key for each (`ApprovalWindow.key`). */
  whoSigns(): Promise<WhoSigns & { readonly creator: PrincipalId }>
  deviceNumbers(options?: { readonly signal?: AbortSignal }): ReturnType<LogApplicationSession['deviceNumbers']>
  /** `LogApplicationSession.confirmDevice`, with the passkey that `approved` stands for. */
  confirmDevice(principalHex?: string, how?: ApprovedBy & { readonly lost?: readonly string[] }): ReturnType<LogApplicationSession['confirmDevice']>
  /** `LogApplicationSession.changeSigners` with the session's device, `approved`, or both: the device first. */
  changeSigners(changes: readonly SignerChange[], how?: SignersBy & { readonly insteadOf?: StepName }): Promise<SignersAnswer>
  answerSigners(ask: string, how?: SignersBy & { readonly no?: boolean }): Promise<SignersAnswer>
  createInvite(params?: Omit<Parameters<LogApplicationSession['createInvite']>[0] & object, 'signal'>): Promise<LogInvitation>
  /** Take a device off the page, or a person with all they have there. No key goes through the port: `approved` brings one that asks. */
  removeDevice(principalHex: string, options?: Omit<RemovalOptions, 'proofs'>): Promise<Removed>
  removePerson(person: Parameters<LogApplicationSession['removePerson']>[0], options?: Omit<RemovalOptions, 'proofs'>): Promise<Removed>
  /** A SQL branch the owner holds (`LogApplicationSession.forkSql`); `exec` keeps `root` and `statements` current. */
  forkSql(topic: string): Promise<LogSqlBranch<RemoteLogOperation>>
  /** A live branch the owner holds (`LogApplicationSession.branch`): local ephemeral, local persisted, or shared child log. */
  branch(options?: Omit<LogBranchOptions, 'onRebase'>): Promise<RemoteLogBranch>
  /** Join a shared branch started by another peer (`LogApplicationSession.joinBranch`). */
  joinBranch(genesis: DomainLogGenesis): Promise<RemoteLogBranch>
  readonly content: {
    put(bytes: Uint8Array, options?: LogContentPutOptions): Promise<BlobReference>
    get(target: BlobReference | string, options?: LogContentGetOptions): Promise<Uint8Array | null>
    has(target: BlobReference | string): Promise<boolean>
    pin(target: BlobReference | string): Promise<void>
    unpin(target: BlobReference | string): Promise<void>
    isPinned(target: BlobReference | string): Promise<boolean>
  }
  /** Live signals through the owner's session (see `LogApplicationSession.signals`). */
  readonly signals: {
    readonly available: boolean
    /** `peers` when the owner's session runs the peer mesh. */
    readonly delivery: 'relay' | 'peers'
    send(topic: string, payload: unknown, options?: LogSignalSendOptions): Promise<{ readonly seq: number }>
    subscribe(options?: { readonly topics?: readonly string[]; readonly signal?: AbortSignal; readonly mode?: string }): AsyncIterable<LogSignal>
    /** Join a topic's group through the owner's session; returns the leave. */
    join(topic: string): Promise<() => void>
  }
  /** Per-topic interest groups through the owner's session (`LogApplicationSession.interests`). */
  readonly interests: {
    join(topic: string): Promise<() => void>
    active(): Promise<readonly string[]>
    mode(): Promise<TopicAffinityMode>
    setMode(mode: TopicAffinityMode): Promise<void>
    setAlways(topics: readonly string[]): Promise<void>
  }
  /** The owner's presence (`LogApplicationSession.presence`), kept current here. */
  readonly presence: {
    set(state: unknown): Promise<void>
    /** This device's state as last set on the owner. */
    readonly state: unknown
    list(): readonly LogPresenceEntry[]
    online(): readonly LogPresenceEntry[]
    get(device: string): LogPresenceEntry | undefined
    /** Each session's presence (`list` merges them per device). */
    members(): readonly LogPresenceMember[]
    onChange(listener: (entries: readonly LogPresenceEntry[]) => void): () => void
  }
  /** The owner's peer links (`LogApplicationSession.peers`), kept current here. */
  readonly peers: {
    readonly enabled: boolean
    list(): readonly LogPeerInfo[]
    onChange(listener: (peers: readonly LogPeerInfo[]) => void): () => void
  }
  /** The owner's application-defined methods and pushed messages (`LogOwnerExtensions`). */
  readonly extensions: {
    call<T = unknown>(name: string, args?: readonly unknown[]): Promise<T>
    subscribe(listener: (message: unknown) => void): () => void
  }
  /** How a fact's result, or the answers behind a topic, domain or the log, were obtained (`LogApplicationSession.attestation`). */
  attestation(target: { readonly factId: string }): Promise<FactAttestation | null>
  attestation(target?: string | { readonly topic?: string; readonly domain?: string }): Promise<DerivationAttestation>
  /** What the owner's session paid since it opened (`LogApplicationSession.costs`). */
  costs(): Promise<SessionCostSnapshot>
  /** Claims the owner's session found contradicted (`LogApplicationSession.derivationEvidence`). */
  derivationEvidence(): Promise<readonly DerivationEvidence[]>
  /** Previews writes carry (`LogApplicationSession.previews`); `read` only while one shows. */
  readonly previews: {
    list(topic: string, options?: { readonly author?: string }): Promise<readonly LogPreview[]>
    latest(topic: string, options?: { readonly author?: string }): Promise<LogPreview | null>
    read(preview: PreviewAttachment): Promise<Uint8Array | null>
  }
  /**
   * What the user needs now, held by the owner's session (`LogApplicationSession.demand`): leases
   * this client holds are released when it closes or detaches.
   */
  /** Fetch while the owner's session is idle (`LogApplicationSession.prefetch`); cancelled with the client. */
  prefetchWasiDescriptor(target: Parameters<LogApplicationSession['prefetchWasiDescriptor']>[0]): IdleHandle
  prefetch(target: readonly string[] | { readonly topic: string }, options?: { readonly priority?: 'idle' | 'explicit' | 'active' }): IdleHandle
  readonly demand: {
    observe(target: DemandTarget): Promise<RemoteDemandLease>
    act(target: DemandTarget): Promise<RemoteDemandLease>
    verify(target?: DemandTarget): Promise<VerifyResult>
    checkProof(target?: DemandTarget): Promise<{ readonly checked: number; readonly failed: number }>
  }
  readonly status: LogApplicationStatus
  onStatus(listener: (status: LogApplicationStatus) => void): () => void
  /** `LogApplicationSession.onRefusal`. */
  onRefusal(listener: (refusal: LogRefusal) => void): () => void
  /** The owner's cold content reads as they stream in (`LogApplication.onContentProgress`). */
  onContentProgress(listener: (progress: ContentProgress) => void): () => void
  /** The owner session's `network` (`LogNetworkApi`): `paused` follows `status.network`. */
  readonly network: { pause(): Promise<void>; resume(): Promise<void>; readonly paused: boolean }
  close(): void
}

/** Connect to a session served on `port`; resolves once the first snapshot arrived. */
/** Options without their AbortSignal (which a MessagePort cannot carry). */
function withoutSignal<T extends { readonly signal?: AbortSignal }>(options: T | undefined): Omit<T, 'signal'> | undefined {
  if (options === undefined) return undefined
  const { signal: _ignored, ...rest } = options
  return rest
}

/** Run `start`, rejecting with the signal's reason as soon as it aborts (the remote call is left to finish). */
function abortable<R>(signal: AbortSignal | undefined, start: () => Promise<R>): Promise<R> {
  if (signal === undefined) return start()
  if (signal.aborted) return Promise.reject(signal.reason)
  return new Promise<R>((resolve, reject) => {
    const abort = () => reject(signal.reason)
    signal.addEventListener('abort', abort, { once: true })
    start().then(resolve, reject).finally(() => signal.removeEventListener('abort', abort))
  })
}

export interface ConnectLogApplicationOptions { readonly timeoutMs?: number }

const CONNECT_LOG_APPLICATION_OPTIONS = optionKeys<ConnectLogApplicationOptions>()(['timeoutMs'])

export async function connectLogApplication(port: LogOwnerPort, options: ConnectLogApplicationOptions = {}): Promise<RemoteLogApplication> {
  assertKnownOptions(options, CONNECT_LOG_APPLICATION_OPTIONS, 'connectLogApplication')
  let nextId = 1
  const lifetime = new AbortController()
  const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>()
  let topics: Record<string, unknown> = {}
  let lastOps: Record<string, string | null> = {}
  let rights: WireRights | null = null
  let revision: LogRevision
  let status: LogApplicationStatus
  const changeListeners = new Set<(change: LogChange) => void>()
  const statusListeners = new Set<(status: LogApplicationStatus) => void>()
  const progressListeners = new Set<(progress: ContentProgress) => void>()
  const extensionListeners = new Set<(message: unknown) => void>()
  const subscriptions = new Map<number, (next: { readonly value: unknown } | { readonly error: Error }) => void>()
  const branchChangeListeners = new Map<number, (pending: readonly LogBranchEntry[]) => void>()
  let nextSubscription = 1
  let presenceEntries: readonly LogPresenceEntry[] = []
  let presenceMembers: readonly LogPresenceMember[] = []
  let presenceState: unknown = null
  let peerList: readonly LogPeerInfo[] = []
  let peersEnabled = false
  const presenceListeners = new Set<(entries: readonly LogPresenceEntry[]) => void>()
  const refusalListeners = new Set<(refusal: LogRefusal) => void>()
  const peerListeners = new Set<(peers: readonly LogPeerInfo[]) => void>()
  const each = <T>(listeners: Set<(v: T) => void>, value: T) => {
    for (const l of listeners) {
      try {
        l(value)
      } catch {
        // A listener's failure is its own
      }
    }
  }

  const onMessage = (event: MessageEvent) => {
    const m = event.data as OwnerMessage | null
    if (m === null || typeof m !== 'object') return
    const mismatch = otherBuild(m.protocol, LOG_OWNER_PROTOCOL)
    if (mismatch !== null) {
      // Nothing of what the other build says can be read, its answers to these calls included
      for (const call of pending.values()) call.reject(mismatch)
      pending.clear()
      return
    }
    if (m.protocol !== LOG_OWNER_PROTOCOL) return
    if ('event' in m) {
      if (m.event === 'change') {
        const hasTopicUpdates = Object.keys(m.topics).length > 0
        const hasLastOpUpdates = Object.keys(m.lastOps).length > 0
        let nextTopics = hasTopicUpdates ? { ...topics, ...m.topics } : topics
        let nextLastOps = hasLastOpUpdates ? { ...lastOps, ...m.lastOps } : lastOps
        for (const name of m.change.changedTopics) {
          // Gone, or changed and not on the owner's device: the old value no longer holds
          if (!Object.hasOwn(m.topics, name) && Object.hasOwn(nextTopics, name)) {
            if (nextTopics === topics) nextTopics = { ...topics }
            delete nextTopics[name]
          }
          if (!Object.hasOwn(m.lastOps, name) && Object.hasOwn(nextLastOps, name)) {
            if (nextLastOps === lastOps) nextLastOps = { ...lastOps }
            delete nextLastOps[name]
          }
        }
        topics = nextTopics
        lastOps = nextLastOps
        if (m.rights !== undefined) rights = m.rights
        revision = m.change.revision
        each(changeListeners, m.change)
      } else if (m.event === 'refusal') {
        each(refusalListeners, m.refusal)
      } else if (m.event === 'extension') {
        each(extensionListeners, m.message)
      } else if (m.event === 'next') {
        subscriptions.get(m.subscription)?.(m)
      } else if (m.event === 'broke') {
        subscriptions.get(m.subscription)?.({ error: Object.assign(new Error(m.message), { code: m.code }) })
      } else if (m.event === 'presence') {
        presenceEntries = m.entries
        presenceMembers = m.members
        if ('state' in m) presenceState = m.state ?? null
        each(presenceListeners, presenceEntries)
      } else if (m.event === 'peers') {
        peersEnabled = m.enabled
        peerList = m.peers
        each(peerListeners, peerList)
      } else if (m.event === 'contentProgress') {
        each(progressListeners, m.progress)
      } else if (m.event === 'branchChange') {
        branchChangeListeners.get(m.branchId)?.(m.pending)
      } else {
        // Membership changes (a join, a removal) arrive with the status that follows them
        if (m.rights !== undefined) rights = m.rights
        status = m.status
        each(statusListeners, status)
      }
      return
    }
    const p = pending.get(m.id)
    if (p === undefined) return
    pending.delete(m.id)
    if (m.ok) p.resolve(m.value)
    else p.reject(Object.assign(new Error(m.message), { code: m.code }, errorDetails(m.details)))
  }
  port.addEventListener('message', onMessage)
  port.start?.()

  const callWithTransfer = <T>(method: string, transfer: Transferable[], ...args: unknown[]): Promise<T> => {
    if (lifetime.signal.aborted) return Promise.reject(Object.assign(new Error('LOG_OWNER_CLOSED'), { code: 'LOG_OWNER_CLOSED' }))
    const id = nextId++
    return new Promise<T>((resolve, reject) => {
      pending.set(id, { resolve: resolve as (v: unknown) => void, reject })
      const send = (sent: { readonly args: readonly unknown[]; readonly ports: MessagePort[] }): void => {
        port.postMessage({ protocol: LOG_OWNER_PROTOCOL, id, method, args: sent.args } satisfies Request, [...sent.ports, ...transfer])
      }
      const failed = (error: unknown): void => { pending.delete(id); reject(error) }
      try {
        if (args.some(asksSomebody)) approverPort().then(({ sendApprover }) => send(sendApprover(args))).catch(failed)
        else send({ args, ports: [] })
      } catch (error) { failed(error) }
    })
  }
  const call = <T>(method: string, ...args: unknown[]): Promise<T> => callWithTransfer<T>(method, [], ...args)
  /** Ends the attachment on both sides: the owner releases what this client holds there. No answer comes. */
  const leave = (): void => {
    lifetime.abort(new Error('LOG_OWNER_CLOSED'))
    port.removeEventListener('message', onMessage)
    try { port.postMessage({ protocol: LOG_OWNER_PROTOCOL, id: nextId++, method: 'detach', args: [] } satisfies Request) } catch { /* the owner is gone */ }
    for (const p of pending.values()) p.reject(Object.assign(new Error('LOG_OWNER_CLOSED'), { code: 'LOG_OWNER_CLOSED' }))
    pending.clear()
  }

  /** What the owner gives one after the other for `method`, until `signal`. */
  async function* eachNext<T>(signal: AbortSignal | undefined, method: string, ...args: unknown[]): AsyncGenerator<T> {
    const id = nextSubscription++, queue: ({ readonly value: unknown } | { readonly error: Error })[] = []
    let wake: (() => void) | null = null
    const end = () => wake?.()
    subscriptions.set(id, next => { queue.push(next); end() })
    signal?.addEventListener('abort', end, { once: true })
    lifetime.signal.addEventListener('abort', end, { once: true })
    try {
      await call(method, id, ...args)
      for (;;) {
        for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
          if ('error' in next) throw next.error
          yield next.value as T
        }
        if (signal?.aborted === true || lifetime.signal.aborted) return
        await new Promise<void>(resolve => { wake = resolve })
        wake = null
      }
    } finally {
      subscriptions.delete(id)
      signal?.removeEventListener('abort', end)
      lifetime.signal.removeEventListener('abort', end)
      if (!lifetime.signal.aborted) await call('unsubscribe', id).catch(() => {})
    }
  }

  /**
   * A submit or simulate with an AbortSignal: an abort asks the owner to abort it, and the call
   * still answers as the owner ends it, so an abort that came too late (the write is stored) is no
   * failure.
   */
  let nextAbort = 1
  const abortableCall = <T>(method: string, payload: { readonly signal?: AbortSignal }, ...before: unknown[]): Promise<T> => {
    const { signal, ...rest } = payload
    if (signal === undefined) return call<T>(method, ...before, rest)
    if (signal.aborted) return Promise.reject(signal.reason)
    const token = nextAbort++
    const onAbort = () => { void call('call.abort', token).catch(() => undefined) }
    signal.addEventListener('abort', onAbort, { once: true })
    return call<T>(method, ...before, rest, token)
      .catch((error: unknown) => { throw signal.aborted ? signal.reason : error })
      .finally(() => signal.removeEventListener('abort', onAbort))
  }

  const timeoutMs = options.timeoutMs ?? 30_000
  let timer: ReturnType<typeof setTimeout> | undefined
  const first = await Promise.race([
    call<Snapshot>('snapshot'),
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error('LOG_OWNER_UNREACHABLE'), { code: 'LOG_OWNER_UNREACHABLE' })), timeoutMs)
    }),
  ]).catch((error: unknown) => {
    leave()
    throw error
  }).finally(() => clearTimeout(timer))
  topics = { ...first.topics }
  lastOps = { ...first.lastOps }
  rights = first.rights
  revision = first.revision
  status = first.status
  // Presence and links arrive atomically in the initial snapshot (1 RTT, covered by timeoutMs)
  presenceEntries = first.presence.entries
  presenceMembers = first.presence.members
  presenceState = first.presence.state ?? null
  peersEnabled = first.peers.enabled
  peerList = first.peers.peers

  const remotePrefetch = (method: string, ...args: unknown[]): IdleHandle => {
    const id = call<number>(method, ...args)
    const report = (error: unknown): void => {
      if (lifetime.signal.aborted) return
      status = { ...status, lastPrefetchError: String(error instanceof Error ? error.message : error).slice(0, 2048) }
      each(statusListeners, status)
      console.warn('Owner prefetch failed', error)
    }
    void id.catch(report)
    let cancelled = false
    return { cancel() {
      if (cancelled) return
      cancelled = true
      void id.then(n => call('prefetch.cancel', n).catch(report), () => undefined)
    } }
  }
  async function submit(submission: LogAsking): Promise<RemoteLogOperation | LogAnswer>
  async function submit(submission: LogSubmission): Promise<RemoteLogOperation>
  async function submit(submission: LogSubmission | LogAsking): Promise<RemoteLogOperation | LogAnswer> {
    try {
      const made = await abortableCall<WireOperation | LogAnswer>('submit', submission)
      return 'stored' in made ? made : operation(made)!
    } catch (error) { throw operationError(error, submission.operationId, 'submit') }
  }
  const operation = (w: WireOperation | null): RemoteLogOperation | null =>
    w === null
      ? null
      : {
          id: w.id,
          operationId: w.operationId,
          commandIds: w.commandIds,
          stored: true,
          inspect: () => call<LogOperationInspection>('operation.inspect', w.operationId).catch(error => { throw operationError(error, w.operationId, 'inspect') }),
          materialized: options => abortableCall<LogMaterialized>('operation.materialized', options ?? {}, w.operationId).catch(error => { throw operationError(error, w.operationId, 'materialized') }),
          finalized: options => abortableCall<LogMaterialized>('operation.finalized', options ?? {}, w.operationId).catch(error => { throw operationError(error, w.operationId, 'finalized') }),
        }
  /** `without`: what holds where nobody has read the log's authority, as the owner's session and its views say it. */
  const mayIn = (known: WireRights | null, without: boolean, word: string, asking: AskingRight | undefined): boolean => {
    const asked = askedRight(asking, first.publicKeyHex)
    return known === null ? mayWithout(without, word) : mayByWire(known, first.publicKeyHex, word, asked)
  }
  const onChange = (listener: (change: LogChange) => void) => {
    changeListeners.add(listener)
    return () => {
      changeListeners.delete(listener)
    }
  }
  const query = <T>(topic: string, input: unknown = null) => call<T>('query', topic, input)
  // Each sends its arguments as they are. An error loses on the way what it says besides its message, which `why` goes by
  const sent = (arg: unknown): unknown => (arg instanceof Error ? { code: (arg as { readonly code?: unknown }).code, message: arg.message, ...errorDetails(arg) } : arg)
  const plain = Object.fromEntries(Object.keys(PLAIN).map(method => [method, (...args: unknown[]) => call(method, ...args.map(sent))])) as unknown as Omit<PlainCalls, 'results'> & Pick<RemoteLogApplication, 'results'>

  type OpenedRemoteBranch = Pick<LogBranch, 'domain' | 'shared' | 'persisted' | 'persistId' | 'genesis' | 'logId' | 'pending'> & { id: number }
  const wrapRemoteBranch = (opened: OpenedRemoteBranch): RemoteLogBranch => {
    let pendingEntries = opened.pending
    let last: { readonly id: number; readonly states: Readonly<Record<string, unknown>> } | null = null
    let closed = false
    const listeners = new Set<() => void>()
    branchChangeListeners.set(opened.id, nextPending => {
      if (closed) return
      pendingEntries = nextPending
      for (const l of listeners) {
        try { l() } catch (error) { console.warn('Branch listener failed', error) }
      }
    })
    const live = <T>(method: string, ...args: unknown[]) =>
      closed ? Promise.reject(new SessionError('LOG_BRANCH_CLOSED')) : call<T>(method, opened.id, ...args)
    const submit: LogBranch['submit'] = async submission => {
      if (closed) throw new SessionError('LOG_BRANCH_CLOSED')
      // With a signal, an abort asks the owner to abort it, as the session's submit does.
      const after = await abortableCall<{ result: LogBranchSubmitResult; pending: readonly LogBranchEntry[] }>('branch.submit', submission, opened.id)
      pendingEntries = after.pending
      return after.result
    }
    let closing: Promise<void> | undefined
    let destroying = false
    const release = (method: 'branch.close' | 'branch.destroy') => {
      if (closing) {
        if (!destroying && method === 'branch.destroy' && opened.persisted) return Promise.reject(new SessionError('LOG_BRANCH_CLOSED'))
        return closing
      }
      destroying = method === 'branch.destroy'
      closed = true
      listeners.clear()
      branchChangeListeners.delete(opened.id)
      closing = call<void>(method, opened.id)
      return closing
    }
    return {
      domain: opened.domain,
      shared: opened.shared,
      persisted: opened.persisted,
      ...(opened.persistId !== undefined ? { persistId: opened.persistId } : {}),
      ...(opened.genesis !== undefined ? { genesis: opened.genesis } : {}),
      ...(opened.logId !== undefined ? { logId: opened.logId } : {}),
      get pending() {
        return pendingEntries
      },
      submit,
      write: branchWrite(submit),
      ...(!opened.shared && {
        openPreview: async () => {
          const id = await live<number>('branch.preview.open')
          return {
            submit: (submission: Parameters<LogBranch['submit']>[0]) =>
              abortableCall<LogBranchSubmitResult>('branch.preview.submit', submission, id),
            close: async () => { await call('branch.preview.close', id) },
          }
        },
      }),
      ...(opened.shared && { admit: (...who: [principalHex: string, role?: string]) => live<void>('branch.admit', ...who) }),
      query: <T>(topic: string, input: unknown = null) => live<T>('branch.query', topic, input),
      topic: <T>(name: string) => live<T | undefined>('branch.topic', name),
      readView: async () => {
        if (closed) throw new SessionError('LOG_BRANCH_CLOSED')
        return openView(undefined, { id: opened.id, last, now: made => { last = made } })
      },
      content: {
        put: (bytes, putOptions) => live('branch.content.put', bytes, putOptions),
        get: (target, getOptions) => live('branch.content.get', target, getOptions),
        has: target => live('branch.content.has', target),
      },
      simulate: submission => closed
        ? Promise.reject(new SessionError('LOG_BRANCH_CLOSED'))
        : abortableCall<LogSimulation>('branch.simulate', submission, opened.id),
      onChange: listener => {
        listeners.add(listener)
        return () => { listeners.delete(listener) }
      },
      rebase: async () => {
        const after = await live<{ result: LogBranchRebaseResult; pending: readonly LogBranchEntry[] }>('branch.rebase')
        pendingEntries = after.pending
        return after.result
      },
      rollback: async toIndex => {
        const after = await live<{ pending: readonly LogBranchEntry[] }>('branch.rollback', toIndex)
        pendingEntries = after.pending
      },
      reset: async () => {
        const after = await live<{ pending: readonly LogBranchEntry[] }>('branch.reset')
        pendingEntries = after.pending
      },
      exportCas: (roots, exportOptions) => live<readonly LogBranchExportedCasNode[]>('branch.exportCas', roots, exportOptions ?? {}),
      publish: async publishOptions => {
        const after = await live<{ ops: readonly WireOperation[]; pending: readonly LogBranchEntry[] }>('branch.publish', publishOptions ?? {})
        pendingEntries = after.pending
        return after.ops.map(o => operation(o)!)
      },
      close: () => release('branch.close'),
      destroy: () => release('branch.destroy'),
    }
  }

  type HeldView = { readonly id: number; readonly states: Readonly<Record<string, unknown>> }
  const openView = async (target?: LogMomentTarget, of?: { readonly id: number; readonly last: HeldView | null; now(made: HeldView): void }, options?: ReadViewOptions): Promise<LogReadView | LogMomentView> => {
    const mirror = topics
    const opened = await call<{
      readonly reuse: boolean
      /** Its states are the changes since the view that this client named. */
      readonly since: boolean
      /** Topics that changed and aren't on the owner's device: what that view had of them no longer holds. */
      readonly absent: readonly string[]
      readonly id: number
      readonly applicationId: string
      readonly sources: Readonly<Record<string, ReadTopicSource>>
      readonly evidence: Readonly<Record<string, DomainReadEvidence>>
      /** The names, but the root, that begin a domain. */
      readonly begin: readonly string[]
      readonly revision: LogRevision
      readonly stateRoot: string
      readonly authorityRoot: string | null
      readonly bindingsRoot: string
      readonly topics: readonly string[]
      readonly states: Readonly<Record<string, unknown>>
      readonly rights: WireRights | null
      readonly at?: LogMomentView['at']
      readonly cost?: LogMomentView['cost']
    }>('readView.open', target, revision.stateRoot, of === undefined ? undefined : { branch: of.id, since: of.last?.id ?? null }, options)
    let released = false
    const carried = (last: Readonly<Record<string, unknown>> = {}) => Object.fromEntries(Object.entries(last).filter(([name]) => !opened.absent.includes(name)))
    const states = opened.reuse ? mirror : opened.since ? { ...carried(of?.last?.states), ...opened.states } : opened.states
    of?.now({ id: opened.id, states })
    const capturedTopics = Object.freeze([...opened.topics])
    return {
      applicationId: opened.applicationId,
      revision: opened.revision,
      stateRoot: opened.stateRoot,
      authorityRoot: opened.authorityRoot,
      bindingsRoot: opened.bindingsRoot,
      topics: capturedTopics,
      topic: <T>(name: string) => {
        if (released) throw new Error('READ_VIEW_RELEASED')
        if (!Object.hasOwn(opened.sources, name)) return undefined
        if (!Object.hasOwn(states, name)) throw Error('TOPIC_NOT_RESIDENT:' + name)
        const value = states[name]
        return (value === undefined ? undefined : structuredClone(value)) as T | undefined
      },
      query: <T>(topic: string, input: unknown = null) =>
        released
          ? Promise.reject(new Error('READ_VIEW_RELEASED'))
          : call<T>('readView.query', opened.id, topic, input),
      queryMany: (requests: readonly LogReadViewQuery[]) =>
        released
          ? Promise.reject(new Error('READ_VIEW_RELEASED'))
          : call<readonly LogReadViewQueryResult[]>('readView.queryMany', opened.id, requests),
      sqlJoin: <T = Record<string, unknown>>(sources: SqlJoinSources, sql: string, params: readonly JsonValue[] = []) =>
        released
          ? Promise.reject(new Error('READ_VIEW_RELEASED'))
          : call<SqlJoinResult<T>>('readView.sqlJoin', opened.id, sources, sql, params),
      topicLastOpId: (topic: string) => {
        if (released) throw new Error('READ_VIEW_RELEASED')
        if (!Object.hasOwn(opened.sources, topic)) throw unknownTopic(topic)
        return opened.sources[topic]!.lastOpId
      },
      topicSource: (topic: string) => {
        if (released) throw new Error('READ_VIEW_RELEASED')
        return Object.hasOwn(opened.sources, topic) ? opened.sources[topic]! : null
      },
      readEvents: (readOptions?: LogReadEventsOptions) =>
        released
          ? Promise.reject(new Error('READ_VIEW_RELEASED'))
          : call<LogEvents>('readView.readEvents', opened.id, readOptions ?? {}),
      evidenceForDomain: (name = ROOT_TOPIC) => {
        if (released) throw new Error('READ_VIEW_RELEASED')
        const domain = domainLookup(new Set(opened.begin))(name)
        return Object.hasOwn(opened.evidence, domain) ? opened.evidence[domain] : undefined
      },
      can: (word: string, asking?: AskingRight) => {
        if (released) throw new Error('READ_VIEW_RELEASED')
        return mayIn(opened.rights, true, word, asking)
      },
      needOf: (topic: string, command: string) =>
        released
          ? Promise.reject(new Error('READ_VIEW_RELEASED'))
          : call<string | null>('readView.needOf', opened.id, topic, command),
      release: () => {
        if (released) return
        released = true
        void call('readView.release', opened.id).catch(() => {})
      },
      ...(opened.at !== undefined ? { at: opened.at, cost: opened.cost! } : {}),
    }
  }

  const remoteLease = (w: WireLease): RemoteDemandLease => {
    let acting = w.acting, released = false
    return {
      domain: w.domain,
      topic: w.topic ?? undefined,
      get acting() { return acting && !released },
      get released() { return released },
      act: async () => {
        if (released) throw Object.assign(new Error('DEMAND_LEASE_RELEASED'), { code: 'DEMAND_LEASE_RELEASED' })
        acting = true
        await call('lease.act', w.id)
      },
      observe: async () => { acting = false; await call('lease.observe', w.id) },
      release: async () => {
        if (released) return
        released = true
        await call('lease.release', w.id)
      },
    }
  }
  const client: RemoteLogApplication = {
    ...plain,
    logId: first.logId,
    applicationId: first.logId,
    publicKeyHex: first.publicKeyHex,
    signal: lifetime.signal,
    get revision() {
      return revision
    },
    topic: <T>(name: string) => {
      if (!Object.hasOwn(lastOps, name)) return undefined
      if (!Object.hasOwn(topics, name)) throw Error('TOPIC_NOT_RESIDENT:' + name)
      return structuredClone(topics[name]) as T
    },
    topicLastOpId: (name: string) => {
      if (!Object.hasOwn(lastOps, name)) throw unknownTopic(name)
      return lastOps[name] ?? null
    },
    query,
    readView: options => openView(undefined, undefined, options),
    readViewAt: target => openView(target) as Promise<LogMomentView>,
    onChange,
    submit,
    write: async (topic, command, input, writeOptions) =>
      submit({
        updates: [{ topic, command, input }],
        ...(writeOptions?.operationId !== undefined ? { operationId: writeOptions.operationId } : {}),
        ...(writeOptions?.once !== undefined ? { once: writeOptions.once } : {}),
        ...(writeOptions?.authorTimeMs !== undefined ? { authorTimeMs: writeOptions.authorTimeMs } : {}),
        ...(writeOptions?.target !== undefined ? { target: writeOptions.target } : {}),
        ...(writeOptions?.refs !== undefined ? { refs: writeOptions.refs } : {}),
        ...(writeOptions?.shown !== undefined ? { shown: writeOptions.shown } : {}),
      }),
    sqlJoin: async <T = Record<string, unknown>>(sources: SqlJoinSources, sql: string, params: readonly JsonValue[] = []): Promise<SqlJoinResult<T>> => {
      const view = await openView()
      try {
        return await view.sqlJoin<T>(sources, sql, params)
      } finally {
        view.release()
      }
    },
    draft: ({ operationId = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), ...text }) => {
      const ended = call<WireOperation | null>('draft.open', { ...text, operationId }).then(operation).catch((error: unknown) => { throw operationError(error, operationId, 'submit') })
      ended.catch(() => undefined)
      return {
        operationId,
        ended,
        amend: next => call('draft.amend', operationId, next),
        end: async () => {
          await call('draft.end', operationId)
          const made = await ended
          if (made === null) throw new SessionError('DRAFT_DROPPED')
          return made
        },
        drop: () => { call('draft.drop', operationId).catch(() => undefined) },
      }
    },
    drafts: {
      list: () => call('drafts.list'),
      query: (topic, input = null) => call('drafts.query', topic, input),
      topic: name => call('drafts.topic', name),
      onChange: listener => {
        const stop = new AbortController()
        void (async () => { for await (const _ of eachNext(stop.signal, 'drafts.watch')) listener() })().catch(() => undefined)
        return () => { stop.abort() }
      },
    },
    operations: {
      get: async operationId => operation(await call('operation.get', operationId)),
      retry: async operationId => operation(await call('operation.retry', operationId)),
      subscribe: params => ({
        async *[Symbol.asyncIterator]() {
          let last = ''
          for (;;) {
            if (lifetime.signal.aborted || params.signal?.aborted === true) return
            const got = await client.operations.get(params.operationId)
            if (got !== null) {
              const inspection = await got.inspect()
              const key = JSON.stringify([inspection.materialized?.outcome, inspection.finalized])
              if (key !== last) {
                last = key
                yield inspection
              }
              if (inspection.finalized) return
            }
            await new Promise<void>(resolve => {
              const done = () => {
                stop()
                params.signal?.removeEventListener('abort', done)
                lifetime.signal.removeEventListener('abort', done)
                resolve()
              }
              const stop = onChange(done)
              params.signal?.addEventListener('abort', done, { once: true })
              lifetime.signal.addEventListener('abort', done, { once: true })
              // An abort during the read above has already fired: never wait for it
              if (lifetime.signal.aborted || params.signal?.aborted === true) done()
            })
          }
        },
      }),
    },
    can: (word, asking) => mayIn(rights, false, word, asking),
    isMember: whoever => {
      const { who } = askedRight(whoever === undefined ? {} : { who: whoever }, first.publicKeyHex)
      return rights !== null && isInWith(onPage(rights, who) ?? [])
    },
    exportHistory: request => call('exportHistory', request),
    simulate: submission => abortableCall<LogTrial>('simulate', submission),
    whoSigns: () => call('whoSigns'),
    deviceNumbers: ({ signal } = {}) => eachNext<{ readonly by: PrincipalId; readonly number: string }>(signal, 'deviceNumbers'),
    confirmDevice: (principalHex, how) => call('confirmDevice', principalHex, how),
    changeSigners: (changes, how) => call('changeSigners', changes, ...(how === undefined ? [] : [how])),
    answerSigners: (ask, how) => call('answerSigners', ask, ...(how === undefined ? [] : [how])),
    async forkSql(topic) {
      const opened = await call<{ id: number; topic: string; baseRoot: string | null; baseLastOpId: string | null; root: string | null }>('sqlBranch.open', topic)
      let root = opened.root
      let statements: readonly SqlStatement[] = []
      let closed = false
      // Calls go in order over the port, so the branch's statements run in the order given
      const live = <T>(method: string, ...args: unknown[]) =>
        closed ? Promise.reject(Object.assign(new Error('SQL_BRANCH_CLOSED'), { code: 'SQL_BRANCH_CLOSED' })) : call<T>(method, opened.id, ...args)
      return {
        topic: opened.topic,
        baseRoot: opened.baseRoot,
        baseLastOpId: opened.baseLastOpId,
        get root() {
          return root
        },
        get statements() {
          return statements.slice()
        },
        exec: async (text, params = []) => {
          const after = await live<{ root: string | null; statements: readonly SqlStatement[] }>('sqlBranch.exec', text, params)
          root = after.root
          statements = after.statements
        },
        query: (text, params = []) => live('sqlBranch.query', text, params),
        diff: () => live('sqlBranch.diff'),
        toProposal: proposalOptions => live('sqlBranch.toProposal', proposalOptions ?? {}),
        merge: async mergeOptions => operation(await live('sqlBranch.merge', mergeOptions ?? {}))!,
        close() {
          if (closed) return
          closed = true
          void call('sqlBranch.close', opened.id).catch(() => {})
        },
      }
    },
    async branch(branchOptions) {
      return wrapRemoteBranch(await call<OpenedRemoteBranch>('branch.open', branchOptions ?? {}))
    },
    async joinBranch(genesis) {
      return wrapRemoteBranch(await call<OpenedRemoteBranch>('branch.join', genesis))
    },
    content: {
      // An AbortSignal cannot cross the port: it is honored here, and the call goes without it.
      // Clone-and-transfer keeps the caller's input buffer non-detached while avoiding structured-cloning
      // an oversized backing buffer when `bytes` is a subarray view.
      put: (bytes, putOptions) => abortable(putOptions?.signal, () => {
        if (bytes instanceof Uint8Array && bytes.byteLength > 0) {
          const copy = bytes.slice()
          return callWithTransfer('content.put', [copy.buffer], copy, withoutSignal(putOptions))
        }
        return call('content.put', bytes, withoutSignal(putOptions))
      }),
      get: (target, getOptions) => abortable(getOptions?.signal, () => call('content.get', target, withoutSignal(getOptions))),
      has: target => call('content.has', target),
      pin: target => call('content.pin', target),
      unpin: target => call('content.unpin', target),
      isPinned: target => call('content.isPinned', target),
    },
    presence: {
      set: async state => {
        await call('presence.set', state)
        presenceState = state ?? null
      },
      get state() { return presenceState },
      list: () => presenceEntries,
      online: () => presenceEntries.filter(e => e.online),
      get: device => presenceEntries.find(e => e.device === device),
      members: () => presenceMembers,
      onChange(listener) {
        presenceListeners.add(listener)
        return () => { presenceListeners.delete(listener) }
      },
    },
    peers: {
      get enabled() { return peersEnabled },
      list: () => peerList,
      onChange(listener) {
        peerListeners.add(listener)
        return () => { peerListeners.delete(listener) }
      },
    },
    signals: {
      available: true,
      get delivery() { return peersEnabled ? 'peers' : 'relay' },
      join: async topic => {
        await call('signals.join', topic)
        let left = false
        return () => {
          if (left) return
          left = true
          void call('signals.leave', topic).catch(() => {})
        }
      },
      send: (topic, payload, sendOptions) => {
        sendOptions?.signal?.throwIfAborted()
        const { signal: _ignored, ...rest } = sendOptions ?? {}
        return call('signals.send', topic, payload, rest)
      },
      subscribe: ({ topics: heard, signal } = {}) => ({ [Symbol.asyncIterator]: () => eachNext<LogSignal>(signal, 'signals.subscribe', heard) }),
    },
    extensions: {
      call: (name, args = []) => call(`ext:${name}`, ...args),
      subscribe(listener) {
        extensionListeners.add(listener)
        return () => {
          extensionListeners.delete(listener)
        }
      },
    },
    get status() {
      return status
    },
    onRefusal(listener) {
      refusalListeners.add(listener)
      return () => { refusalListeners.delete(listener) }
    },
    onStatus(listener) {
      statusListeners.add(listener)
      return () => {
        statusListeners.delete(listener)
      }
    },
    onContentProgress(listener) {
      // The owner sends progress while this client has a listener
      if (progressListeners.size === 0) void call('contentProgress.watch', true).catch(() => {})
      progressListeners.add(listener)
      return () => {
        if (!progressListeners.delete(listener) || progressListeners.size > 0) return
        void call('contentProgress.watch', false).catch(() => {})
      }
    },
    attestation: ((target?: string | { readonly topic?: string; readonly domain?: string; readonly factId?: string }) =>
      call('attestation', target)) as RemoteLogApplication['attestation'],
    costs: async () => costSnapshot(await call<SessionCosts>('costs')),
    derivationEvidence: () => call('derivationEvidence'),
    previews: {
      list: (topic, previewOptions) => call('previews.list', topic, previewOptions),
      latest: async (topic, previewOptions) => (await call<readonly LogPreview[]>('previews.list', topic, previewOptions)).at(-1) ?? null,
      read: preview => call('previews.read', preview),
    },
    prefetch: (target, prefetchOptions) => remotePrefetch('prefetch', target, prefetchOptions),
    prefetchWasiDescriptor: target => remotePrefetch('prefetch.wasi', target),
    demand: {
      observe: async target => remoteLease(await call<WireLease>('demand.observe', target)),
      act: async target => remoteLease(await call<WireLease>('demand.act', target)),
      verify: target => call('demand.verify', target),
      checkProof: target => call('demand.checkProof', target),
    },
    interests: {
      join: async topic => {
        await call('interests.join', topic)
        let left = false
        return () => {
          if (left) return
          left = true
          void call('interests.leave', topic).catch(() => {})
        }
      },
      active: () => call<readonly string[]>('interests.active'),
      mode: () => call<TopicAffinityMode>('interests.mode'),
      setMode: async mode => { await call('interests.setMode', mode) },
      setAlways: async topics => { await call('interests.setAlways', topics) },
    },
    network: {
      pause: () => call('network.pause'),
      resume: () => call('network.resume'),
      get paused() { return status.network === 'paused' },
    },
    close() {
      if (lifetime.signal.aborted) return
      leave()
      status = { ...status, phase: 'closed' }
      each(statusListeners, status)
    },
  }
  return client
}

