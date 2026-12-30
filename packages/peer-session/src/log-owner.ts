/**
 * Serve a `LogApplicationSession` over a message port, and the client that uses it from another
 * realm (a browser tab talking to its Worker, a host process talking to a child). The owner side
 * holds the session; the client keeps a copy of every topic state, the members' grants, the
 * revision and the status, updated by events, so reads stay synchronous and writes are one round
 * trip. The client offers the session's own application API (reads, read views, writes,
 * operations by id, members, invitations, content).
 */
import type { WriteResult } from '@chronolog/kernel'
import { branchWrite } from './branch-write.js'
import type { LogDraft, LogDraftOptions, LogDraftsApi, LogDraftText } from './log-drafts.js'
import { errorDetails, operationError, SessionError } from './operation-error.js'
import { otherBuild, portProtocol } from './port-protocol.js'
import { assertKnownOptions, bytesToHex, domainLookup, optionKeys, ROOT_TOPIC, setOwn, type PrincipalId, type StepName } from '@chronolog/canonical'
import { grantsHeld } from './grants-held.js'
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
  LogPlaceView,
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
  LogOperation,
  LogSubmission,
  RemovalOptions,
  Removed,
} from './log-application.js'
import type { LogSqlBranch, LogSqlMergeGuard, SqlStatement } from './log-sql-branch.js'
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
import type { Approver } from './log-approver.js'
import type { LogRefusal } from './log-own-writes.js'
import type { OwnersKey, SignersAnswer, WhoSigns } from './signer-steps.js'
import type { SignerChange } from '@chronolog/authority'
import type { DemandLease, DemandTarget, VerifyResult } from './log-demand.js'
import type { IdleHandle } from './idle-prefetch.js'
import type { TopicAffinityMode } from './log-topic-affinity.js'
import type { LogPreview, PreviewAttachment } from './log-previews.js'
import type { ContentProgress } from './log-content-progress.js'
import { costSnapshot, plainCosts, type SessionCostSnapshot, type SessionCosts } from './log-costs.js'
import type { JsonValue } from '@chronolog/protocol'
import type { SqlJoinResult, SqlJoinSources } from './sql-join.js'

/** The part of a `MessagePort` (or Worker, or worker scope) the protocol needs. */
export interface LogOwnerPort {
  postMessage(message: unknown, transfer?: Transferable[]): void
  addEventListener(type: 'message', listener: (event: MessageEvent) => void): void
  removeEventListener(type: 'message', listener: (event: MessageEvent) => void): void
  start?(): void
}

interface ApprovedBy { readonly approved?: Approver }
/** With what somebody changes who signs. `device: false`: `approved` alone, for a device that signs nothing there. */
interface SignersBy extends ApprovedBy { readonly device?: boolean }
const signersOf = (session: LogApplicationSession, { approved, device = true }: SignersBy): readonly OwnersKey[] => [...device ? [session.identity] : [], ...approved === undefined ? [] : [approved]]

export const LOG_OWNER_PROTOCOL = portProtocol('chronolog/log-owner')

interface Request {
  readonly protocol: typeof LOG_OWNER_PROTOCOL
  readonly id: number
  readonly method: string
  readonly args: readonly unknown[]
}

interface Snapshot {
  readonly logId: string
  readonly publicKeyHex: string
  readonly topics: Readonly<Record<string, unknown>>
  /** Each topic's last accepted write (`topicLastOpId`), null while none. */
  readonly lastOps: Readonly<Record<string, string | null>>
  readonly grants: Readonly<Record<string, readonly string[]>>
  readonly revision: LogRevision
  readonly status: LogApplicationStatus
}

/** An operation as it crosses the port: enough to rebuild its handle on the client. */
interface WireOperation {
  readonly id: string
  readonly operationId: string
  readonly commandIds: readonly string[]
}

type OwnerMessage =
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly id: number; readonly ok: true; readonly value: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly id: number; readonly ok: false; readonly code: string; readonly message: string; readonly details?: ReturnType<typeof errorDetails> }
  | {
      readonly protocol: typeof LOG_OWNER_PROTOCOL
      readonly event: 'change'
      readonly change: LogChange
      readonly topics: Readonly<Record<string, unknown>>
      readonly lastOps: Readonly<Record<string, string | null>>
      readonly topicRoots?: Readonly<Record<string, string | null>>
      readonly grants?: Readonly<Record<string, readonly string[]>>
    }
  | {
      readonly protocol: typeof LOG_OWNER_PROTOCOL
      readonly event: 'status'
      readonly status: LogApplicationStatus
      readonly grants?: Readonly<Record<string, readonly string[]>>
    }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'extension'; readonly message: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'refusal'; readonly refusal: LogRefusal }
  /** The next of what a client reads as it comes (`signals.subscribe`, `deviceNumbers`), or why no more does. */
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'next'; readonly subscription: number; readonly value: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'broke'; readonly subscription: number; readonly code: string; readonly message: string }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'presence'; readonly entries: readonly LogPresenceEntry[]; readonly members: readonly LogPresenceMember[]; readonly state?: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'peers'; readonly enabled: boolean; readonly peers: readonly LogPeerInfo[] }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'contentProgress'; readonly progress: ContentProgress }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'branchChange'; readonly branchId: number; readonly pending: readonly LogBranchEntry[] }

/**
 * Methods an application adds to its owner (called as `extensions.call(name, args)`), with the
 * access each needs (default `admin`), and a source of messages pushed to every client.
 */
export interface LogOwnerExtensions {
  readonly methods: Readonly<Record<string, (...args: never[]) => unknown>>
  readonly access?: Readonly<Record<string, LogOwnerAccess>>
  subscribe?(emit: (message: unknown) => void): () => void
}

/** Which methods an attachment may call: reads only, or reads and writes, or everything. */
export type LogOwnerAccess = 'read' | 'write' | 'admin'

/** Whether a call's argument brings an approver, who is asked through a port of their own. */
const asksSomebody = (arg: unknown): boolean => typeof ((arg as { readonly approved?: unknown } | null | undefined)?.approved ?? undefined) === 'object'
const approverPort = () => import(/*! @chronolog-lazy */ './approver-port.js')

/** What a client calls of the session as it is, and what it needs for that. Whoever gives the session a method for clients too writes it here, and nowhere else. */
const PLAIN = {
  queryFinal: 'read', results: 'read', keepPastCheckpoints: 'read', refusals: 'read', givenUp: 'read', leftOut: 'read', ordererToFollow: 'read',
  members: 'read', circles: 'read', openSealed: 'read', invites: 'read', releases: 'read', history: 'read', routes: 'read', approval: 'read',
  approvalObject: 'read', signersWaiting: 'read', takenOver: 'read', branchPolicies: 'read', sync: 'read', listPersistedBranches: 'read', warmCompute: 'read', setFirstQueries: 'read',
  acknowledgeRefusal: 'write', acknowledgeGivenUp: 'write', followOrderer: 'write', sealFor: 'write', join: 'write', setDisplayName: 'write', setOnline: 'write',
  startCircle: 'admin', changeCircle: 'admin', shareCircleHistory: 'admin', createInvite: 'admin', revokeInvite: 'admin', admitMember: 'admin', removeDevice: 'admin', removePerson: 'admin',
  bindTopic: 'admin', rebindTopic: 'admin', publishRelease: 'admin', unpublishRelease: 'admin', setRoute: 'admin', setApproval: 'admin', compareDevice: 'admin', deviceDiffers: 'admin',
  takeBack: 'admin', setBranchPolicy: 'admin',
} as const satisfies { readonly [K in keyof LogApplicationSession]?: LogOwnerAccess }
/** The same calls, answered through the port. */
type Remote<S> = { readonly [K in keyof S]: S[K] extends (...args: infer A) => infer R ? (...args: A) => Promise<Awaited<R>> : never }
type PlainCalls = Remote<Pick<LogApplicationSession, keyof typeof PLAIN>>

const READ_METHODS = new Set(['whoSigns', 'snapshot', 'query', 'readView.open', 'readView.query', 'readView.queryMany', 'readView.sqlJoin', 'readView.readEvents', 'readView.release',
  'operation.get', 'operation.inspect', 'operation.materialized', 'operation.finalized',
  'content.get', 'content.has', 'content.isPinned', 'signals.send', 'signals.subscribe', 'deviceNumbers', 'unsubscribe',
  'signals.join', 'signals.leave', 'interests.join', 'interests.leave', 'interests.active', 'interests.mode', 'interests.setMode', 'interests.setAlways', 'presence.set', 'presence.state', 'presence.list', 'presence.members', 'peers.list',
  'exportHistory', 'simulate', 'call.abort', 'drafts.list', 'drafts.query', 'drafts.topic', 'drafts.watch',
  'sqlBranch.open', 'sqlBranch.exec', 'sqlBranch.query', 'sqlBranch.diff', 'sqlBranch.toProposal', 'sqlBranch.close',
  'branch.open', 'branch.submit', 'branch.query', 'branch.topic', 'branch.content.put', 'branch.content.get', 'branch.content.has', 'branch.simulate', 'branch.rebase', 'branch.rollback', 'branch.reset', 'branch.exportCas', 'branch.close', 'branch.destroy',
  'branch.preview.open', 'branch.preview.submit', 'branch.preview.close',
  // Trust and demand: what a result rests on, and what the user needs now (docs/LAZY_REPLICAS.md)
  'attestation', 'costs', 'derivationEvidence', 'previews.list', 'previews.read', 'contentProgress.watch',
  'demand.observe', 'demand.act', 'demand.verify', 'demand.checkProof', 'lease.act', 'lease.observe', 'lease.release',
  'prefetch', 'prefetch.cancel', 'prefetch.wasi',
])
/** What 'write' may call beyond that. Two plain lists: a bundler leaves them out of a page, which only calls. */
const WRITE_METHODS = new Set(['submit', 'draft.open', 'draft.amend', 'draft.end', 'draft.drop', 'operation.retry', 'content.put', 'content.pin', 'content.unpin', 'network.pause', 'network.resume', 'sqlBranch.merge', 'branch.join', 'branch.publish'])

function lastOpsOf(session: LogApplicationSession, names: readonly string[]): Record<string, string | null> {
  const out: Record<string, string | null> = {}
  for (const t of names) {
    if (session.session.getEngine(t).hasTopic(t)) setOwn(out, t, session.session.topicLastOp(t))
  }
  return out
}

const EMPTY_GRANTS: Readonly<Record<string, readonly string[]>> = Object.freeze({})

function grantsOf(session: LogApplicationSession): Record<string, readonly string[]> {
  return { ...(session.session.authority?.grants(Number.MAX_SAFE_INTEGER) ?? EMPTY_GRANTS) }
}

const TRANSFER_REPLY = Symbol('chronolog.logOwner.transferReply')

interface TransferReply {
  readonly [TRANSFER_REPLY]: true
  readonly value: unknown
  readonly transfer: Transferable[]
}

const isTransferReply = (value: unknown): value is TransferReply =>
  value !== null && typeof value === 'object' && TRANSFER_REPLY in value

/** True iff `bytes` exclusively spans its entire non-empty `ArrayBuffer` (not a subarray or `SharedArrayBuffer`). */
function isStandaloneBuffer(bytes: Uint8Array): bytes is Uint8Array<ArrayBuffer> {
  return bytes.buffer instanceof ArrayBuffer
    && bytes.byteOffset === 0
    && bytes.byteLength === bytes.buffer.byteLength
    && bytes.byteLength > 0
}

/**
 * Prepare a newly-allocated, sender-unshared `Uint8Array` for zero-copy `MessagePort` transfer.
 * Subarray views (e.g. range slices or private envelopes) and already-seen buffers are compacted
 * via `.slice()` so `postMessage` never detaches an outer/shared buffer or duplicates a transfer entry.
 */
function ownForTransfer(bytes: Uint8Array, transfer: Transferable[], seen: Set<ArrayBuffer>): Uint8Array {
  if (bytes.byteLength === 0) return bytes
  const owned: Uint8Array<ArrayBuffer> = isStandaloneBuffer(bytes) && !seen.has(bytes.buffer)
    ? bytes
    : bytes.slice()
  seen.add(owned.buffer)
  transfer.push(owned.buffer)
  return owned
}

const withTransfer = (value: unknown, transfer: Transferable[]): TransferReply => ({
  [TRANSFER_REPLY]: true,
  value,
  transfer,
})

/** One content's bytes as the reply, moved to the caller. */
function handOver(bytes: Uint8Array | null): TransferReply | null {
  if (bytes === null) return null
  const transfer: Transferable[] = []
  return withTransfer(ownForTransfer(bytes, transfer, new Set()), transfer)
}

const codeOf = (err: unknown): string => {
  const code = (err as { code?: unknown } | null)?.code
  return typeof code === 'string' ? code : 'LOG_OWNER_ERROR'
}

/** A page can say that somebody agreed to a write, but not know it: it names an approver, who signs it, or the app beside this session asks them. */
function unapproved<T extends object>(submission: T): T {
  if (typeof ((submission as { readonly approved?: unknown }).approved ?? {}) !== 'object') throw new SessionError('APPROVAL_NOT_FROM_A_CLIENT')
  return submission
}

/** Each time a draft changes, or once for several times that nobody waited for. */
async function* changesOf(drafts: LogDraftsApi, signal: AbortSignal): AsyncGenerator<true> {
  let changed = false, wake = () => {}
  const note = () => { changed = true; wake() }, stop = drafts.onChange(note)
  signal.addEventListener('abort', note, { once: true })
  try {
    while (!signal.aborted) {
      if (changed) { changed = false; yield true } else await new Promise<void>(resolve => { wake = resolve })
    }
  } finally { stop() }
}

/** Serve `session` on `port` until the returned function runs (or the session closes). */
export function serveLogApplication(
  session: LogApplicationSession,
  port: LogOwnerPort,
  options: { readonly access?: LogOwnerAccess; readonly extensions?: LogOwnerExtensions } = {},
): () => void {
  const access = options.access ?? 'admin'
  const rank = { read: 0, write: 1, admin: 2 } as const
  const extensions = options.extensions
  const allowed = (method: string) => {
    if (method.startsWith('ext:')) return rank[access] >= rank[extensions?.access?.[method.slice(4)] ?? 'admin']
    const plain = Object.hasOwn(PLAIN, method) ? PLAIN[method as keyof typeof PLAIN] : undefined
    return rank[access] >= rank[plain ?? (READ_METHODS.has(method) ? 'read' : WRITE_METHODS.has(method) ? 'write' : 'admin')]
  }
  const post = (m: OwnerMessage) => {
    try {
      port.postMessage(m)
    } catch {
      // The other side is gone
    }
  }
  const wire = (op: WireOperation | null): WireOperation | null => (op === null ? null : { id: op.id, operationId: op.operationId, commandIds: op.commandIds })
  const subscriptions = new Map<number, { readonly stop: AbortController; readonly done: Promise<void> }>()
  /** Sends the client what `source` gives, one after the other, until it says `unsubscribe`. */
  const sendEach = (subscription: number, source: (signal: AbortSignal) => AsyncIterable<unknown>): void => {
    if (!Number.isSafeInteger(subscription) || subscriptions.has(subscription)) throw Object.assign(new Error('LOG_SUBSCRIPTION_INVALID'), { code: 'LOG_SUBSCRIPTION_INVALID' })
    const stop = new AbortController()
    const done = (async () => {
      try {
        for await (const value of source(stop.signal)) post({ protocol: LOG_OWNER_PROTOCOL, event: 'next', subscription, value })
      } catch (error) {
        post({ protocol: LOG_OWNER_PROTOCOL, event: 'broke', subscription, code: codeOf(error), message: error instanceof Error ? error.message : String(error) })
      } finally { subscriptions.delete(subscription) }
    })()
    subscriptions.set(subscription, { stop, done })
  }
  /** The drafts this attachment opened. One whose tab goes away ends like any that nobody changes. */
  const drafts = new Map<string, LogDraft<LogOperation>>()
  /** Those among them that nobody else can finish: they go with the attachment. */
  const unfinished = new Set<LogDraft<LogOperation>>()
  /** Topics this attachment joined (released when it detaches). */
  const joins = new Map<string, number>()
  /** Topic affinity leases this attachment joined (released when it detaches). */
  const interestJoins = new Map<string, number>()
  // postMessage copies these immutable values once across the port.
  /** Put the state that `read` gives of the topic `name` in the client's mirror. False: it isn't on this device yet, so the client goes without, as with a topic that isn't mirrored. */
  const mirror = (into: Record<string, unknown>, name: string, read: () => unknown): boolean => {
    try { setOwn(into, name, read() ?? null); return true } catch (error) {
      if (!(error instanceof Error) || error.message !== `TOPIC_NOT_RESIDENT:${name}`) throw error
      return false
    }
  }
  const topicValues = (names: readonly string[]) => {
    const values: Record<string, unknown> = {}
    for (const name of names) if (session.session.mirrorsTopic(name)) mirror(values, name, () => session.session.getEngine(name).getTopicState(name))
    return values
  }
  const openViews = new Map<number, LogPlaceView & Partial<Pick<LogReadView, 'readEvents' | 'evidenceForDomain'>>>()
  /** By branch, the last view of it that this client has, with the root of each topic there: the next one brings the others. */
  const shownOf = new Map<number, { readonly view: number; readonly roots: ReadonlyMap<string, string | null> }>()
  let nextViewId = 1
  const branches = new Map<number, LogSqlBranch<LogOperation>>()
  let nextBranchId = 1
  const branch = (id: number) => {
    const found = branches.get(id)
    if (found === undefined) throw Object.assign(new Error('SQL_BRANCH_CLOSED'), { code: 'SQL_BRANCH_CLOSED' })
    return found
  }
  const logBranches = new Map<number, LogBranch>()
  const previews = new Map<number, { owner: number; handle: Pick<LogBranch, 'submit' | 'close'> }>()
  const logBranchUnsubs = new Map<number, () => void>()
  let nextLogBranchId = 1
  const logBranch = (id: number) => {
    const found = logBranches.get(id)
    if (found === undefined) throw new SessionError('LOG_BRANCH_CLOSED')
    return found
  }
  const releaseBranch = async (id: number, action: 'close' | 'destroy') => {
    const branch = logBranch(id)
    logBranchUnsubs.get(id)?.()
    logBranchUnsubs.delete(id)
    logBranches.delete(id)
    shownOf.delete(id)
    const closing: Promise<void>[] = []
    for (const [key, preview] of previews) {
      if (preview.owner !== id) continue
      previews.delete(key)
      closing.push(preview.handle.close())
    }
    await Promise.all([...closing, branch[action]()])
    return true
  }
  const registerLogBranch = (opened: LogBranch) => {
    const id = nextLogBranchId++
    logBranches.set(id, opened)
    const unsub = opened.onChange(() => {
      if (logBranches.has(id)) {
        post({ protocol: LOG_OWNER_PROTOCOL, event: 'branchChange', branchId: id, pending: opened.pending })
      }
    })
    logBranchUnsubs.set(id, unsub)
    return {
      id,
      domain: opened.domain,
      shared: opened.shared,
      persisted: opened.persisted,
      ...(opened.persistId !== undefined ? { persistId: opened.persistId } : {}),
      ...(opened.genesis !== undefined ? { genesis: opened.genesis } : {}),
      ...(opened.logId !== undefined ? { logId: opened.logId } : {}),
      pending: opened.pending,
    }
  }
  /** Leases this attachment holds (released when it detaches). */
  const leases = new Map<number, DemandLease>()
  // Idle prefetches a client asked for: cancelled when it closes or detaches
  const prefetches = new Map<number, IdleHandle>()
  const registerPrefetch = (handle: IdleHandle): number => {
    const id = nextPrefetchId++
    prefetches.set(id, handle)
    handle.onRelease?.(() => { prefetches.delete(id) })
    return id
  }
  let nextPrefetchId = 1
  let stopProgress: (() => void) | undefined
  let nextLeaseId = 1
  const lease = (id: number) => {
    const found = leases.get(id)
    if (found === undefined) throw Object.assign(new Error('DEMAND_LEASE_RELEASED'), { code: 'DEMAND_LEASE_RELEASED' })
    return found
  }
  const holdLease = (held: DemandLease): WireLease => {
    const id = nextLeaseId++
    leases.set(id, held)
    return { id, domain: held.domain, topic: held.topic ?? null, acting: held.acting }
  }
  const op = async (operationId: string) => {
    const found = await session.operations.get(operationId)
    if (found === null) throw Object.assign(new Error('LOG_OPERATION_UNKNOWN'), { code: 'LOG_OPERATION_UNKNOWN' })
    return found
  }
  /** This client's calls that it may abort, by its token. */
  const aborts = new Map<number, AbortController>()
  const withAbort = async <T>(token: unknown, run: (signal: { readonly signal?: AbortSignal }) => Promise<T>): Promise<T> => {
    if (typeof token !== 'number') return run({})
    const controller = new AbortController()
    aborts.set(token, controller)
    try { return await run({ signal: controller.signal }) } finally { aborts.delete(token) }
  }
  /** Last authority grants table reference sent to this client; unchanged tables are omitted on events. */
  let lastSentGrants: Readonly<Record<string, readonly string[]>> | undefined
  const currentGrants = (): Readonly<Record<string, readonly string[]>> =>
    session.session.authority?.grants(Number.MAX_SAFE_INTEGER) ?? EMPTY_GRANTS
  const grantsIfChanged = (): Record<string, readonly string[]> | undefined => {
    const current = currentGrants()
    if (current === lastSentGrants) return undefined
    lastSentGrants = current
    return { ...current }
  }
  const plain = Object.fromEntries((Object.keys(PLAIN) as (keyof typeof PLAIN)[]).map(method => [method, (...args: never[]) => Reflect.apply(session[method], session, args) as unknown]))
  const methods: Record<string, (...args: never[]) => unknown> = {
    ...plain,
    snapshot: (): Snapshot => {
      const names = session.session.topicNames()
      const topics = topicValues(names)
      const current = currentGrants()
      lastSentGrants = current
      return {
      logId: session.logId,
      publicKeyHex: session.publicKeyHex,
      topics,
      lastOps: lastOpsOf(session, names),
      grants: { ...current },
      revision: session.revision,
      status: session.status,
      }
    },
    query: (topic: string, input: unknown) => session.query(topic, input),
    // A past moment (`readViewAt`) when `target` names one, or a branch, of which the client has the view `since`
    'readView.open': async (target?: LogMomentTarget, mirrorRoot?: string, of?: { readonly branch: number; readonly since: number | null }, options?: ReadViewOptions) => {
      const view: LogPlaceView & Partial<Pick<LogReadView, 'evidenceForDomain'> & Pick<LogMomentView, 'at' | 'cost' | 'grants'>> =
        of !== undefined ? await logBranch(of.branch).readView() : target === undefined ? await session.readView(options) : await session.readViewAt(target)
      const id = nextViewId++
      openViews.set(id, view)
      const states: Record<string, unknown> = {}
      const sources: Record<string, ReadTopicSource> = {}
      const evidence: Record<string, DomainReadEvidence> = {}
      // Reuse only the exact immutable cut requested. Historical and racing
      // reads still receive their own state, independent of later events.
      const reuse = of === undefined && target === undefined && mirrorRoot === view.stateRoot
      const before = of === undefined ? undefined : shownOf.get(of.branch), held = before !== undefined && before.view === of?.since ? before.roots : undefined
      const roots = new Map<string, string | null>(), absent: string[] = []
      for (const t of view.topics) {
        const source = view.topicSource(t), root = source?.stateRoot ?? null
        if (!reuse && session.session.mirrorsTopic(t) && (root === null || held?.get(t) !== root) && !mirror(states, t, () => view.topic(t))) absent.push(t)
        else roots.set(t, root)
        if (source !== null) setOwn(sources, t, source)
      }
      if (of !== undefined && logBranches.has(of.branch)) shownOf.set(of.branch, { view: id, roots })
      for (const { domain } of session.session.domains) {
        const e = view.evidenceForDomain?.(domain)
        if (e !== undefined) evidence[domain] = e
      }
      return {
        applicationId: view.applicationId,
        sources,
        evidence,
        begin: session.session.domains.flatMap(({ domain }) => domain === ROOT_TOPIC ? [] : [domain]),
        id,
        revision: view.revision,
        stateRoot: view.stateRoot,
        authorityRoot: view.authorityRoot,
        bindingsRoot: view.bindingsRoot,
        topics: view.topics,
        states,
        reuse,
        since: held !== undefined,
        absent,
        // A past view's capability checks answer as of its moment
        grants: view.grants ?? grantsOf(session),
        ...(view.at !== undefined ? { at: view.at, cost: view.cost } : {}),
      }
    },
    'readView.query': async (viewId: number, topic: string, input: unknown) => {
      const view = openViews.get(viewId)
      if (view === undefined) throw Object.assign(new Error('READ_VIEW_RELEASED'), { code: 'READ_VIEW_RELEASED' })
      return view.query(topic, input)
    },
    'readView.queryMany': async (viewId: number, requests: readonly LogReadViewQuery[]) => {
      const view = openViews.get(viewId)
      if (view === undefined) throw Object.assign(new Error('READ_VIEW_RELEASED'), { code: 'READ_VIEW_RELEASED' })
      return view.queryMany(requests)
    },
    'readView.sqlJoin': async (viewId: number, sources: SqlJoinSources, sql: string, params: readonly JsonValue[] = []) => {
      const view = openViews.get(viewId)
      if (view === undefined) throw Object.assign(new Error('READ_VIEW_RELEASED'), { code: 'READ_VIEW_RELEASED' })
      return view.sqlJoin(sources, sql, params)
    },
    'readView.readEvents': async (viewId: number, readOptions?: LogReadEventsOptions) => {
      const view = openViews.get(viewId)
      if (view === undefined) throw Object.assign(new Error('READ_VIEW_RELEASED'), { code: 'READ_VIEW_RELEASED' })
      return view.readEvents!(readOptions)
    },
    'readView.release': (viewId: number) => {
      const view = openViews.get(viewId)
      if (view !== undefined) {
        view.release()
        openViews.delete(viewId)
      }
      return true
    },
    'sqlBranch.open': async (topic: string) => {
      const opened = await session.forkSql(topic)
      const id = nextBranchId++
      branches.set(id, opened)
      return { id, topic: opened.topic, baseRoot: opened.baseRoot, baseLastOpId: opened.baseLastOpId, root: opened.root }
    },
    'sqlBranch.exec': async (id: number, text: string, params?: readonly JsonValue[]) => {
      const b = branch(id)
      await b.exec(text, params)
      return { root: b.root, statements: b.statements }
    },
    'sqlBranch.query': (id: number, text: string, params?: readonly JsonValue[]) => branch(id).query(text, params),
    'sqlBranch.diff': (id: number) => branch(id).diff(),
    'sqlBranch.toProposal': (id: number, proposalOptions?: { readonly withRowGuards?: boolean }) => branch(id).toProposal(proposalOptions),
    'sqlBranch.merge': async (id: number, mergeOptions?: { readonly guard?: LogSqlMergeGuard; readonly operationId?: string }) => wire(await branch(id).merge(mergeOptions)),
    'sqlBranch.close': (id: number) => {
      branches.get(id)?.close()
      branches.delete(id)
      return true
    },
    'branch.open': async (branchOptions?: Omit<LogBranchOptions, 'onRebase'>) => {
      if (branchOptions?.shared === true && access === 'read') {
        throw Object.assign(new Error('LOG_OWNER_METHOD_REFUSED'), { code: 'LOG_OWNER_METHOD_REFUSED' })
      }
      return registerLogBranch(await session.branch(branchOptions ?? {}))
    },
    'branch.join': async (genesis: DomainLogGenesis) => registerLogBranch(await session.joinBranch(genesis)),
    'branch.submit': (id: number, submission: Parameters<LogBranch['submit']>[0], token?: number) => withAbort(token, async signal => {
      const b = logBranch(id)
      const result = await b.submit({ ...unapproved(submission), ...signal })
      return { result, pending: b.pending }
    }),
    'branch.query': (id: number, topic: string, input: unknown) => logBranch(id).query(topic, input),
    'branch.topic': (id: number, topic: string) => logBranch(id).topic(topic),
    'branch.content.put': (id: number, bytes: Uint8Array, putOptions?: LogContentPutOptions) => logBranch(id).content.put(bytes, putOptions),
    'branch.content.get': async (id: number, target: BlobReference | string, getOptions?: LogContentGetOptions) => handOver(await logBranch(id).content.get(target, getOptions)),
    'branch.content.has': (id: number, target: BlobReference | string) => logBranch(id).content.has(target),
    'branch.simulate': (id: number, submission: Parameters<LogBranch['simulate']>[0], token?: number) =>
      withAbort(token, signal => logBranch(id).simulate({ ...unapproved(submission), ...signal })),
    'branch.preview.open': async (owner: number) => {
      const branch = logBranch(owner)
      if (!branch.openPreview) throw new SessionError('BRANCH_PREVIEW_UNSUPPORTED')
      const handle = await branch.openPreview()
      if (!logBranches.has(owner)) {
        await handle.close()
        throw new SessionError('LOG_BRANCH_CLOSED')
      }
      const id = nextLogBranchId++
      previews.set(id, { owner, handle })
      return id
    },
    'branch.preview.submit': (id: number, submission: Parameters<LogBranch['submit']>[0], token?: number) =>
      withAbort(token, signal => {
        const preview = previews.get(id)
        if (!preview) throw new SessionError('BRANCH_PREVIEW_CLOSED')
        return preview.handle.submit({ ...unapproved(submission), ...signal })
      }),
    'branch.preview.close': async (id: number) => {
      const preview = previews.get(id)
      previews.delete(id)
      await preview?.handle.close()
      return true
    },
    'branch.rebase': async (id: number) => {
      const b = logBranch(id)
      const result = await b.rebase()
      return { result, pending: b.pending }
    },
    'branch.rollback': async (id: number, toIndex: number) => {
      const b = logBranch(id)
      await b.rollback(toIndex)
      return { pending: b.pending }
    },
    'branch.reset': async (id: number) => {
      const b = logBranch(id)
      await b.reset()
      return { pending: b.pending }
    },
    'branch.exportCas': async (id: number, roots: readonly string[], exportOptions?: LogBranchExportCasOptions) => {
      const b = logBranch(id)
      if (typeof b.exportCas !== 'function') throw new SessionError('BRANCH_EXPORT_UNSUPPORTED')
      const nodes = await b.exportCas(roots, exportOptions)
      const transfer: Transferable[] = []
      const seen = new Set<ArrayBuffer>()
      const out = nodes.map(node => ({
        hash: node.hash,
        bytes: ownForTransfer(node.bytes, transfer, seen),
        partition: node.partition,
      }))
      return withTransfer(out, transfer)
    },
    'branch.publish': async (id: number, publishOptions?: Parameters<LogBranch['publish']>[0]) => {
      const b = logBranch(id)
      const ops = await b.publish(publishOptions)
      return { ops: ops.map(o => wire(o)!), pending: b.pending }
    },
    'branch.close': (id: number) => releaseBranch(id, 'close'),
    'branch.destroy': (id: number) => releaseBranch(id, 'destroy'),
    submit: (submission: LogSubmission | LogAsking, token?: number) => withAbort(token, async signal => {
      const made: LogOperation | LogAnswer = await session.submit({ ...unapproved(submission), ...signal })
      return made.stored ? wire(made) : made
    }),
    // Answers when it has ended. What is done with it meanwhile names it
    'draft.open': async (text: LogDraftOptions & { readonly operationId: string }) => {
      if (drafts.has(text.operationId)) throw new SessionError('DRAFT_OPEN')
      const draft = session.draft(text)
      drafts.set(draft.operationId, draft)
      if (text.untilEnd === true) unfinished.add(draft)
      try { return wire(await draft.ended) } finally { drafts.delete(draft.operationId); unfinished.delete(draft) }
    },
    'draft.amend': (operationId: string, text: LogDraftText) => drafts.get(operationId)?.amend(text) ?? false,
    'draft.end': (operationId: string) => { drafts.get(operationId)?.end().catch(() => undefined) },
    'draft.drop': (operationId: string) => { drafts.get(operationId)?.drop() },
    'drafts.list': () => session.drafts.list(),
    'drafts.query': (topic: string, input: unknown) => session.drafts.query(topic, input),
    'drafts.topic': (name: string) => session.drafts.topic(name),
    'drafts.watch': (subscription: number) => sendEach(subscription, signal => changesOf(session.drafts, signal)),
    'operation.get': async (operationId: string) => wire(await session.operations.get(operationId)),
    'operation.retry': async (operationId: string) => wire(await session.operations.retry(operationId)),
    'operation.inspect': async (operationId: string): Promise<LogOperationInspection> => (await op(operationId)).inspect(),
    'operation.materialized': (operationId: string, _options?: unknown, token?: number) =>
      withAbort(token, async options => (await op(operationId)).materialized(options)),
    'operation.finalized': (operationId: string, _options?: unknown, token?: number) =>
      withAbort(token, async options => (await op(operationId)).finalized(options)),
    'network.pause': () => session.network.pause(),
    'network.resume': () => session.network.resume(),
    'content.put': (bytes: Uint8Array, putOptions?: LogContentPutOptions) => session.content.put(bytes, putOptions),
    'content.get': async (target: BlobReference | string, getOptions?: LogContentGetOptions) => {
      return handOver(await session.content.get(target, getOptions))
    },
    'content.has': (target: BlobReference | string) => session.content.has(target),
    'content.pin': (target: BlobReference | string) => session.content.pin(target),
    'content.unpin': (target: BlobReference | string) => session.content.unpin(target),
    'content.isPinned': (target: BlobReference | string) => session.content.isPinned(target),
    'signals.send': async (topic: string, payload: unknown, sendOptions?: LogSignalSendOptions) => {
      const { signal: _ignored, ...rest } = sendOptions ?? {}
      return session.signals.send(topic, payload, rest)
    },
    'signals.subscribe': (subscription: number, topics?: readonly string[]) =>
      sendEach(subscription, signal => session.signals.subscribe({ ...(topics !== undefined ? { topics } : {}), signal })),
    deviceNumbers: (subscription: number) => sendEach(subscription, signal => session.deviceNumbers({ signal })),
    exportHistory: async (request: LogHistoryRequest) => {
      const exported = await session.exportHistory(request)
      const transfer: Transferable[] = []
      const seen = new Set<ArrayBuffer>()
      // Facts and keys may alias buffers held in RAM by `session.entries` / `session.keyOf`;
      // protect them from ever being transferred/detached.
      for (const fact of exported.facts) {
        if (fact.entry.buffer instanceof ArrayBuffer) seen.add(fact.entry.buffer)
        if (fact.contents !== undefined && fact.contents.buffer instanceof ArrayBuffer) seen.add(fact.contents.buffer)
      }
      const runs = exported.runs.map(run => ({
        ...run,
        entries: run.entries.map(item => item.entry === undefined
          ? item
          : { ...item, entry: ownForTransfer(item.entry, transfer, seen) }),
      }))
      const votes = exported.votes === undefined
        ? undefined
        : exported.votes.map(vote => ownForTransfer(vote, transfer, seen))
      const value: LogHistoryExport = {
        ...exported,
        runs,
        ...(votes !== undefined ? { votes } : {}),
      }
      return withTransfer(value, transfer)
    },
    simulate: (submission: Parameters<LogApplicationSession['simulate']>[0], token?: number) =>
      withAbort(token, signal => session.simulate({ ...submission, ...signal })),
    // A client's AbortSignal for a submit or simulate it made with `token` (a port cannot carry one).
    'call.abort': (token: number) => {
      aborts.get(token)?.abort(new DOMException('The operation was aborted.', 'AbortError'))
      return true
    },
    whoSigns: () => ({ ...session.whoSigns(), creator: session.genesis.creator }),
    confirmDevice: (principalHex?: string, { approved, lost }: ApprovedBy & { readonly lost?: readonly string[] } = {}) =>
      session.confirmDevice(principalHex, { ...(approved === undefined ? {} : { with: approved }), ...(lost === undefined ? {} : { lost }) }),
    changeSigners: (changes: readonly SignerChange[], how: SignersBy & { readonly insteadOf?: StepName } = {}) =>
      session.changeSigners(changes, { with: signersOf(session, how), ...(how.insteadOf === undefined ? {} : { insteadOf: how.insteadOf }) }),
    answerSigners: (ask: string, how: SignersBy & { readonly no?: boolean } = {}) => session.answerSigners(ask, { with: signersOf(session, how), ...(how.no === undefined ? {} : { no: how.no }) }),
    unsubscribe: async (subscription: number) => {
      const sub = subscriptions.get(subscription)
      if (sub !== undefined) { sub.stop.abort(); await sub.done }
      return true
    },
    'signals.join': (topic: string) => {
      session.signals.join(topic)
      joins.set(topic, (joins.get(topic) ?? 0) + 1)
      return true
    },
    'signals.leave': (topic: string) => {
      const count = joins.get(topic) ?? 0
      if (count === 0) return false
      session.signals.leave(topic)
      if (count === 1) joins.delete(topic)
      else joins.set(topic, count - 1)
      return true
    },
    'interests.join': (topic: string) => {
      session.interests.join(topic)
      interestJoins.set(topic, (interestJoins.get(topic) ?? 0) + 1)
      return true
    },
    'interests.leave': (topic: string) => {
      const count = interestJoins.get(topic) ?? 0
      if (count === 0) return false
      session.interests.leave(topic)
      if (count === 1) interestJoins.delete(topic)
      else interestJoins.set(topic, count - 1)
      return true
    },
    'interests.active': () => session.interests.active(),
    'interests.mode': () => session.interests.mode,
    'interests.setMode': (mode: TopicAffinityMode) => { session.interests.setMode(mode); return true },
    'interests.setAlways': (topics: readonly string[]) => { session.interests.setAlways(topics); return true },
    'presence.set': (state: unknown) => session.presence.set(state),
    'presence.state': () => session.presence.state,
    'presence.list': () => session.presence.list(),
    'presence.members': () => session.presence.members(),
    'peers.list': () => ({ enabled: session.peers.enabled, peers: session.peers.list() }),
    attestation: (target?: string | { readonly topic?: string; readonly domain?: string; readonly factId?: string }) =>
      typeof target === 'object' && target.factId !== undefined ? session.attestation({ factId: target.factId }) : session.attestation(target),
    costs: (): SessionCosts => plainCosts(session.costs()),
    // Progress goes to a client only while it listens: a session tracks none while nobody does
    'contentProgress.watch': (on: boolean) => {
      stopProgress?.()
      stopProgress = on ? session.onContentProgress(progress => post({ protocol: LOG_OWNER_PROTOCOL, event: 'contentProgress', progress })) : undefined
    },
    derivationEvidence: () => session.derivationEvidence,
    'previews.list': (topic: string, previewOptions?: { readonly author?: string }) => session.previews.list(topic, previewOptions),
    'previews.read': async (preview: PreviewAttachment) => {
      return handOver(await session.previews.read(preview))
    },
    'demand.observe': (target: DemandTarget) => holdLease(session.demand.observe(target)),
    'demand.act': async (target: DemandTarget) => holdLease(await session.demand.act(target)),
    'demand.verify': (target?: DemandTarget) => session.demand.verify(target),
    'demand.checkProof': (target?: DemandTarget) => session.demand.checkProof(target),
    'lease.act': (id: number) => lease(id).act(),
    'lease.observe': (id: number) => { lease(id).observe() },
    'lease.release': (id: number) => {
      leases.get(id)?.release()
      leases.delete(id)
    },
    prefetch: (target: readonly string[] | { readonly topic: string }, prefetchOptions?: { readonly priority?: 'idle' | 'explicit' | 'active' }) => {
      return registerPrefetch(session.prefetch(target, prefetchOptions))
    },
    'prefetch.wasi': (target: Parameters<LogApplicationSession['prefetchWasiDescriptor']>[0]) => {
      return registerPrefetch(session.prefetchWasiDescriptor(target))
    },
    'prefetch.cancel': (id: number) => {
      prefetches.get(id)?.cancel()
      prefetches.delete(id)
    },
  }
  const onMessage = (event: MessageEvent) => {
    const req = event.data as Request | null
    if (req === null || typeof req !== 'object') return
    const mismatch = otherBuild(req.protocol, LOG_OWNER_PROTOCOL)
    if (mismatch !== null) {
      post({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: false, code: mismatch.code, message: mismatch.message })
      return
    }
    if (req.protocol !== LOG_OWNER_PROTOCOL || typeof req.id !== 'number' || typeof req.method !== 'string') return
    const extension = req.method.startsWith('ext:') && extensions !== undefined && Object.hasOwn(extensions.methods, req.method.slice(4))
      ? extensions.methods[req.method.slice(4)]
      : undefined
    const fn = extension ?? (Object.hasOwn(methods, req.method) ? methods[req.method] : undefined)
    if (fn === undefined || !allowed(req.method)) {
      post({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: false, code: 'LOG_OWNER_METHOD_REFUSED', message: `${req.method} is not available here` })
      return
    }
    void (async () => {
      try {
        const args = Array.isArray(req.args) ? req.args as readonly unknown[] : []
        const raw = await (fn as (...a: readonly unknown[]) => unknown)(...(args.some(asksSomebody) ? (await approverPort()).receiveApprover(args) : args))
        // A result that cannot be cloned must reject the call, not leave it pending.
        const { value, transfer } = isTransferReply(raw) ? raw : withTransfer(raw, [])
        port.postMessage({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: true, value } satisfies OwnerMessage, transfer)
      } catch (err) {
        post({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: false, code: codeOf(err), details: errorDetails(err), message: err instanceof Error ? err.message : String(err) })
      }
    })()
  }
  port.addEventListener('message', onMessage)
  port.start?.()
  const stopChange = session.onChange(change => {
    const grants = grantsIfChanged()
    post({
      protocol: LOG_OWNER_PROTOCOL,
      event: 'change',
      change,
      topics: topicValues(change.changedTopics),
      lastOps: lastOpsOf(session, change.changedTopics),
      ...(grants !== undefined ? { grants } : {}),
    })
  })
  const stopStatus = session.onStatus(status => {
    const grants = grantsIfChanged()
    post({
      protocol: LOG_OWNER_PROTOCOL,
      event: 'status',
      status,
      ...(grants !== undefined ? { grants } : {}),
    })
  })
  const stopRefusals = session.onRefusal(refusal => post({ protocol: LOG_OWNER_PROTOCOL, event: 'refusal', refusal }))
  const stopExtension = extensions?.subscribe?.(message => post({ protocol: LOG_OWNER_PROTOCOL, event: 'extension', message }))
  const stopPresence = session.presence.onChange(entries => post({ protocol: LOG_OWNER_PROTOCOL, event: 'presence', entries, members: session.presence.members(), state: session.presence.state }))
  const stopPeers = session.peers.onChange(peers => post({ protocol: LOG_OWNER_PROTOCOL, event: 'peers', enabled: session.peers.enabled, peers }))
  return () => {
    port.removeEventListener('message', onMessage)
    stopProgress?.()
    stopChange()
    stopStatus()
    stopRefusals()
    stopExtension?.()
    stopPresence()
    stopPeers()
    for (const [topic, count] of joins) for (let i = 0; i < count; i++) session.signals.leave(topic)
    joins.clear()
    for (const draft of unfinished) draft.drop()
    for (const [topic, count] of interestJoins) for (let i = 0; i < count; i++) session.interests.leave(topic)
    interestJoins.clear()
    for (const controller of aborts.values()) controller.abort()
    aborts.clear()
    for (const { stop } of subscriptions.values()) stop.abort()
    subscriptions.clear()
    for (const view of openViews.values()) view.release()
    openViews.clear()
    for (const b of branches.values()) b.close()
    branches.clear()
    for (const id of logBranches.keys()) {
      void releaseBranch(id, 'close').catch(error => console.warn('Closing branch on detach failed', error))
    }
    for (const l of leases.values()) l.release()
    leases.clear()
    for (const p of prefetches.values()) p.cancel()
    prefetches.clear()
  }
}

/** A lease as it crosses the port: the owner holds it under `id`. */
interface WireLease { readonly id: number; readonly domain: string; readonly topic: string | null; readonly acting: boolean }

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
  can(capability: string, principalHex?: string): boolean
  isAdministrator(principalHex?: string): boolean
  isWriter(principalHex?: string): boolean
  isReader(principalHex?: string): boolean
  isMember(principalHex?: string): boolean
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
  createInvite(params: Omit<Parameters<LogApplicationSession['createInvite']>[0], 'signal'>): Promise<LogInvitation>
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
  let grants: Readonly<Record<string, readonly string[]>> = {}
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
        if (m.grants !== undefined) grants = m.grants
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
        if (m.grants !== undefined) grants = m.grants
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
  ]).finally(() => clearTimeout(timer))
  topics = { ...first.topics }
  lastOps = { ...first.lastOps }
  grants = first.grants
  revision = first.revision
  status = first.status
  // Presence and links as they are now; events keep them current
  const [presenceNow, membersNow, stateNow, peersNow] = await Promise.all([
    call<readonly LogPresenceEntry[]>('presence.list'),
    call<readonly LogPresenceMember[]>('presence.members'),
    call<unknown>('presence.state'),
    call<{ enabled: boolean; peers: readonly LogPeerInfo[] }>('peers.list'),
  ])
  presenceEntries = presenceNow
  presenceMembers = membersNow
  presenceState = stateNow ?? null
  peersEnabled = peersNow.enabled
  peerList = peersNow.peers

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
  const can = (capability: string, principalHex: string = first.publicKeyHex) => grantsHeld(grants, principalHex).includes(capability)
  const onChange = (listener: (change: LogChange) => void) => {
    changeListeners.add(listener)
    return () => {
      changeListeners.delete(listener)
    }
  }
  const query = <T>(topic: string, input: unknown = null) => call<T>('query', topic, input)
  // Each sends its arguments as they are
  const plain = Object.fromEntries(Object.keys(PLAIN).map(method => [method, (...args: unknown[]) => call(method, ...args)])) as unknown as Omit<PlainCalls, 'results'> & Pick<RemoteLogApplication, 'results'>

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
      readonly grants: Readonly<Record<string, readonly string[]>>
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
        if (!Object.hasOwn(opened.sources, topic)) throw new Error(`UNKNOWN_TOPIC:${topic}`)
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
      can: (capability: string, principalHex = first.publicKeyHex) => {
        if (released) throw new Error('READ_VIEW_RELEASED')
        return grantsHeld(opened.grants, principalHex).includes(capability)
      },
      release: () => {
        if (released) return
        released = true
        void call('readView.release', opened.id).catch(() => {})
      },
      ...(opened.at !== undefined ? { at: opened.at, cost: opened.cost!, grants: opened.grants } : {}),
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
      if (!Object.hasOwn(lastOps, name)) throw new Error(`UNKNOWN_TOPIC:${name}`)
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
          call('draft.end', operationId).catch(() => undefined)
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
    can,
    isAdministrator: p => can('admin', p),
    isWriter: p => can('write', p),
    isReader: p => can('read', p),
    isMember: (p = first.publicKeyHex) => grantsHeld(grants, p).length > 0,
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
      lifetime.abort(new Error('LOG_OWNER_CLOSED'))
      port.removeEventListener('message', onMessage)
      for (const p of pending.values()) p.reject(Object.assign(new Error('LOG_OWNER_CLOSED'), { code: 'LOG_OWNER_CLOSED' }))
      pending.clear()
      status = { ...status, phase: 'closed' }
      each(statusListeners, status)
    },
  }
  return client
}
