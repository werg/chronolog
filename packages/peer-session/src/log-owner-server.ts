import type { LogDraft, LogDraftOptions, LogDraftsApi, LogDraftText } from './log-drafts.js'
import { errorDetails, SessionError } from './operation-error.js'
import { otherBuild } from './port-protocol.js'
import { ROOT_TOPIC, setOwn, type StepName } from '@chronolog/canonical'
import { accountSubject, PAGE } from '@chronolog/authority'
import type { WhoMay } from '@chronolog/kernel'
import { rightsBehind, subjectOf } from './asked-right.js'
import { targetOf, targetOfName } from './authority-acts.js'
import type { AuthorityAt } from './log-authority-view.js'
import { wordsKnown } from './authority-rights.js'
import type { BlobReference } from './content.js'
import type {
  LogAnswer,
  LogApplicationSession,
  LogAsking,
  LogContentGetOptions,
  LogContentPutOptions,
  LogMomentView,
  LogOperation,
  LogOperationInspection,
  LogPlaceView,
  LogReadEventsOptions,
  LogReadView,
  ReadTopicSource,
  ReadViewOptions,
  LogReadViewQuery,
  LogSignalSendOptions,
  LogSubmission,
} from './log-application.js'
import type { LogSqlBranch, LogSqlMergeGuard } from './log-sql-branch.js'
import type {
  LogBranch,
  LogBranchExportCasOptions,
  LogBranchOptions,
} from './log-branch.js'
import type { DomainLogGenesis, LogHistoryExport, LogHistoryRequest, LogMomentTarget } from './log-session.js'
import type { DomainReadEvidence } from './log-session-types.js'
import type { OwnersKey } from './signer-steps.js'
import type { SignerChange } from '@chronolog/authority'
import type { DemandLease, DemandTarget } from './log-demand.js'
import type { IdleHandle } from './idle-prefetch.js'
import type { TopicAffinityMode } from './log-topic-affinity.js'
import type { PreviewAttachment } from './log-previews.js'
import { plainCosts, type SessionCosts } from './log-costs.js'
import type { JsonValue } from '@chronolog/protocol'
import type { SqlJoinSources } from './sql-join.js'
import {
  approverPort,
  asksSomebody,
  LOG_OWNER_PROTOCOL,
  PLAIN,
  type ApprovedBy,
  type LogOwnerAccess,
  type LogOwnerExtensions,
  type LogOwnerPort,
  type OwnerMessage,
  type Request,
  type SignersBy,
  type Snapshot,
  type WireLease,
  type WireOperation,
  type WireRights,
} from './log-owner-protocol.js'

const signersOf = (session: LogApplicationSession, { approved, device = true }: SignersBy): readonly OwnersKey[] => [...device ? [session.identity] : [], ...approved === undefined ? [] : [approved]]

const READ_METHODS = new Set(['whoSigns', 'snapshot', 'query', 'readView.open', 'readView.query', 'readView.needOf', 'readView.queryMany', 'readView.sqlJoin', 'readView.readEvents', 'readView.release',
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
const WRITE_METHODS = new Set(['submit', 'draft.open', 'draft.amend', 'draft.end', 'draft.drop', 'operation.retry', 'content.put', 'content.pin', 'content.unpin', 'network.pause', 'network.resume', 'sqlBranch.merge', 'branch.join', 'branch.admit', 'branch.publish'])

function lastOpsOf(session: LogApplicationSession, names: readonly string[]): Record<string, string | null> {
  const out: Record<string, string | null> = {}
  for (const t of names) {
    if (session.session.getEngine(t).hasTopic(t)) setOwn(out, t, session.session.topicLastOp(t))
  }
  return out
}

/** What a client learns beforehand of who may what: of `self` at each of `topics` and wherever a power or a rule is, of all others whom the log knows on the page. */
function wireRights(self: string, { may, at: { registers } }: { readonly may: Pick<WhoMay, 'words'>; readonly at: AuthorityAt }, topics: readonly string[]): WireRights {
  const mine: Record<string, readonly string[]> = {}, page: Record<string, readonly string[]> = {}
  for (const at of new Set([PAGE, ...topics.map(targetOfName), ...[...[...registers.powers.values()].map(({ at }) => at), ...registers.ruleAt.keys()].flatMap(place => targetOf(place) ?? [])])) setOwn(mine, at, may.words(subjectOf(self), at))
  for (const who of registers.devices.keys()) {
    const words = may.words(subjectOf(who), PAGE)
    if (words.length > 0) setOwn(page, subjectOf(who), words)
  }
  // Of everybody else also that they have nothing: of whom nothing stands here the client knows nothing
  const { groupMembers, agents, accounts, powerOf } = registers
  const others = [...[...accounts.values(), ...agents.keys()].map(accountSubject), ...powerOf.keys(), ...[...groupMembers.values()].flatMap(m => [m.group, m.member])]
  for (const who of new Set(others)) if (!who.startsWith('pid:')) setOwn(page, who, may.words(who, PAGE))
  return { mine, page, declared: [...wordsKnown(registers)] }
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
  const openView = (id: number) => {
    const found = openViews.get(id)
    if (found === undefined) throw Object.assign(new Error('READ_VIEW_RELEASED'), { code: 'READ_VIEW_RELEASED' })
    return found
  }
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
  /** What the rights sent last rest on: an event brings them only where that is another. */
  let sentFor: { readonly version: number | null; readonly topics: readonly string[] } | undefined
  const currentRights = (): WireRights | null => {
    const view = session.session.authority, topics = session.session.topicNames()
    sentFor = { version: view?.version ?? null, topics }
    return view === null ? null : wireRights(session.id, { may: view.named(view.latest(), session.session.nowMs()), at: view.latest() }, topics)
  }
  const rightsIfChanged = (): { readonly rights?: WireRights | null } => {
    const topics = session.session.topicNames()
    if (sentFor?.version === (session.session.authority?.version ?? null) && sentFor.topics.length === topics.length && topics.every((name, i) => name === sentFor!.topics[i])) return {}
    return { rights: currentRights() }
  }
  const plain = Object.fromEntries((Object.keys(PLAIN) as (keyof typeof PLAIN)[]).map(method => [method, (...args: never[]) => Reflect.apply(session[method], session, args) as unknown]))
  const methods: Record<string, (...args: never[]) => unknown> = {
    ...plain,
    snapshot: (): Snapshot => {
      const names = session.session.topicNames()
      const topics = topicValues(names)
      return {
      logId: session.logId,
      publicKeyHex: session.publicKeyHex,
      topics,
      lastOps: lastOpsOf(session, names),
      rights: currentRights(),
      revision: session.revision,
      status: session.status,
      presence: {
        entries: session.presence.list(),
        members: session.presence.members(),
        state: session.presence.state,
      },
      peers: {
        enabled: session.peers.enabled,
        peers: session.peers.list(),
      },
      }
    },
    query: (topic: string, input: unknown) => session.query(topic, input),
    // A past moment (`readViewAt`) when `target` names one, or a branch, of which the client has the view `since`
    'readView.open': async (target?: LogMomentTarget, mirrorRoot?: string, of?: { readonly branch: number; readonly since: number | null }, options?: ReadViewOptions) => {
      const view: LogPlaceView & Partial<Pick<LogReadView, 'evidenceForDomain'> & Pick<LogMomentView, 'at' | 'cost'>> =
        of !== undefined ? await logBranch(of.branch).readView() : target === undefined ? await session.readView(options) : await session.readViewAt(target)
      const id = nextViewId++, behind = rightsBehind.get(view)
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
        // As of the view's moment, whatever holds now
        rights: behind === undefined ? null : wireRights(session.id, behind, view.topics),
        ...(view.at !== undefined ? { at: view.at, cost: view.cost } : {}),
      }
    },
    'readView.query': async (viewId: number, topic: string, input: unknown) => {
      return openView(viewId).query(topic, input)
    },
    'readView.needOf': (viewId: number, topic: string, command: string) => openView(viewId).needOf(topic, command),
    'readView.queryMany': async (viewId: number, requests: readonly LogReadViewQuery[]) => {
      return openView(viewId).queryMany(requests)
    },
    'readView.sqlJoin': async (viewId: number, sources: SqlJoinSources, sql: string, params: readonly JsonValue[] = []) => {
      return openView(viewId).sqlJoin(sources, sql, params)
    },
    'readView.readEvents': async (viewId: number, readOptions?: LogReadEventsOptions) => {
      return openView(viewId).readEvents!(readOptions)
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
    'branch.admit': async (id: number, principalHex: string, role?: string) => {
      const b = logBranch(id)
      if (b.admit === undefined) throw new SessionError('BRANCH_NOT_SHARED')
      await b.admit(principalHex, role)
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
  let detached = false
  const onMessage = (event: MessageEvent) => {
    const req = event.data as Request | null
    if (req === null || typeof req !== 'object') return
    const mismatch = otherBuild(req.protocol, LOG_OWNER_PROTOCOL)
    if (mismatch !== null) {
      post({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: false, code: mismatch.code, message: mismatch.message })
      return
    }
    if (req.protocol !== LOG_OWNER_PROTOCOL || typeof req.id !== 'number' || typeof req.method !== 'string') return
    // The client closed: nothing it holds here is held any longer, and nobody reads what is posted
    if (req.method === 'detach') { detach(); return }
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
        if (!detached) port.postMessage({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: true, value } satisfies OwnerMessage, transfer)
      } catch (err) {
        post({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: false, code: codeOf(err), details: errorDetails(err), message: err instanceof Error ? err.message : String(err) })
      } finally {
        // What a call took that was still under way when the client left has nobody to release it
        if (detached) releaseHeld()
      }
    })()
  }
  port.addEventListener('message', onMessage)
  port.start?.()
  const stopChange = session.onChange(change => {
    post({
      protocol: LOG_OWNER_PROTOCOL,
      event: 'change',
      change,
      topics: topicValues(change.changedTopics),
      lastOps: lastOpsOf(session, change.changedTopics),
      ...rightsIfChanged(),
    })
  })
  const stopStatus = session.onStatus(status => {
    post({
      protocol: LOG_OWNER_PROTOCOL,
      event: 'status',
      status,
      ...rightsIfChanged(),
    })
  })
  const stopRefusals = session.onRefusal(refusal => post({ protocol: LOG_OWNER_PROTOCOL, event: 'refusal', refusal }))
  const stopExtension = extensions?.subscribe?.(message => post({ protocol: LOG_OWNER_PROTOCOL, event: 'extension', message }))
  const stopPresence = session.presence.onChange(entries => post({ protocol: LOG_OWNER_PROTOCOL, event: 'presence', entries, members: session.presence.members(), state: session.presence.state }))
  const stopPeers = session.peers.onChange(peers => post({ protocol: LOG_OWNER_PROTOCOL, event: 'peers', enabled: session.peers.enabled, peers }))
  /** Release everything this attachment holds. Called again for what came after (`onMessage`). */
  const releaseHeld = (): void => {
    stopProgress?.()
    stopProgress = undefined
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
    shownOf.clear()
  }
  const detach = (): void => {
    if (detached) return
    detached = true
    port.removeEventListener('message', onMessage)
    stopChange()
    stopStatus()
    stopRefusals()
    stopExtension?.()
    stopPresence()
    stopPeers()
    releaseHeld()
  }
  return detach
}

