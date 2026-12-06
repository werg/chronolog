import { observeOperation } from './operation-observer.js'
import type { EphemeralSignal, SignalSubscribeOptions, SignalSendOptions, SignalPayload } from '@chronolog/signals'
import type { InputSettlementFrontier, SettlementScope } from '@chronolog/authority/settlement'
import type { JsonValue } from '@chronolog/protocol'
import type { ApplicationEndpointBinding as InlineApplicationEndpointBinding, ApplicationEndpointContext as InlineApplicationEndpointContext } from './owner-types.js'
import type { ApplicationDescription as InlineApplicationDescription } from '@chronolog/authority'
import type { SqliteExecOptions, SqliteExecResult, SqliteQueryResult } from '@chronolog/materializer'
import type { ApplicationWorkerEndpoint } from './worker-transport.js'
import type { SqlBranchDiff, SqlBranchProposal } from './sql-extensions.js'
import { APPLICATION_OWNER_PROTOCOL, type OwnerNotice, type OwnerResponse } from './worker-application-protocol.js'
import {
  OWNER_FORWARDED_METHODS,
  type ForwardedOwnerMethods, type ForwardedOwnerNamespace, type OwnerForwardedMethodName, type OwnerForwardedNamespace, type OwnerForwardedResult,
} from './owner-methods.js'
import type { ApplicationChange, ApplicationEventOptions, ApplicationReadView, CommandOptions, MaterializedRevision, SessionStatus, WaitOptions } from './session-types.js'
import type { ApplicationSubmission, MaterializedOperation, OperationInspection, RetentionEvidence } from './operation.js'
import type { ContentReference, ContentUpload, ContentRetention } from './content.js'
import type { ApplicationContent } from './content.js'
import {
  CONTENT_CHUNK_BYTES, MAX_BLOB_BYTES, MAX_CONTENT_BYTES, collectContentChunks, isPrivateContentReference, isPublicBlobReference,
  putContentBytes, putContentChunks, readContentBytes,
  type BlobGetOptions, type BlobInfo, type BlobReference,
  type ContentGetOptions, type ContentPutInput, type ContentPutOptions,
} from './content-bytes.js'

export interface WorkerSqlBranch {
  readonly topic: string
  readonly baseRoot: string | null
  exec(sql: string, params?: readonly JsonValue[], options?: SqliteExecOptions): Promise<SqliteExecResult>
  query(sql: string, params?: readonly JsonValue[]): Promise<SqliteQueryResult>
  commitBranch(): Promise<string>
  diff(): Promise<SqlBranchDiff>
  toProposal(options?: { readonly withRowGuards?: boolean }): Promise<SqlBranchProposal>
  close(): Promise<void>
}

export interface WorkerSettledReadView {
  readonly view: WorkerApplicationReadView
  readonly settlement: InputSettlementFrontier
  readonly stability: 'prefix' | 'membership'
  release(): Promise<void>
}
export type WorkerSettledReadViewResult =
  | { readonly kind: 'settled'; readonly capture: WorkerSettledReadView }
  | { readonly kind: 'pending' | 'unsupported'; readonly reason: string }

export interface WorkerApplicationReadView {
  readonly applicationId: string
  readonly revision: MaterializedRevision
  topic(name: string): Promise<JsonValue | null>
  topicLastOpId(topic: string): Promise<string | null>
  query(topic: string, input?: JsonValue): Promise<JsonValue>
  readEvents(options?: ApplicationEventOptions): Promise<ReturnType<ApplicationReadView['readEvents']>>
  release(): Promise<void>
}

export class WorkerApplicationOperation {
  constructor(readonly id: string, readonly operationId: string, private readonly session: WorkerApplicationSession, readonly stored: boolean) {
    if (typeof stored !== 'boolean') throw new Error('OPERATION_STORAGE_STATE_INVALID')
  }
  inspect(): Promise<OperationInspection> { return this.session.inspectOperation(this.id) }
  materialized(options?: WaitOptions): Promise<MaterializedOperation> { return this.session.wait(this.id, 'materialized', options) }
  retained(options?: WaitOptions): Promise<readonly RetentionEvidence[]> { return this.session.wait(this.id, 'retained', options) }
  finalized(options?: WaitOptions): Promise<MaterializedOperation> { return this.session.wait(this.id, 'finalized', options) }
}

type OperationIds = { readonly id: string; readonly operationId: string; readonly stored: boolean }

/** Decode one forwarded owner result, rebuilding operation handles bound to `session`. */
async function callForwarded(session: WorkerApplicationSession, method: OwnerForwardedMethodName, args: readonly unknown[]): Promise<unknown> {
  const result = await session.request<OwnerForwardedResult>(method, args)
  if (result.operation === 'self') { const ids = result.value as OperationIds; return new WorkerApplicationOperation(ids.id, ids.operationId, session, ids.stored) }
  if (result.operation === 'field') { const value = result.value as { readonly operation: OperationIds }; return { ...value, operation: new WorkerApplicationOperation(value.operation.id, value.operation.operationId, session, value.operation.stored) } }
  return result.value
}

function forwardedNamespace<N extends OwnerForwardedNamespace>(session: WorkerApplicationSession, namespace: N): ForwardedOwnerNamespace<N> {
  const prefix = `${namespace}.`, methods: Record<string, (...args: readonly unknown[]) => Promise<unknown>> = {}
  for (const method of Object.keys(OWNER_FORWARDED_METHODS) as OwnerForwardedMethodName[]) {
    if (method.startsWith(prefix)) methods[method.slice(prefix.length)] = (...args) => callForwarded(session, method, args)
  }
  return Object.freeze(methods) as unknown as ForwardedOwnerNamespace<N>
}

/** Every top-level `OWNER_FORWARDED_METHODS` entry, installed on the prototype below. */
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging, @typescript-eslint/no-empty-object-type
export interface WorkerApplicationSession extends ForwardedOwnerMethods {}

/** Page facade owns bounded RPC and local UI state, never keys, SQL or ordering. */
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging
export class WorkerApplicationSession {
  readonly #endpoint: ApplicationWorkerEndpoint
  readonly #attachment = crypto.randomUUID()
  readonly #lifetime = new AbortController()
  readonly #pending = new Map<number, { method: string; startedAt: number; deadline: number; resolve(value: unknown): void; reject(error: unknown): void; timer: ReturnType<typeof setTimeout>; cleanup(): void }>()
  readonly #statuses = new Set<(value: SessionStatus) => void>()
  readonly #changes = new Set<(value: ApplicationChange) => void>()
  readonly #extensions = new Set<(value: unknown) => void>()
  readonly #facts = new Set<() => void>()
  readonly #ownedViews = new Set<string>()
  #next = 0
  #binding: InlineApplicationEndpointBinding | undefined
  #attachmentState: 'active' | 'suspended' | 'detached' = 'active'
  #heartbeat: ReturnType<typeof setInterval> | undefined
  #pinging = false
  #description: InlineApplicationDescription | undefined
  #status: SessionStatus = { canAuthor: false, phase: 'ready', database: 'idle', connectedPeers: 0, pendingOperations: 0, materializationError: null }
  applicationId = ''
  identity: { readonly publicKey: string } = { publicKey: '' }

  constructor(endpoint: ApplicationWorkerEndpoint) {
    this.#endpoint = endpoint
    endpoint.addEventListener('message', this.#receive)
    const physical = endpoint as unknown as EventTarget & { on?(type: string, listener: () => void): void }
    physical.addEventListener('close', this.#physicalClose)
    physical.addEventListener('messageerror', this.#physicalClose)
    physical.on?.('close', this.#physicalClose)
    physical.on?.('messageerror', this.#physicalClose)
  }

  readonly #physicalClose = (): void => { this.#detach(Object.assign(new Error('OWNER_UNREACHABLE'), { code: 'OWNER_UNREACHABLE' })) }
  get signal(): AbortSignal { return this.#lifetime.signal }
  get status(): SessionStatus { return { ...this.#status, canAuthor: this.#status.canAuthor && this.#attachmentState === 'active' && this.#binding?.capabilities.includes('commands') === true } }
  get endpoint(): InlineApplicationEndpointBinding | undefined { return this.#binding === undefined ? undefined : structuredClone(this.#binding) }
  get attachmentState(): 'active' | 'suspended' | 'detached' { return this.#attachmentState }
  describe(): InlineApplicationDescription { if (this.#description === undefined) throw new Error('ENDPOINT_HANDSHAKE_REQUIRED'); return structuredClone(this.#description) }
  get boundedRequest(): { readonly startedAt: number; readonly deadline: number } | null {
    const requests = [...this.#pending.values()].filter(request => request.method !== 'operation.wait' && request.method !== 'signals.next').sort((a, b) => a.startedAt - b.startedAt)
    const request = requests[0]
    return request === undefined ? null : { startedAt: request.startedAt, deadline: request.deadline }
  }

  readonly #receive = (event: MessageEvent): void => {
    const message = event.data as Partial<OwnerResponse> | Partial<OwnerNotice>
    if (message?.protocol !== APPLICATION_OWNER_PROTOCOL || message.attachment !== this.#attachment) return
    if (message.kind === 'response') {
      const response = message as OwnerResponse, pending = this.#pending.get(response.id)
      if (pending === undefined) return
      this.#pending.delete(response.id); clearTimeout(pending.timer); pending.cleanup()
      if (response.error !== undefined) pending.reject(Object.assign(new Error(response.error), { code: response.error }))
      else pending.resolve(response.value)
    } else if (message.kind === 'notice') {
      const notice = message as OwnerNotice
      if (notice.topic === 'closed') { this.#detach(new Error(String(notice.value))); return }
      if (notice.topic === 'status') { this.#status = notice.value as SessionStatus; for (const listener of this.#statuses) { try { listener(this.status) } catch { /* ignore */ } } }
      if (notice.topic === 'facts') for (const listener of this.#facts) { try { listener() } catch { /* ignore */ } }
      if (notice.topic === 'extension') for (const listener of this.#extensions) { try { listener(notice.value) } catch { /* ignore */ } }
      if (notice.topic === 'change') for (const listener of this.#changes) { try { listener(notice.value as ApplicationChange) } catch { /* ignore */ } }
    }
  }

  request<T>(method: string, args: readonly unknown[], options: WaitOptions = {}): Promise<T> {
    if (this.signal.aborted) return Promise.reject(this.signal.reason)
    if (options.signal?.aborted) return Promise.reject(options.signal.reason)
    const control = ['close', 'attachment.ping', 'attachment.suspend', 'attachment.resume', 'view.release', 'sqlBranch.close', 'content.cancel', 'content.blobAbortWrite', 'content.blobCloseRead', 'signals.close', 'upload.discard'].includes(method)
    if ([...this.#pending.values()].filter(request => ['close', 'attachment.ping', 'attachment.suspend', 'attachment.resume', 'view.release', 'sqlBranch.close', 'content.cancel', 'content.blobAbortWrite', 'content.blobCloseRead', 'signals.close', 'upload.discard'].includes(request.method) === control).length >= (control ? 8 : 32)) return Promise.reject(new Error('ENDPOINT_REQUEST_LIMIT'))
    const timeoutMs = options.timeoutMs ?? 30_000
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) return Promise.reject(new Error('ENDPOINT_TIMEOUT_LIMIT'))
    const id = ++this.#next, startedAt = performance.now()
    return new Promise<T>((resolve, reject) => {
      const cancel = (): void => { try { this.#endpoint.postMessage({ protocol: APPLICATION_OWNER_PROTOCOL, attachment: this.#attachment, kind: 'cancel', id }) } catch { /* ignore */ } }
      const abort = (): void => { const pending = this.#pending.get(id); if (pending === undefined) return; this.#pending.delete(id); clearTimeout(pending.timer); pending.cleanup(); cancel(); reject(options.signal?.reason) }
      const cleanup = (): void => options.signal?.removeEventListener('abort', abort)
      const timer = setTimeout(() => { this.#pending.delete(id); cleanup(); cancel(); reject(Object.assign(new Error('ENDPOINT_REQUEST_TIMEOUT'), { code: 'ENDPOINT_REQUEST_TIMEOUT' })) }, timeoutMs)
      this.#pending.set(id, { method, startedAt, deadline: startedAt + timeoutMs, resolve: value => resolve(value as T), reject, timer, cleanup })
      options.signal?.addEventListener('abort', abort, { once: true })
      try { this.#endpoint.postMessage({ protocol: APPLICATION_OWNER_PROTOCOL, attachment: this.#attachment, kind: 'request', id, method, args }) }
      catch (error) { this.#pending.delete(id); clearTimeout(timer); cleanup(); reject(error) }
    })
  }

  async initialize(options: { readonly applicationId: string; readonly context?: InlineApplicationEndpointContext; readonly heartbeat?: boolean }): Promise<void> {
    const value = await this.request<{ applicationId: string; identity: { publicKey: string }; status: SessionStatus; binding: InlineApplicationEndpointBinding; definition: InlineApplicationDescription }>('hello', [options])
    this.applicationId = value.applicationId; this.identity = value.identity; this.#status = value.status; this.#binding = value.binding; this.#description = value.definition
    if (options.heartbeat === true) {
      this.#heartbeat = setInterval(() => {
        if (this.#pinging || this.signal.aborted || this.#attachmentState === 'suspended') return
        this.#pinging = true
        void this.request('attachment.ping', [], { timeoutMs: 20_000 }).catch(error => this.#detach(error)).finally(() => { this.#pinging = false })
      }, 5000)
      this.#heartbeat.unref?.()
    }
  }

  async suspendAttachment(): Promise<void> { await this.request('attachment.suspend', []); this.#attachmentState = 'suspended'; this.#ownedViews.clear() }
  suspend(): Promise<void> { return this.suspendAttachment() }
  /**
   * Resume after `suspendAttachment()`. Notices sent while suspended were dropped, so this
   * notifies status listeners and emits a `materialized` change at the owner's current revision
   * (live views re-derive).
   */
  async resumeAttachment(): Promise<InlineApplicationEndpointBinding | null> {
    const resumed = await this.request<{ status: SessionStatus; revision: MaterializedRevision }>('attachment.resume', [])
    this.#status = resumed.status
    this.#attachmentState = 'active'
    for (const listener of this.#statuses) { try { listener(this.status) } catch { /* ignore */ } }
    const change: ApplicationChange = { kind: 'materialized', revision: resumed.revision, revisedOpIds: [] }
    for (const listener of this.#changes) { try { listener(change) } catch { /* ignore */ } }
    return this.endpoint ?? null
  }
  detach(): Promise<void> { return this.close() }
  async submit(input: ApplicationSubmission): Promise<WorkerApplicationOperation> { const value = await this.request<OperationIds>('submit', [input]); return new WorkerApplicationOperation(value.id, value.operationId, this, value.stored) }
  async command(name: string, input: unknown, options: CommandOptions = {}): Promise<WorkerApplicationOperation> { const value = await this.request<OperationIds>('command', [name, input, options]); return new WorkerApplicationOperation(value.id, value.operationId, this, value.stored) }
  query(name: string, input: unknown = null, options: { readonly provisional?: boolean } = {}): Promise<{ readonly applicationId: string; readonly revision: MaterializedRevision; readonly value: unknown }> { return this.request('query', [name, input, {provisional:true,...options}]) }
  async forkSql(topic: string): Promise<WorkerSqlBranch> {
    const opened = await this.request<{ readonly id: string; readonly topic: string; readonly baseRoot: string | null }>('sqlBranch.open', [topic])
    let closed = false
    const checkOpen = (): void => { if (closed) throw new Error('SQL_BRANCH_CLOSED') }
    return {
      topic: opened.topic,
      baseRoot: opened.baseRoot,
      exec: (sql, params = [], options = { mode: 'user' }) => { checkOpen(); return this.request('sqlBranch.exec', [opened.id, sql, params, options]) },
      query: (sql, params = []) => { checkOpen(); return this.request('sqlBranch.query', [opened.id, sql, params]) },
      commitBranch: () => { checkOpen(); return this.request('sqlBranch.commit', [opened.id]) },
      diff: () => { checkOpen(); return this.request('sqlBranch.diff', [opened.id]) },
      toProposal: (options = {}) => { checkOpen(); return this.request('sqlBranch.toProposal', [opened.id, options]) },
      close: async () => { if (closed) return; closed = true; await this.request('sqlBranch.close', [opened.id]) },
    }
  }

  wait<T>(id: string, fact: string, options: WaitOptions = {}): Promise<T> { const timeoutMs = options.timeoutMs ?? 30_000; return this.request('operation.wait', [id, fact, timeoutMs], { ...options, timeoutMs: Math.min(120_000, timeoutMs + 1000) }) }

  async readView(options: { readonly view?: 'local' | 'final'; readonly settled?: boolean; readonly provisional?: boolean } = {}): Promise<WorkerApplicationReadView> {
    const captured = await this.request<{ id: string; revision: MaterializedRevision }>('readView', [{provisional:true,...options}])
    return this.#wrapView(captured.id, captured.revision)
  }

  /** Capture a read-only settled view from the owning session (never mints a local effect-release token). */
  async settledReadView(options?: { readonly scope?: SettlementScope }): Promise<WorkerSettledReadViewResult> {
    const res = await this.request<
      | { readonly kind: 'settled'; readonly id: string; readonly revision: MaterializedRevision; readonly settlement: InputSettlementFrontier; readonly stability: 'prefix' | 'membership' }
      | { readonly kind: 'pending' | 'unsupported'; readonly reason: string }
    >('settledReadView', options === undefined ? [] : [options])
    if (res.kind !== 'settled') return res
    const view = this.#wrapView(res.id, res.revision)
    return { kind: 'settled', capture: { view, settlement: res.settlement, stability: res.stability, release: () => view.release() } }
  }

  #wrapView(id: string, revision: MaterializedRevision): WorkerApplicationReadView {
    this.#ownedViews.add(id); let released = false, releasing: Promise<void> | undefined
    return {
      applicationId: this.applicationId,
      revision,
      topic: name => { if (released) return Promise.reject(new Error('READ_VIEW_RELEASED')); return this.request('view.topic', [id, name]) },
      topicLastOpId: topic => { if (released) return Promise.reject(new Error('READ_VIEW_RELEASED')); return this.request('view.topicLastOpId', [id, topic]) },
      query: (topic, input = null) => { if (released) return Promise.reject(new Error('READ_VIEW_RELEASED')); return this.request('view.query', [id, topic, input]) },
      readEvents: evOptions => { if (released) return Promise.reject(new Error('READ_VIEW_RELEASED')); return this.request('view.events', [id, evOptions ?? {}]) },
      release: () => { if (releasing !== undefined) return releasing; released = true; this.#ownedViews.delete(id); return releasing = this.request<void>('view.release', [id]) },
    }
  }

  get operations() {
    const session = this
    return {
      async retry(id: string): Promise<WorkerApplicationOperation> { const value = await session.request<OperationIds>('operation.retry', [id]); return new WorkerApplicationOperation(value.id, value.operationId, session, value.stored) },
      async get(id: string): Promise<WorkerApplicationOperation | null> { const value = await session.request<OperationIds | null>('operation.get', [id]); return value === null ? null : new WorkerApplicationOperation(value.id, value.operationId, session, value.stored) },
      subscribe: (options: { readonly operationId: string; readonly signal?: AbortSignal }): AsyncIterable<OperationInspection> => observeOperation(session, options),
    }
  }

  onFacts(listener: () => void): () => void { this.#facts.add(listener); return () => { this.#facts.delete(listener) } }
  onStatus(listener: (status: SessionStatus) => void): () => void { this.#statuses.add(listener); listener(this.status); return () => { this.#statuses.delete(listener) } }
  onChange(listener: (change: ApplicationChange) => void): () => void { this.#changes.add(listener); return () => { this.#changes.delete(listener) } }

  async *changes(options: { readonly signal?: AbortSignal } = {}): AsyncIterable<ApplicationChange> {
    const signal = options.signal === undefined ? this.signal : AbortSignal.any([this.signal, options.signal]), queue: ApplicationChange[] = []; let wake: (() => void) | undefined
    const stop = this.onChange(value => { queue.splice(0, queue.length, value); wake?.() }), abort = (): void => { wake?.() }; signal.addEventListener('abort', abort)
    try { while (!signal.aborted) { if (queue.length === 0) await new Promise<void>(resolve => { wake = resolve }); while (queue.length > 0 && !signal.aborted) yield queue.shift()! } } finally { stop(); signal.removeEventListener('abort', abort) }
  }

  endpoints(): Promise<readonly (InlineApplicationEndpointBinding & { readonly state: 'active' | 'suspended' })[]> { return this.request('endpoints.list', []) }
  readonly groups: ForwardedOwnerNamespace<'groups'> = forwardedNamespace(this, 'groups')
  readonly authority: ForwardedOwnerNamespace<'authority'> = forwardedNamespace(this, 'authority')
  readonly outbox: ForwardedOwnerNamespace<'outbox'> = forwardedNamespace(this, 'outbox')
  readonly observations: ForwardedOwnerNamespace<'observations'> = forwardedNamespace(this, 'observations')
  readonly admission: ForwardedOwnerNamespace<'admission'> = forwardedNamespace(this, 'admission')

  readonly extensions = {
    call: <T = unknown>(name: string, args: readonly unknown[] = [], options: WaitOptions = {}): Promise<T> => this.request('extension.call', [name, args], options),
    subscribe: (listener: (value: unknown) => void): (() => void) => { this.#extensions.add(listener); return () => { this.#extensions.delete(listener) } },
  }

  readonly signals = {
    delivery: 'application' as const,
    send: (topic: string, payload: SignalPayload, options: SignalSendOptions = {}): Promise<EphemeralSignal> => { const { signal, ...rest } = options; return this.request('signals.send', [topic, payload, rest], signal === undefined ? {} : { signal }) },
    subscribe: (options: SignalSubscribeOptions = {}): AsyncIterable<EphemeralSignal> => {
      const session = this
      return {
        async *[Symbol.asyncIterator](): AsyncIterator<EphemeralSignal> {
          const { signal, ...rest } = options
          const id = await session.request<string>('signals.open', [rest], signal === undefined ? {} : { signal })
          try {
            while (true) {
              let next: EphemeralSignal | null
              try {
                next = await session.request<EphemeralSignal | null>('signals.next', [id], signal === undefined ? { timeoutMs: 120_000 } : { signal, timeoutMs: 120_000 })
              } catch (err) {
                if (err instanceof Error && err.message === 'ENDPOINT_REQUEST_TIMEOUT' && signal?.aborted !== true) continue
                throw err
              }
              if (next === null) return
              yield next
            }
          } finally { void session.request('signals.close', [id]).catch(() => undefined) }
        },
      }
    },
  }

  readonly content = {
    stage: async (options: { readonly bytes: number; readonly mediaType?: string }): Promise<ContentUpload> => {
      const id = await this.request<string>('content.stage', [options])
      return {
        id,
        write: (index, bytes) => this.request('upload.write', [id, index, bytes]),
        progress: () => this.request('upload.progress', [id]),
        commit: () => this.request('upload.commit', [id]),
        discard: () => this.request('upload.discard', [id]),
      }
    },
    retain: (reference: ContentReference, options: { readonly signal?: AbortSignal } = {}): Promise<ContentRetention> => this.request('content.retain', [reference], options),
    retention: (reference: ContentReference, options: { readonly signal?: AbortSignal } = {}): Promise<readonly ContentRetention[]> => this.request('content.retention', [reference], options),
    retained: (reference: ContentReference): Promise<readonly ContentRetention[]> => this.request('content.retained', [reference]),
    /** Same contract as `ApplicationContent.put`. */
    put: ((input: ContentPutInput, options: ContentPutOptions = {}): Promise<BlobReference> => this.#putContent(input, options)) as ApplicationContent['put'],
    /** Same contract as `ApplicationContent.get`. */
    get: ((target: BlobReference | string, options: ContentGetOptions & { readonly stream?: boolean } = {}): Promise<Uint8Array | null> | AsyncIterable<Uint8Array> => {
      const { stream, ...rest } = options
      return stream === true ? this.#streamContent(target, rest) : this.#getContent(target, rest)
    }) as ApplicationContent['get'],
    has: (target: BlobReference | string): Promise<boolean> => isPrivateContentReference(target)
      ? this.request('content.has', [target])
      : this.request('content.hasBlob', [typeof target === 'string' ? target : target.hash]),
    discard: (target: BlobReference | string): Promise<void> => isPrivateContentReference(target)
      ? this.request('content.discard', [target])
      : this.request('content.deleteBlob', [typeof target === 'string' ? target : target.hash]),
  }

  #readContent(reference: ContentReference, options: { readonly signal?: AbortSignal } = {}): AsyncIterable<Uint8Array> {
    const session = this
    return {
      async *[Symbol.asyncIterator](): AsyncIterator<Uint8Array> {
        const id = await session.request<string>('content.openRead', [reference], options)
        try {
          while (true) {
            const chunk = await session.request<Uint8Array | null>('content.next', [id], options)
            if (chunk === null) return
            yield chunk
          }
        } finally { void session.request('content.cancel', [id]).catch(() => undefined) }
      },
    }
  }

  /** Upload bytes chunk by chunk to the owner, then commit them with `commit` (`content.blobCommitWrite` / `...Private`). */
  async #uploadBlob<T>(bytes: Uint8Array, commit: (id: string) => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_BLOB_BYTES) throw new Error('CONTENT_RANGE_INVALID')
    const reqOptions = signal === undefined ? {} : { signal }
    const id = await this.request<string>('content.blobOpenWrite', [bytes.byteLength], reqOptions)
    try {
      for (let offset = 0; offset < bytes.byteLength; offset += CONTENT_CHUNK_BYTES) {
        const chunk = Uint8Array.from(bytes.subarray(offset, Math.min(bytes.byteLength, offset + CONTENT_CHUNK_BYTES)))
        await this.request('content.blobWriteChunk', [id, offset / CONTENT_CHUNK_BYTES, chunk], reqOptions)
      }
      return await commit(id)
    } catch (error) {
      void this.request('content.blobAbortWrite', [id]).catch(() => undefined)
      throw error
    }
  }

  async #getBlob(hash: string, options: BlobGetOptions = {}): Promise<Uint8Array | null> {
    const { signal, ...rest } = options
    const reqOptions = signal === undefined ? {} : { signal }
    const opened = await this.request<{ readonly id: string; readonly bytes: number } | null>('content.blobOpenRead', [hash, rest], reqOptions)
    if (opened === null) return null
    const result = new Uint8Array(opened.bytes)
    let offset = 0
    try {
      while (offset < opened.bytes) {
        const chunk = await this.request<Uint8Array | null>('content.blobNextChunk', [opened.id], reqOptions)
        if (chunk === null) break
        if (!(chunk instanceof Uint8Array) || chunk.byteLength === 0 || offset + chunk.byteLength > opened.bytes) throw new Error('CONTENT_CHUNK_SIZE_INVALID')
        result.set(chunk, offset)
        offset += chunk.byteLength
      }
      if (offset !== opened.bytes) throw new Error('CONTENT_INCOMPLETE')
      return result
    } finally {
      void this.request('content.blobCloseRead', [opened.id]).catch(() => undefined)
    }
  }

  async #putContent(input: ContentPutInput, options: ContentPutOptions): Promise<BlobReference> {
    const ref = await this.#storeContent(input, options)
    if (isPrivateContentReference(ref) && options.durability !== 'peer-only') {
      await this.request('content.finishPut', [ref, options.durability ?? null, options.attachmentId ?? null], options.signal ? { signal: options.signal } : {})
    }
    return ref
  }

  async #storeContent(input: ContentPutInput, options: ContentPutOptions): Promise<BlobReference> {
    const visibility = options.visibility ?? 'private'
    const mediaType = options.mediaType ?? 'application/octet-stream'
    const signal = options.signal
    let bytes: Uint8Array
    if (input instanceof Uint8Array) {
      bytes = input
    } else if (visibility === 'private' && options.totalBytes !== undefined && options.deduplicate !== true) {
      if (options.group !== undefined && options.group !== 'default') throw new Error('CONTENT_GROUP_REQUIRES_DEDUPLICATE')
      return putContentChunks(this.content, input, options.totalBytes, { mediaType, ...(signal === undefined ? {} : { signal }) })
    } else {
      bytes = await collectContentChunks(input, visibility === 'public' ? MAX_BLOB_BYTES : MAX_CONTENT_BYTES, signal)
    }
    if (visibility === 'public') {
      const info = await this.#uploadBlob(bytes, id => this.request<BlobInfo>('content.blobCommitWrite', [id], signal === undefined ? {} : { signal }), signal)
      return { profile: 'chronolog-blob-v2', visibility: 'public', hash: info.hash, bytes: info.bytes, mediaType }
    }
    if (options.deduplicate === true) {
      const group = options.group === undefined || options.group === 'default' ? null : options.group
      return this.#uploadBlob(bytes, id => this.request<ContentReference>('content.blobCommitPrivate', [id, mediaType, group, options.releaseKey ?? null], signal === undefined ? {} : { signal }), signal)
    }
    if (options.group !== undefined && options.group !== 'default') throw new Error('CONTENT_GROUP_REQUIRES_DEDUPLICATE')
    return putContentBytes(this.content, bytes, { mediaType, ...(signal === undefined ? {} : { signal }) })
  }

  async #getContent(target: BlobReference | string, options: ContentGetOptions): Promise<Uint8Array | null> {
    if (typeof target === 'string') return this.#getBlob(target, options)
    if (isPublicBlobReference(target)) {
      return this.#getBlob(target.hash, { ...options, expectedBytes: options.expectedBytes ?? target.bytes })
    }
    if (isPrivateContentReference(target)) {
      try {
        return await readContentBytes({ read: (ref, opts) => this.#readContent(ref, opts) }, target, {
          maxBytes: options.maxBytes ?? target.bytes,
          ...(options.signal === undefined ? {} : { signal: options.signal }),
        })
      } catch (error) {
        if (error instanceof Error && (error.message === 'CONTENT_MANIFEST_MISSING' || error.message === 'CONTENT_CHUNK_MISSING')) {
          return null
        }
        throw error
      }
    }
    throw new Error('CONTENT_REFERENCE_INVALID')
  }

  async *#streamContent(target: BlobReference | string, options: ContentGetOptions): AsyncIterable<Uint8Array> {
    if (isPrivateContentReference(target)) {
      if (options.maxBytes !== undefined && target.bytes > options.maxBytes) throw new Error('CONTENT_READ_LIMIT_EXCEEDED')
      yield* this.#readContent(target, options.signal === undefined ? {} : { signal: options.signal })
      return
    }
    const bytes = await this.#getContent(target, options)
    if (bytes === null) throw new Error('CONTENT_BLOB_MISSING')
    for (let offset = 0; offset < bytes.byteLength; offset += CONTENT_CHUNK_BYTES) yield bytes.subarray(offset, Math.min(bytes.byteLength, offset + CONTENT_CHUNK_BYTES))
  }

  #detach(error: unknown): void {
    if (this.#attachmentState === 'detached') return
    this.#attachmentState = 'detached'
    clearInterval(this.#heartbeat)
    this.#lifetime.abort(error)
    for (const pending of this.#pending.values()) { clearTimeout(pending.timer); pending.cleanup(); pending.reject(error) }
    this.#pending.clear()
    this.#endpoint.removeEventListener('message', this.#receive)
    const physical = this.#endpoint as unknown as EventTarget & { off?(type: string, listener: () => void): void }
    physical.removeEventListener('close', this.#physicalClose)
    physical.removeEventListener('messageerror', this.#physicalClose)
    physical.off?.('close', this.#physicalClose)
    physical.off?.('messageerror', this.#physicalClose)
    this.#status = { ...this.#status, canAuthor: false, phase: 'closed', database: 'closed' }
    for (const listener of this.#statuses) { try { listener(this.status) } catch { /* ignore */ } }
  }

  async close(): Promise<void> {
    if (this.#attachmentState === 'detached') return
    try { await this.request('close', [], { timeoutMs: 2000 }) } catch { /* ignore */ }
    this.#detach(new Error('ENDPOINT_CLOSED'))
    this.#endpoint.close?.()
  }
}

for (const method of Object.keys(OWNER_FORWARDED_METHODS) as OwnerForwardedMethodName[]) {
  if (method.includes('.')) continue
  Object.defineProperty(WorkerApplicationSession.prototype, method, {
    configurable: true,
    writable: true,
    value(this: WorkerApplicationSession, ...args: readonly unknown[]): Promise<unknown> { return callForwarded(this, method, args) },
  })
}

export async function connectApplicationOwner(
  endpoint: ApplicationWorkerEndpoint & { start?(): void },
  options: { readonly applicationId: string; readonly context?: InlineApplicationEndpointContext; readonly heartbeat?: boolean },
): Promise<WorkerApplicationSession> {
  endpoint.start?.()
  const session = new WorkerApplicationSession(endpoint)
  try {
    await session.initialize(options)
    return session
  } catch (error) {
    await session.close()
    throw error
  }
}
