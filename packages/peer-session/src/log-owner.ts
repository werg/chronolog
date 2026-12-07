/**
 * Serve a `LogApplicationSession` over a message port, and the client that uses it from another
 * realm (a browser tab talking to its Worker, a host process talking to a child). The owner side
 * holds the session; the client keeps a copy of every topic state, the members' grants and the
 * status, updated by events, so reads stay synchronous and writes are one round trip.
 */
import type { AuthorityRole, InviteRegister } from './datalog-authority.js'
import type { BlobReference, ContentGetOptions, ContentPutOptions } from './content.js'
import type {
  LogApplicationSession,
  LogApplicationStatus,
  LogInvitation,
  LogJoin,
  LogMaterialized,
  LogMember,
  LogSubmission,
} from './log-application.js'

/** The part of a `MessagePort` (or Worker, or worker scope) the protocol needs. */
export interface LogOwnerPort {
  postMessage(message: unknown): void
  addEventListener(type: 'message', listener: (event: MessageEvent) => void): void
  removeEventListener(type: 'message', listener: (event: MessageEvent) => void): void
  start?(): void
}

export const LOG_OWNER_PROTOCOL = 'chronolog/log-owner/v1'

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
  readonly grants: Readonly<Record<string, readonly string[]>>
  readonly status: LogApplicationStatus
}

type OwnerMessage =
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly id: number; readonly ok: true; readonly value: unknown }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly id: number; readonly ok: false; readonly code: string; readonly message: string }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'change'; readonly topics: Readonly<Record<string, unknown>>; readonly grants: Readonly<Record<string, readonly string[]>> }
  | { readonly protocol: typeof LOG_OWNER_PROTOCOL; readonly event: 'status'; readonly status: LogApplicationStatus }

/** Which methods an attachment may call: reads only, or reads and writes, or everything. */
export type LogOwnerAccess = 'read' | 'write' | 'admin'

const READ_METHODS = new Set(['snapshot', 'query', 'members', 'invites', 'finalized', 'content.get', 'content.has', 'content.isPinned', 'sync'])
const WRITE_METHODS = new Set([...READ_METHODS, 'submit', 'content.put', 'content.pin', 'content.unpin', 'setOnline', 'join'])

function topicsOf(session: LogApplicationSession, names?: readonly string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  const all = names ?? session.genesis.domains.flatMap(d => d.topics)
  for (const t of all) out[t] = session.topic(t) ?? null
  return out
}

function grantsOf(session: LogApplicationSession): Record<string, readonly string[]> {
  return { ...(session.session.authority?.grants(Number.MAX_SAFE_INTEGER) ?? {}) }
}

/**
 * Serve `session` on `port` until the returned function runs (or the session closes). Operations
 * a client submits are kept so it can wait for them to settle.
 */
export function serveLogApplication(session: LogApplicationSession, port: LogOwnerPort, options: { readonly access?: LogOwnerAccess } = {}): () => void {
  const access = options.access ?? 'admin'
  const allowed = (method: string) => access === 'admin' || (access === 'write' ? WRITE_METHODS : READ_METHODS).has(method)
  const operations = new Map<string, Awaited<ReturnType<LogApplicationSession['submit']>>>()
  const post = (m: OwnerMessage) => {
    try {
      port.postMessage(m)
    } catch {
      // The other side is gone
    }
  }
  const methods: Record<string, (...args: never[]) => unknown> = {
    snapshot: (): Snapshot => ({ logId: session.logId, publicKeyHex: session.publicKeyHex, topics: topicsOf(session), grants: grantsOf(session), status: session.status }),
    query: (topic: string, input: unknown) => session.query(topic, input),
    submit: async (submission: LogSubmission) => {
      const op = await session.submit(submission)
      operations.set(op.id, op)
      if (operations.size > 1024) operations.delete(operations.keys().next().value!)
      return { id: op.id, local: await op.materialized() }
    },
    finalized: async (id: string): Promise<LogMaterialized> => {
      const op = operations.get(id)
      if (op === undefined) throw Object.assign(new Error('LOG_OPERATION_UNKNOWN'), { code: 'LOG_OPERATION_UNKNOWN' })
      return op.finalized()
    },
    members: () => session.members(),
    invites: () => session.invites(),
    createInvite: (params: { role: AuthorityRole; maxUses?: number; expiresAtMs?: number }) => session.createInvite(params),
    revokeInvite: (inviteId: string) => session.revokeInvite(inviteId),
    join: (how: LogJoin) => session.join(how),
    admitMember: (params: { principalHex: string; role: AuthorityRole; accountId?: string }) => session.admitMember(params),
    removeMember: (principalHex: string) => session.removeMember(principalHex),
    sync: () => session.sync(),
    setOnline: (online: boolean) => session.setOnline(online),
    'content.put': (bytes: Uint8Array, putOptions?: ContentPutOptions) => session.content.put(bytes, putOptions),
    'content.get': (target: BlobReference | string, getOptions?: ContentGetOptions) => session.content.get(target, getOptions),
    'content.has': (target: BlobReference | string) => session.content.has(target),
    'content.pin': (target: BlobReference | string) => session.content.pin(target),
    'content.unpin': (target: BlobReference | string) => session.content.unpin(target),
    'content.isPinned': (target: BlobReference | string) => session.content.isPinned(target),
  }
  const onMessage = (event: MessageEvent) => {
    const req = event.data as Request | null
    if (req === null || typeof req !== 'object' || req.protocol !== LOG_OWNER_PROTOCOL || typeof req.id !== 'number' || typeof req.method !== 'string') return
    const fn = Object.hasOwn(methods, req.method) ? methods[req.method] : undefined
    if (fn === undefined || !allowed(req.method)) {
      post({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: false, code: 'LOG_OWNER_METHOD_REFUSED', message: `${req.method} is not available here` })
      return
    }
    void (async () => {
      try {
        const value = await (fn as (...a: readonly unknown[]) => unknown)(...(Array.isArray(req.args) ? (req.args as readonly unknown[]) : []))
        post({ protocol: LOG_OWNER_PROTOCOL, id: req.id, ok: true, value })
      } catch (err) {
        const code = (err as { code?: unknown } | null)?.code
        post({
          protocol: LOG_OWNER_PROTOCOL,
          id: req.id,
          ok: false,
          code: typeof code === 'string' ? code : 'LOG_OWNER_ERROR',
          message: err instanceof Error ? err.message : String(err),
        })
      }
    })()
  }
  port.addEventListener('message', onMessage)
  port.start?.()
  const stopChange = session.onChange(topics => post({ protocol: LOG_OWNER_PROTOCOL, event: 'change', topics: topicsOf(session, topics), grants: grantsOf(session) }))
  const stopStatus = session.onStatus(status => post({ protocol: LOG_OWNER_PROTOCOL, event: 'status', status }))
  return () => {
    port.removeEventListener('message', onMessage)
    stopChange()
    stopStatus()
  }
}

/** A submitted write as a client sees it. */
export interface RemoteLogOperation {
  readonly id: string
  materialized(): Promise<LogMaterialized>
  finalized(): Promise<LogMaterialized>
}

/** The client of a served session: the same reads and writes as `LogApplicationSession`. */
export interface RemoteLogApplication {
  readonly logId: string
  readonly publicKeyHex: string
  topic<T = unknown>(name: string): T | undefined
  query<T = unknown>(topic: string, input: unknown): Promise<T>
  onChange(listener: (topics: readonly string[]) => void): () => void
  submit(submission: LogSubmission): Promise<RemoteLogOperation>
  command(topic: string, name: string, input: unknown): Promise<RemoteLogOperation>
  can(capability: string, principalHex?: string): boolean
  isAdministrator(principalHex?: string): boolean
  isWriter(principalHex?: string): boolean
  isReader(principalHex?: string): boolean
  isMember(principalHex?: string): boolean
  members(): Promise<readonly LogMember[]>
  invites(): Promise<readonly (InviteRegister & { readonly inviteId: string })[]>
  createInvite(params: { readonly role: AuthorityRole; readonly maxUses?: number; readonly expiresAtMs?: number }): Promise<LogInvitation>
  revokeInvite(inviteId: string): Promise<void>
  join(how: LogJoin): Promise<void>
  admitMember(params: { readonly principalHex: string; readonly role: AuthorityRole; readonly accountId?: string }): Promise<void>
  removeMember(principalHex: string): Promise<void>
  readonly content: {
    put(bytes: Uint8Array, options?: ContentPutOptions): Promise<BlobReference>
    get(target: BlobReference | string, options?: ContentGetOptions): Promise<Uint8Array | null>
    has(target: BlobReference | string): Promise<boolean>
    pin(target: BlobReference | string): Promise<void>
    unpin(target: BlobReference | string): Promise<void>
    isPinned(target: BlobReference | string): Promise<boolean>
  }
  readonly status: LogApplicationStatus
  onStatus(listener: (status: LogApplicationStatus) => void): () => void
  sync(): Promise<void>
  setOnline(online: boolean): Promise<void>
  close(): void
}

/** Connect to a session served on `port`; resolves once the first snapshot arrived. */
export async function connectLogApplication(port: LogOwnerPort, options: { readonly timeoutMs?: number } = {}): Promise<RemoteLogApplication> {
  let nextId = 1
  let closed = false
  const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>()
  let topics: Record<string, unknown> = {}
  let grants: Readonly<Record<string, readonly string[]>> = {}
  let status: LogApplicationStatus
  const changeListeners = new Set<(topics: readonly string[]) => void>()
  const statusListeners = new Set<(status: LogApplicationStatus) => void>()

  const onMessage = (event: MessageEvent) => {
    const m = event.data as OwnerMessage | null
    if (m === null || typeof m !== 'object' || m.protocol !== LOG_OWNER_PROTOCOL) return
    if ('event' in m) {
      if (m.event === 'change') {
        topics = { ...topics, ...m.topics }
        grants = m.grants
        const names = Object.keys(m.topics)
        for (const l of changeListeners) l(names)
      } else {
        status = m.status
        for (const l of statusListeners) l(status)
      }
      return
    }
    const p = pending.get(m.id)
    if (p === undefined) return
    pending.delete(m.id)
    if (m.ok) p.resolve(m.value)
    else p.reject(Object.assign(new Error(m.message), { code: m.code }))
  }
  port.addEventListener('message', onMessage)
  port.start?.()

  const call = <T>(method: string, ...args: unknown[]): Promise<T> => {
    if (closed) return Promise.reject(Object.assign(new Error('LOG_OWNER_CLOSED'), { code: 'LOG_OWNER_CLOSED' }))
    const id = nextId++
    return new Promise<T>((resolve, reject) => {
      pending.set(id, { resolve: resolve as (v: unknown) => void, reject })
      port.postMessage({ protocol: LOG_OWNER_PROTOCOL, id, method, args } satisfies Request)
    })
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
  grants = first.grants
  status = first.status

  const operation = (res: { id: string; local: LogMaterialized }): RemoteLogOperation => ({
    id: res.id,
    materialized: () => Promise.resolve(res.local),
    finalized: () => call<LogMaterialized>('finalized', res.id),
  })
  const can = (capability: string, principalHex: string = first.publicKeyHex) => (grants[principalHex] ?? []).includes(capability)

  return {
    logId: first.logId,
    publicKeyHex: first.publicKeyHex,
    topic: <T>(name: string) => topics[name] as T | undefined,
    query: <T>(topic: string, input: unknown) => call<T>('query', topic, input),
    onChange(listener) {
      changeListeners.add(listener)
      return () => changeListeners.delete(listener)
    },
    submit: async submission => operation(await call('submit', submission)),
    command: async (topic, name, input) => operation(await call('submit', { updates: [{ topic, command: name, input }] })),
    can,
    isAdministrator: p => can('admin', p),
    isWriter: p => can('write', p),
    isReader: p => can('read', p),
    isMember: (p = first.publicKeyHex) => (grants[p]?.length ?? 0) > 0,
    members: () => call('members'),
    invites: () => call('invites'),
    createInvite: params => call('createInvite', params),
    revokeInvite: inviteId => call('revokeInvite', inviteId),
    join: how => call('join', how),
    admitMember: params => call('admitMember', params),
    removeMember: principalHex => call('removeMember', principalHex),
    content: {
      put: (bytes, putOptions) => call('content.put', bytes, putOptions),
      get: (target, getOptions) => call('content.get', target, getOptions),
      has: target => call('content.has', target),
      pin: target => call('content.pin', target),
      unpin: target => call('content.unpin', target),
      isPinned: target => call('content.isPinned', target),
    },
    get status() {
      return status
    },
    onStatus(listener) {
      statusListeners.add(listener)
      return () => statusListeners.delete(listener)
    },
    sync: () => call('sync'),
    setOnline: online => call('setOnline', online),
    close() {
      closed = true
      port.removeEventListener('message', onMessage)
      for (const p of pending.values()) p.reject(Object.assign(new Error('LOG_OWNER_CLOSED'), { code: 'LOG_OWNER_CLOSED' }))
      pending.clear()
    },
  }
}
