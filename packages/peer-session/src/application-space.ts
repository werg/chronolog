import { assertInterpretationRef, bytesToHex, genesisLogId } from '@chronolog/protocol'
import { AtomicStoreDomain, type BytesStore } from '@chronolog/records'
import type { ApplicationTransactionRequest, ApplicationTransactionResult, ApplicationSpaceReadResult } from './application-transactions.js'
import type { ApplicationDevice } from './device.js'
import type { ApplicationSession, OpenApplicationSessionOptions } from './session.js'

export interface ApplicationLease {
  readonly session: ApplicationSession
  release(): Promise<void>
}
type SessionOptions = Omit<OpenApplicationSessionOptions, 'store' | 'device' | 'release' | 'logId'>
interface HostedApplication {
  readonly opening: Promise<ApplicationSession>
  readonly applicationId: string
  users: number
  readonly options: SessionOptions
  closing?: Promise<void>
}

/**
 * Independent genesis-scoped owners share physical CAS, storage and device infrastructure.
 * Sessions retain their own authority, queues, keys and lifetimes; a slow owner never holds
 * a space-wide execution lock. Opening is lazy and concurrent acquisitions share one owner.
 */
export class ApplicationSpace {
  readonly #store: BytesStore
  readonly #device: ApplicationDevice
  readonly #sessions = new Map<string, HostedApplication>()
  readonly #transactions: AtomicStoreDomain | null
  #closed = false
  constructor(options: { readonly store: BytesStore; readonly device: ApplicationDevice; readonly transactionDomain?: string }) {
    this.#store = options.store
    this.#device = options.device
    if (options.transactionDomain !== undefined && (options.store.latestChangeSeq === undefined || options.store.readChangesSince === undefined)) throw new Error('APPLICATION_TRANSACTION_CHANGE_FEED_REQUIRED')
    this.#transactions = options.transactionDomain === undefined ? null : new AtomicStoreDomain(options.store, options.transactionDomain, { keyspace: 'shared' })
  }
  async acquire(logId: string, options: SessionOptions = {}): Promise<ApplicationLease> {
    if (this.#closed) throw new Error('APPLICATION_SPACE_CLOSED')
    assertInterpretationRef(logId, 'owner-log')
    if (options.genesis !== undefined && bytesToHex(genesisLogId(options.genesis)) !== logId) throw new Error('APPLICATION_SPACE_GENESIS_MISMATCH')
    const applicationId = options.applicationId ?? logId
    let hosted = this.#sessions.get(logId)
    if (hosted?.closing !== undefined) { await hosted.closing; return this.acquire(logId, options) }
    if (hosted !== undefined) for (const key of Object.keys(options) as (keyof SessionOptions)[]) {
      if (key !== 'genesis' && key !== 'applicationId' && options[key] !== hosted.options[key]) throw new Error('APPLICATION_SPACE_OPTIONS_CONFLICT')
    }
    if (hosted !== undefined && hosted.applicationId !== applicationId) throw new Error('APPLICATION_SPACE_ALIAS_CONFLICT')
    if (hosted === undefined) {
      const opening = import('./session.js').then(({ ApplicationSession }) =>
        ApplicationSession.open({ ...options, logId, applicationId, store: this.#store, device: this.#device, release: () => undefined }))
      hosted = { opening, applicationId, users: 0, options: { ...options } }
      this.#sessions.set(logId, hosted)
      const captured = hosted
      void opening.catch(() => { if (this.#sessions.get(logId) === captured) this.#sessions.delete(logId) })
    }
    hosted.users++
    const captured = hosted
    let session: ApplicationSession
    try { session = await hosted.opening } catch (error) { hosted.users--; throw error }
    if (this.#closed) { await session.close(); throw new Error('APPLICATION_SPACE_CLOSED') }
    let released = false
    return Object.freeze({ session, release: async () => {
      if (released) return
      released = true
      captured.users--
      if (captured.users === 0 && this.#sessions.get(logId) === captured) {
        captured.closing = session.close().finally(() => { if (this.#sessions.get(logId) === captured) this.#sessions.delete(logId) })
        await captured.closing
      }
    } })
  }
  /** Pin this domain into every participating log's on-log quorum configuration. */
  get transactionDomain(): string {
    if (this.#transactions === null) throw new Error('APPLICATION_TRANSACTION_DOMAIN_REQUIRED')
    return this.#transactions.id
  }
  async #withOwners<T>(owners: readonly string[], work: (host: { domain: AtomicStoreDomain; signer: ApplicationDevice['identity']; owners: readonly ApplicationSession[] }) => Promise<T>): Promise<T> {
    if (this.#transactions === null) throw new Error('APPLICATION_TRANSACTION_DOMAIN_REQUIRED')
    if (owners.length < 2 || owners.length > 32 || new Set(owners).size !== owners.length) throw new Error('APPLICATION_TRANSACTION_OWNERS_INVALID')
    const leases: ApplicationLease[] = []
    try {
      for (const owner of [...owners].sort()) leases.push(await this.acquire(owner))
      return await work({ domain: this.#transactions, signer: this.#device.identity, owners: leases.map(lease => lease.session) })
    } finally { await Promise.all(leases.map(lease => lease.release())) }
  }
  async commitSettlement(request: ApplicationTransactionRequest): Promise<ApplicationTransactionResult> {
    const { commitApplicationSettlement } = await import('./application-transactions.js')
    return this.#withOwners(request.owners, host => commitApplicationSettlement(host, request))
  }
  async readSettled(owners: readonly string[]): Promise<ApplicationSpaceReadResult> {
    if (this.#transactions === null) throw new Error('APPLICATION_TRANSACTION_DOMAIN_REQUIRED')
    if (owners.length < 2 || owners.length > 32 || new Set(owners).size !== owners.length) throw new Error('APPLICATION_TRANSACTION_OWNERS_INVALID')
    const { readApplicationSettlement } = await import('./application-transactions.js'), leases: ApplicationLease[] = []
    let retained = false
    try {
      for (const owner of [...owners].sort()) leases.push(await this.acquire(owner))
      const result = await readApplicationSettlement({ domain: this.#transactions, signer: this.#device.identity, owners: leases.map(lease => lease.session) })
      if (result.kind !== 'settled') return result
      retained = true
      let released = false
      return { kind: 'settled', capture: Object.freeze({ ...result.capture, release: async () => {
        if (released) return
        released = true
        try { await result.capture.release() } finally { await Promise.all(leases.map(lease => lease.release())) }
      } }) }
    } finally { if (!retained) await Promise.all(leases.map(lease => lease.release())) }
  }
  get openOwners(): readonly string[] { return Object.freeze([...this.#sessions.keys()].sort()) }
  async close(): Promise<void> {
    if (this.#closed) return
    this.#closed = true
    const hosted = [...this.#sessions.values()]
    this.#sessions.clear()
    const results = await Promise.allSettled(hosted.map(async item => (await item.opening).close()))
    const errors: unknown[] = []
    for (const result of results) if (result.status === 'rejected') errors.push(result.reason as unknown)
    if (errors.length > 0) throw new AggregateError(errors, 'APPLICATION_SPACE_CLOSE_FAILED')
  }
}
