import { assertInterpretationRef, bytesToHex, genesisLogId } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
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
  #closed = false
  constructor(options: { readonly store: BytesStore; readonly device: ApplicationDevice }) {
    this.#store = options.store
    this.#device = options.device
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
