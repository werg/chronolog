/**
 * Which of a log's hosts this device talks to: the one the log was opened at, for as long as it answers and has the log. Loaded as soon
 * as the log has another, never when it is needed: the host that went may be the one that serves this code.
 */
import type { HostWatch } from './at-host.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'
import { errorMessage } from './log-session-wire-limits.js'

/** How long a host may take to answer before the others are asked. */
export const HOST_PATIENCE_MS = 4_000
/** How often a device that is at another host looks for the one it was opened at. */
export const HOST_BACK_MS = 300_000
/** How often in a row a host that answers may fail what is asked of it. */
const FAILURES = 3

export interface LogHostsOptions {
  /** Addresses where the log can be too, before this device has read which ones it lists (`hosts`), such as those that an invitation names. */
  readonly also?: readonly string[]
  /** `HOST_PATIENCE_MS`. */
  readonly patienceMs?: number
}

/** What `host` says of itself. One that doesn't answer within `patienceMs` is out: a call that asks for much may take longer, this one doesn't. */
export async function infoInTime(host: LogServiceApi, patienceMs = HOST_PATIENCE_MS): Promise<Awaited<ReturnType<LogServiceApi['info']>>> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([host.info(), new Promise<never>((_, reject) => { timer = setTimeout(() => { reject(new Error('HOST_SILENT: it gives no answer')) }, patienceMs) })])
  } finally { clearTimeout(timer) }
}

export class HostChoice implements HostWatch {
  readonly patienceMs: number
  readonly #session: LogSession
  readonly #first: LogServiceApi
  readonly #also: readonly string[]
  readonly #apis = new Map<string, LogServiceApi>()
  /** The one in use. */
  #here: LogServiceApi
  /** Those that failed since one last answered. */
  readonly #failed = new Set<LogServiceApi>()
  #failures = 0
  #leftAtMs = 0
  /** The one to go to, where the one in use kept silent. */
  #next: LogServiceApi | null = null
  #asking = false

  constructor(session: LogSession, first: LogServiceApi, { also = [], patienceMs = HOST_PATIENCE_MS }: LogHostsOptions = {}) {
    this.#session = session
    this.#first = this.#here = first
    this.#also = also
    this.patienceMs = patienceMs
  }

  /** The hosts of the log that aren't in use and haven't failed since, the one it was opened at first and then as the log lists them. */
  #others(): readonly LogServiceApi[] {
    const listed = this.#session.hosts, urls = listed.length > 0 ? listed : this.#also
    const all = [this.#first, ...urls.filter(url => url !== this.#first.url).map(url => {
      let api = this.#apis.get(url)
      if (api === undefined) this.#apis.set(url, api = this.#first.at!(url))
      return api
    })]
    return all.filter(api => api !== this.#here && !this.#failed.has(api))
  }

  #answers(host: LogServiceApi): Promise<boolean> { return infoInTime(host, this.patienceMs).then(() => true, () => false) }

  /** The first of the others that answers, or null. */
  async #answering(): Promise<LogServiceApi | null> {
    const others = this.#others(), there = await Promise.all(others.map(host => this.#answers(host)))
    return others.find((_, i) => there[i]) ?? null
  }

  #go(host: LogServiceApi): void {
    if (this.#here === this.#first) this.#leftAtMs = this.#session.nowMs()
    this.#here = host
    this.#next = null
    this.#failures = 0
    this.#session.useHost(host)
  }

  silent(): void {
    if (this.#asking) return
    this.#asking = true
    void Promise.all([this.#answers(this.#here), this.#answering()]).then(([here, next]) => {
      if (here || next === null) return
      this.#next = next
      this.#session.leaveHost()
    }).finally(() => { this.#asking = false })
  }

  /** The host in use served what was asked. One that isn't the first is left again once that one is back. */
  async served(): Promise<boolean> {
    this.#failed.clear()
    this.#failures = 0
    if (this.#here === this.#first || this.#session.nowMs() - this.#leftAtMs < HOST_BACK_MS) return false
    this.#leftAtMs = this.#session.nowMs()
    if (!await this.#answers(this.#first)) return false
    this.#go(this.#first)
    return true
  }

  /** The host in use failed with `err`. Whether this device is at another now. */
  async failed(err: unknown): Promise<boolean> {
    if ((err as { status?: unknown } | null)?.status === 429) return false
    const here = this.#here, lacks = /^(?:LOG_NOT_FOUND|LOG_GONE|HOST_LEFT)\b/u.test(errorMessage(err))
    if (!lacks && ++this.#failures < FAILURES && await this.#answers(here)) return this.#here !== here
    const next = this.#next ?? await this.#answering()
    // Something else that failed has brought it there meanwhile
    if (this.#here !== here) return true
    // None of them: it stays here, and with the next failure all of them are asked again
    if (next === null) { this.#failed.clear(); return false }
    this.#failed.add(this.#here)
    this.#go(next)
    return true
  }
}
