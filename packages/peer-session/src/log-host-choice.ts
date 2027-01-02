/**
 * Which of a log's hosts this device talks to: the one the log was opened at, for as long as it answers honestly and has the log.
 * Loaded as soon as the log has another, never when it is needed: the host that went may be the one that serves this code.
 */
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { HostWatch } from './at-host.js'
import type { HostFault, HostFaultKind } from './log-hosts.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'
import { errorMessage } from './log-session-wire-limits.js'

/** How long a host may take to answer before the others are asked. */
export const HOST_PATIENCE_MS = 4_000
/** How often a device that is at another host looks for the one it was opened at (only when the first was merely unreachable, never after a verified fault). */
export const HOST_BACK_MS = 300_000
/** How long after opening a multi-host session cross-checks other listed hosts in the background (`hosts.checkAfterMs`). */
export const HOST_CHECK_AFTER_MS = 30_000
/** How often in a row a host that answers may fail what is asked of it before switching on transient errors. */
const FAILURES = 3

export interface LogHostsOptions {
  /** Addresses where the log can be too, before this device has read which ones it lists (`hosts`), such as those that an invitation names. */
  readonly also?: readonly string[]
  /** `HOST_PATIENCE_MS`. */
  readonly patienceMs?: number
  /** How long after opening (in ms) a multi-host session cross-checks other listed hosts (`HOST_CHECK_AFTER_MS`); `false` disables the background timer. */
  readonly checkAfterMs?: number | false
}

/** Classify an error thrown while talking to a host into a verified `HostFaultKind`, or null for ordinary network/transient failures. */
export function hostFaultKindOf(err: unknown): HostFaultKind | null {
  const msg = errorMessage(err)
  if (/^(?:CHECKPOINT_(?:VOTES_INVALID|STATE_INVALID|CUT_INVALID|NOT_THIS_LOG|BUNDLE_UNAVAILABLE)|PATH_)/u.test(msg)) return 'wrong-root'
  if (/^(?:SESSION_GENESIS_MISMATCH|LOG_ENTRY_INVALID|LOG_PULL_INVALID|LOG_PAGE_STALLED|SUBMIT_ACK_MISMATCH|AUTHORITY_ENTRY_WITHOUT_BODY|CAS_NODE_HASH_MISMATCH|CONTENT_FETCH_RESPONSE_INVALID|CONTENT_FETCH_NO_PROGRESS|COMPARE_UNFINISHED)\b/u.test(msg)) return 'invalid-response'
  if (/^(?:LOG_SERVICE_TIMEOUT|HOST_STALLED)\b/u.test(msg)) return 'stalled'
  return null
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
  readonly #onFault: ((fault: HostFault) => Promise<void> | undefined) | undefined
  readonly #checkAfterMs: number | false | undefined
  readonly #scheduleCheck: ((afterMs: number) => void) | undefined
  readonly #apis = new Map<string, LogServiceApi>()
  /** The one in use. */
  #here: LogServiceApi
  /** Addresses that failed since one last answered. */
  readonly #failed = new Set<string>()
  /** Hosts caught serving wrong roots, withholding, lying, or selectively stalling: never preferred over clean hosts and never auto-returned to. */
  readonly #distrusted = new Set<string>()
  /** Writes refused by one host while another host remains to try: `factId -> Map<hostAddress, code>`. */
  readonly #refusedWrites = new Map<string, Map<string, string>>()
  /** Hosts that denied read access (`LOG_PRIVATE` / `REQUEST_UNAUTHORIZED`): cleared once read access succeeds or the device joins. */
  readonly #shutOutBy = new Set<string>()
  #failures = 0
  #leftAtMs = 0
  /** The one to go to, where the one in use kept silent. */
  #next: LogServiceApi | null = null
  #asking = false
  #checked = false

  constructor(
    session: LogSession,
    first: LogServiceApi,
    { also = [], patienceMs = HOST_PATIENCE_MS, checkAfterMs }: LogHostsOptions = {},
    onFault?: (fault: HostFault) => Promise<void> | undefined,
    scheduleCheck?: (afterMs: number) => void,
  ) {
    this.#session = session
    this.#first = this.#here = first
    this.#also = also
    this.#checkAfterMs = checkAfterMs
    this.#onFault = onFault
    this.#scheduleCheck = scheduleCheck
    this.patienceMs = patienceMs
  }

  #addressOf(api: LogServiceApi): string { return api.url ?? api.address }

  #apiFor(url: string): LogServiceApi {
    if (url === this.#first.url) return this.#first
    let api = this.#apis.get(url)
    if (api === undefined) this.#apis.set(url, api = this.#first.at!(url))
    return api
  }

  /** All known host APIs for this log in listed order, followed by any `also` addresses not yet in the authority list. */
  #allApis(): readonly LogServiceApi[] {
    const listed = this.#session.hosts
    const firstListed = listed.length === 0 || this.#first.url === undefined || listed.includes(this.#first.url)
    const urls = [...new Set([...listed, ...this.#also])]
    return [
      ...(firstListed ? [this.#first] : []),
      ...urls.filter(url => url !== this.#first.url).map(url => this.#apiFor(url)),
      ...(!firstListed ? [this.#first] : []),
    ]
  }

  /** Other known hosts besides the one in use, clean (non-distrusted) hosts first. */
  #others(exclude?: ReadonlySet<string>): readonly LogServiceApi[] {
    const hereAddr = this.#addressOf(this.#here)
    const candidates = this.#allApis().filter(api => {
      const addr = this.#addressOf(api)
      return addr !== hereAddr && !this.#failed.has(addr) && !(exclude?.has(addr))
    })
    const clean = candidates.filter(api => !this.#distrusted.has(this.#addressOf(api)))
    return clean.length > 0 ? clean : candidates
  }

  /** Whether another listed/known host besides the one currently in use exists and has not already failed this round. */
  hasOther(exclude?: ReadonlySet<string>): boolean { return this.#others(exclude).length > 0 }

  /** Record a write refusal from the active host; returns true while another host remains to try, else clears tracking. */
  writeRefused(_domain: string, factId: string, code: string): boolean {
    const refused = this.#refusedWrites.get(factId)
    if (!this.hasOther(refused === undefined ? undefined : new Set(refused.keys()))) {
      this.#refusedWrites.delete(factId)
      return false
    }
    let byHost = refused
    if (byHost === undefined) this.#refusedWrites.set(factId, byHost = new Map<string, string>())
    byHost.set(this.#addressOf(this.#here), code)
    return true
  }

  writeAccepted(domain: string, factId: string): Promise<void> | undefined {
    const byHost = this.#refusedWrites.get(factId)
    if (byHost === undefined) return undefined
    this.#refusedWrites.delete(factId)
    const hereAddr = this.#addressOf(this.#here)
    const pending: Promise<void>[] = []
    for (const [badAddr, badCode] of byHost) {
      if (badAddr !== hereAddr) {
        const res = this.distrust(badAddr, 'withholding', `WRITE_REFUSED:${badCode}`, { domain })
        if (res !== undefined) pending.push(res)
      }
    }
    return pending.length > 0 ? Promise.all(pending).then(() => undefined) : undefined
  }

  /** Mark `address` distrusted without re-emitting a fault callback. */
  markDistrusted(address: string): void { this.#distrusted.add(address) }

  hostProblem(kind: 'submit' | 'content' | 'dropped', domain: string, detail: unknown): Promise<void> | undefined {
    const addr = this.#addressOf(this.#here)
    if (kind === 'dropped') {
      const copy = typeof detail === 'string' ? detail : errorMessage(detail)
      return this.distrust(addr, 'withholding', `WRITE_DROPPED:${copy}`, { domain })
    }
    const faultKind = hostFaultKindOf(detail)
    return faultKind === null ? undefined : this.distrust(addr, faultKind, errorMessage(detail), domain === '' ? undefined : { domain })
  }

  /** Record a verified fault against `address` and distrust it so clean hosts are preferred and `served()` never bounces back to it. */
  distrust(address: string, kind: HostFaultKind, reason: string, extra?: { readonly domain?: string; readonly stateRoot?: string; readonly throughMs?: number }): Promise<void> | undefined {
    this.#distrusted.add(address)
    return this.#onFault?.({
      address,
      kind,
      reason,
      atMs: this.#session.nowMs(),
      ...(extra?.domain !== undefined ? { domain: extra.domain } : {}),
      ...(extra?.stateRoot !== undefined ? { stateRoot: extra.stateRoot } : {}),
      ...(extra?.throughMs !== undefined ? { throughMs: extra.throughMs } : {}),
    })
  }

  /** Clear recorded read lockouts (e.g. after `join()` or `approveJoinWith()`). */
  clearShutOut(): void { this.#shutOutBy.clear() }

  /** Switch to `api` directly (used after cross-host verification catches the active host withholding). */
  useApi(api: LogServiceApi): void {
    const addr = this.#addressOf(api), hereAddr = this.#addressOf(this.#here)
    if (addr === hereAddr) return
    const canonical = addr === this.#addressOf(this.#first) ? this.#first : api
    if (canonical !== this.#first) this.#apis.set(addr, canonical)
    this.#failed.add(hereAddr)
    this.#go(canonical)
  }

  /** If `address` is the currently active host, leave it for a clean answering host if one exists. */
  async leaveIf(address: string): Promise<boolean> {
    if (this.#addressOf(this.#here) !== address) return false
    const here = this.#here
    const next = await this.#answering()
    if (this.#here !== here) return true
    if (next === null) return false
    this.#failed.add(this.#addressOf(this.#here))
    this.#go(next)
    return true
  }

  #answers(host: LogServiceApi): Promise<boolean> { return infoInTime(host, this.patienceMs).then(() => true, () => false) }

  /** The first of the others that answers, or null. */
  async #answering(exclude?: ReadonlySet<string>): Promise<LogServiceApi | null> {
    const others = this.#others(exclude), there = await Promise.all(others.map(host => this.#answers(host)))
    return others.find((_, i) => there[i]) ?? null
  }

  #go(host: LogServiceApi): void {
    if (this.#addressOf(this.#here) === this.#addressOf(this.#first)) this.#leftAtMs = this.#session.nowMs()
    this.#here = host
    this.#next = null
    this.#failures = 0
    this.#session.useHost(host)
  }

  silent(stalled = false, address?: string): void {
    const here = this.#here, hereAddr = this.#addressOf(here)
    if (this.#asking || (address !== undefined && address !== hereAddr)) return
    this.#asking = true
    const probe = stalled
      ? this.#answering().then(next => [false, next] as const)
      : Promise.all([this.#answers(here), this.#answering()] as const)
    void probe.then(async ([alive, next]) => {
      if (this.#here !== here || alive || next === null) return
      if (stalled) await this.distrust(hereAddr, 'stalled', 'HOST_STALLED: request remained silent while another host answered')
      if (this.#here !== here) return
      this.#next = next
      this.#session.leaveHost()
    }).finally(() => { this.#asking = false })
  }

  /** The host in use served what was asked. One that isn't the first is left again once that one is back (unless the first was distrusted or unlisted). */
  async served(): Promise<boolean> {
    this.#failed.clear()
    this.#failures = 0
    if (!this.#checked && this.#checkAfterMs !== false && this.#scheduleCheck !== undefined) {
      this.#checked = true
      this.#scheduleCheck(Math.max(0, this.#checkAfterMs ?? HOST_CHECK_AFTER_MS))
    }
    if (this.#shutOutBy.size > 0 && this.#session.outside === null) {
      const hereAddr = this.#addressOf(this.#here)
      for (const bad of this.#shutOutBy) {
        if (bad !== hereAddr) await this.distrust(bad, 'withholding', 'ACCESS_WITHHELD: host denied read access that another host granted', { domain: AUTHORITY_DOMAIN })
      }
      this.#shutOutBy.clear()
    }
    const listed = this.#session.hosts, firstAddr = this.#addressOf(this.#first)
    const firstListed = listed.length === 0 || this.#first.url === undefined || listed.includes(this.#first.url)
    if (this.#addressOf(this.#here) === firstAddr || !firstListed || this.#distrusted.has(firstAddr) || this.#session.nowMs() - this.#leftAtMs < HOST_BACK_MS) return false
    this.#leftAtMs = this.#session.nowMs()
    if (!await this.#answers(this.#first)) return false
    this.#go(this.#first)
    return true
  }

  /** The host in use failed with `err`. Whether this device is at another now. */
  async failed(err: unknown): Promise<boolean> {
    if ((err as { status?: unknown } | null)?.status === 429) return false
    const here = this.#here, hereAddr = this.#addressOf(here), msg = errorMessage(err)
    const faultKind = hostFaultKindOf(err)
    if (faultKind !== null) await this.distrust(hereAddr, faultKind, msg)
    const shutOut = /^(?:LOG_PRIVATE|REQUEST_UNAUTHORIZED|PULL_UNAUTHORIZED)\b/u.test(msg)
    if (shutOut) this.#shutOutBy.add(hereAddr)
    const immediate = faultKind !== null || shutOut || /^(?:LOG_NOT_FOUND|LOG_GONE|HOST_LEFT|HISTORY_PRUNED|WRITE_REFUSED|WRITE_DROPPED)\b/u.test(msg)
    if (!immediate && ++this.#failures < FAILURES && await this.#answers(here)) return this.#here !== here
    const next = this.#next ?? await this.#answering(shutOut ? this.#shutOutBy : undefined)
    // Something else that failed has brought it there meanwhile
    if (this.#here !== here) return true
    // None of them: it stays here, and with the next failure all of them are asked again
    if (next === null) { this.#failed.clear(); return false }
    this.#failed.add(hereAddr)
    this.#go(next)
    return true
  }
}
