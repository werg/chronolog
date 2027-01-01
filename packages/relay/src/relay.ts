import { LARGEST_CLASS, REQUEST_OVERHEAD, REQUEST_TYPE, RESPONSE_OVERHEAD, RESPONSE_TYPE, isSealedRequestSize } from './envelope.js'
import { isLiveEpoch } from './epoch.js'
import { addressTag, memoryLimiter, type Limiter } from './limits.js'
import { PROBLEM_TYPE } from './problem.js'
import { KEY_STATEMENT_TYPE, LARGEST_STATEMENT, answer, askedEpoch, preflight, readBounded, refuse, type Handler, type Transport } from './wire.js'

export type { Limiter } from './limits.js'
export type { Handler, Transport } from './wire.js'
export { memoryLimiter } from './limits.js'

export interface RelayOptions {
  /** The gateways it passes on to, and no others: services, executors, and the gateways of other relays. `fetch` for one that is reached in another way, such as a service binding. */
  readonly gateways: readonly { readonly url: string; readonly fetch?: Transport }[]
  /** Who asks, for the limit alone: `request => request.headers.get('CF-Connecting-IP')`, or the socket's address. Null if it isn't known; all those share one count. */
  readonly address: (request: Request) => string | null
  /** Counts by a tag that changes every hour. Default: 120 a minute for each address, in this process. */
  readonly limiter?: Limiter
  /** Of the tags. Needed only where several instances count together. Default: random, in memory. */
  readonly tagSecret?: Uint8Array
  readonly largest?: number
  /** Longer than the gateway's own limit. */
  readonly timeoutMs?: number
  /** How many requests may wait at once. */
  readonly atOnce?: number
  readonly fetch?: Transport
  readonly now?: () => number
}

/**
 * The relay: it sees who asks and which gateway, and passes on bytes it can't read. Nothing of the request but the body goes on, no header, and
 * nothing is logged: not by an error either.
 *
 * `POST ?gateway=<url>` with a sealed request, `GET ?gateway=<url>&keys=<day>` for the gateway's key of a day, where everybody gets the same copy.
 */
export function createRelay(options: RelayOptions): Handler {
  const { largest = LARGEST_CLASS, timeoutMs = 30_000, atOnce = 1000, now = Date.now, address } = options
  const limiter = options.limiter ?? memoryLimiter({ perMinute: 120, now })
  const tagSecret = options.tagSecret ?? crypto.getRandomValues(new Uint8Array(32))
  const fallback: Transport = options.fetch ?? ((url, init) => fetch(url, init))
  const gateways = new Map(options.gateways.map(({ url, fetch: own }) => [url, own ?? fallback]))
  const statements = new Map<string, { readonly epoch: number; readonly bytes: Uint8Array }>()
  let waiting = 0

  async function readStatement(gateway: string, transport: Transport, epoch: number): Promise<Uint8Array | null> {
    const url = new URL(gateway)
    url.searchParams.set('keys', String(epoch))
    const response = await transport(url.href, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) })
    if (response.status !== 200) { await response.body?.cancel(); return null }
    return readBounded(response, LARGEST_STATEMENT)
  }

  /** Once it has been read, a day's key stays as it is here: the gateway can't show one reader another. */
  async function statement(gateway: string, transport: Transport, epoch: number): Promise<Response> {
    if (!isLiveEpoch(epoch, now())) return refuse(404, 'RELAY_KEYS_UNAVAILABLE')
    for (const [name, kept] of statements) if (!isLiveEpoch(kept.epoch, now())) statements.delete(name)
    const name = `${epoch} ${gateway}`
    if (!statements.has(name)) {
      const bytes = await readStatement(gateway, transport, epoch).catch(() => null)
      if (!bytes) return refuse(502, 'RELAY_KEYS_UNAVAILABLE')
      // Several may have asked at once (in a Worker none can wait for another's answer). All of them get the first that came
      if (!statements.has(name)) statements.set(name, { epoch, bytes })
    }
    return answer(200, KEY_STATEMENT_TYPE, statements.get(name)!.bytes)
  }

  async function pass(request: Request, gateway: string, transport: Transport): Promise<Response> {
    if (request.headers.get('content-type') !== REQUEST_TYPE) return refuse(415, 'RELAY_ENVELOPE_INVALID')
    const sealed = await readBounded(request, largest + REQUEST_OVERHEAD)
    if (!sealed) return refuse(413, 'RELAY_TOO_LARGE')
    if (!isSealedRequestSize(sealed.length, largest)) return refuse(400, 'RELAY_ENVELOPE_INVALID')
    // The client's own signal isn't passed on: when somebody hangs up would be one more thing the gateway could see
    const signal = AbortSignal.timeout(timeoutMs)
    try {
      const response = await transport(gateway, { method: 'POST', redirect: 'manual', headers: { 'content-type': REQUEST_TYPE }, body: sealed as BodyInit, signal })
      const type = response.headers.get('content-type')
      if (type !== RESPONSE_TYPE && type !== PROBLEM_TYPE || response.status < 200 || response.status > 599) { await response.body?.cancel(); return refuse(502, 'RELAY_ANSWER_INVALID') }
      const body = await readBounded(response, largest + RESPONSE_OVERHEAD)
      return body ? answer(response.status, type, body) : refuse(502, 'RELAY_ANSWER_INVALID')
    } catch { return signal.aborted ? refuse(504, 'RELAY_TIMEOUT') : refuse(502, 'RELAY_UNREACHABLE') }
  }

  async function serve(request: Request): Promise<Response> {
    if (request.method === 'OPTIONS') return preflight()
    if (!await limiter.take(addressTag(tagSecret, address(request), now()))) return refuse(429, 'RELAY_LIMITED')
    const url = new URL(request.url), gateway = url.searchParams.get('gateway') ?? '', transport = gateways.get(gateway), epoch = askedEpoch(url)
    if (!transport) return refuse(404, 'RELAY_GATEWAY_UNKNOWN')
    if (request.method === 'GET' && epoch !== null) return statement(gateway, transport, epoch)
    return request.method === 'POST' ? pass(request, gateway, transport) : refuse(405, 'RELAY_ENVELOPE_INVALID')
  }

  return async request => {
    if (waiting >= atOnce) return refuse(503, 'RELAY_BUSY')
    waiting++
    // No error leaves here: a platform would log it beside the request
    try { return await serve(request) } catch { return refuse(503, 'RELAY_BUSY') } finally { waiting-- }
  }
}
