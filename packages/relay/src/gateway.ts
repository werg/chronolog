import { decodeRequest, encodeResponse, type HeaderLines, type RequestMessage } from './bhttp.js'
import { digest } from './bytes.js'
import { LARGEST_CLASS, REQUEST_OVERHEAD, REQUEST_TYPE, RESPONSE_TYPE, openRequest, pad, requestKeyId, type OpenedRequest } from './envelope.js'
import { EPOCH_MS, SKEW_MS } from './epoch.js'
import type { GatewayKeys } from './keys.js'
import { memoryReplayGuard, type Limiter, type ReplayGuard } from './limits.js'
import { PROBLEM_TYPE, RelayError, problemBody, type RelayErrorCode } from './problem.js'
import { rememberUntil, takesDate } from './rules.js'
import { KEY_STATEMENT_TYPE, answer, askedEpoch, preflight, readBounded, refuse, unlimited, type Handler } from './wire.js'

/** What a request may say beside its body. No `cookie` and no `authorization`: each would say to the service who asks. */
export const REQUEST_HEADERS: readonly string[] = ['accept', 'content-type', 'if-none-match', 'prefer', 'range']
/** What an answer may say. No `set-cookie`: it would mark the client. */
export const RESPONSE_HEADERS: readonly string[] = ['accept-ranges', 'cache-control', 'content-range', 'content-type', 'etag', 'last-modified', 'location', 'preference-applied', 'retry-after']

export interface GatewayOptions {
  readonly keys: GatewayKeys
  /** Which addresses it answers for. Anything else is refused: a gateway is no way into other hosts. */
  readonly serves: (url: URL) => boolean
  /** The service. Its request is made from the sealed message alone, so no address, cookie or header of the relay's connection is in it. */
  readonly target: Handler
  /** Default: one process. Every instance has to share it. */
  readonly replay?: ReplayGuard
  /** Counts everybody together (the key is always `gateway`), as nobody can be told apart here. */
  readonly limiter?: Limiter
  readonly requestHeaders?: readonly string[]
  readonly responseHeaders?: readonly string[]
  readonly largest?: number
  readonly timeoutMs?: number
  readonly now?: () => number
}

/** The key for tomorrow can be had today, and opens until shortly after tomorrow. */
const KEY_LIFE = 2 * EPOCH_MS + SKEW_MS

async function within<T>(work: (signal: AbortSignal) => Promise<T>, ms: number): Promise<T> {
  const stop = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => { const error = new RelayError('RELAY_TIMEOUT', 'the service took too long'); reject(error); stop.abort(error) }, ms)
  })
  try { return await Promise.race([work(stop.signal), late]) } finally { clearTimeout(timer) }
}

/** The gateway: it reads the request and never learns whose it is. `POST` a sealed request, `GET ?keys=<day>` for the signed key. */
export function createGateway(options: GatewayOptions): Handler {
  const { keys, serves, target, limiter = unlimited, largest = LARGEST_CLASS, timeoutMs = 25_000, now = Date.now } = options
  const replay = options.replay ?? memoryReplayGuard({ now })
  const allowed = new Set(options.requestHeaders ?? REQUEST_HEADERS), told = new Set(options.responseHeaders ?? RESPONSE_HEADERS)

  function innerRequest({ method, scheme, authority, path, headers, body }: RequestMessage, signal: AbortSignal): Request {
    let url: URL
    try { url = new URL(`${scheme}://${authority}${path}`) } catch { throw new RelayError('RELAY_TARGET_REFUSED', 'not an address') }
    if (url.host !== authority || !path.startsWith('/') || !serves(url)) throw new RelayError('RELAY_TARGET_REFUSED', 'not served here')
    const passed = headers.filter(([name]) => name !== 'date')
    if (passed.some(([name]) => !allowed.has(name))) throw new RelayError('RELAY_HEADER_REFUSED', 'a header that is not taken here')
    try { return new Request(url, { method, headers: passed.map(([name, value]): [string, string] => [name, value]), signal, redirect: 'manual', ...(body.length > 0 ? { body: body as BodyInit } : {}) }) }
    catch (cause) { throw new RelayError('RELAY_MESSAGE_INVALID', 'not a request', { cause }) }
  }

  async function work({ message, encapsulated }: OpenedRequest): Promise<Uint8Array> {
    const request = decodeRequest(message)
    const at = now(), date = Date.parse(request.headers.find(([name]) => name === 'date')?.[1] ?? ''), inTime = takesDate(at, date, SKEW_MS)
    // First of all, and for what is refused too: a request dated ahead could be brought again when its date has come, after its sender has sent another
    if ((inTime || date > at) && !await replay.claim(await digest(encapsulated), rememberUntil(at, SKEW_MS, KEY_LIFE))) throw new RelayError('RELAY_REPLAYED', 'this was sent before')
    if (!inTime) throw new RelayError('RELAY_CLOCK', 'the request is too old, or the clocks differ')
    return within(async signal => {
      const inner = innerRequest(request, signal)
      let response: Response, body: Uint8Array | null
      try { response = await target(inner); body = await readBounded(response, largest) }
      catch (cause) { throw new RelayError('RELAY_TARGET_FAILED', 'the service failed', { cause }) }
      if (!body) throw new RelayError('RELAY_TOO_LARGE', 'the answer is too long')
      const headers: HeaderLines = [...response.headers].filter(([name]) => told.has(name))
      return pad(encodeResponse({ status: response.status, headers, body }), largest)
    }, timeoutMs)
  }

  const STATUS: Partial<Record<RelayErrorCode, number>> = { RELAY_TIMEOUT: 504, RELAY_TARGET_FAILED: 502, RELAY_TOO_LARGE: 502, RELAY_REPLAYED: 409, RELAY_TARGET_REFUSED: 403 }
  /** What only the client may know goes back sealed, with the gateway's clock (RFC 9458 §6.5.2). */
  const sealedRefusal = (code: RelayErrorCode): Uint8Array => pad(encodeResponse({
    status: STATUS[code] ?? 400, headers: [['content-type', PROBLEM_TYPE], ['date', new Date(now()).toUTCString()]], body: problemBody(code),
  }))

  return async request => {
    try {
      if (request.method === 'OPTIONS') return preflight()
      if (!await limiter.take('gateway')) return refuse(429, 'RELAY_LIMITED')
      const epoch = askedEpoch(new URL(request.url))
      if (request.method === 'GET' && epoch !== null) {
        const statement = await keys.statement(epoch)
        return statement ? answer(200, KEY_STATEMENT_TYPE, statement) : refuse(404, 'RELAY_KEYS_UNAVAILABLE')
      }
      if (request.method !== 'POST') return refuse(405, 'RELAY_ENVELOPE_INVALID')
      if (request.headers.get('content-type') !== REQUEST_TYPE) return refuse(415, 'RELAY_ENVELOPE_INVALID')
      const sealed = await readBounded(request, largest + REQUEST_OVERHEAD)
      if (!sealed) return refuse(413, 'RELAY_TOO_LARGE')
      const keyId = requestKeyId(sealed)
      if (keyId === null) return refuse(400, 'RELAY_ENVELOPE_INVALID')
      const secretKey = await keys.secretKey(keyId)
      if (!secretKey) return refuse(400, 'RELAY_KEY_UNKNOWN')
      let opened: OpenedRequest
      try { opened = await openRequest(secretKey, sealed) }
      catch (error) { return refuse(error instanceof RelayError ? 400 : 503, error instanceof RelayError ? 'RELAY_ENVELOPE_INVALID' : 'RELAY_BUSY') }
      let message: Uint8Array
      try { message = await work(opened) } catch (error) { message = sealedRefusal(error instanceof RelayError ? error.code : 'RELAY_BUSY') }
      return answer(200, RESPONSE_TYPE, await opened.sealResponse(message))
    } catch { return refuse(503, 'RELAY_BUSY') }
  }
}
