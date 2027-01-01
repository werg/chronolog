import { decodeResponse, encodeRequest, type HeaderLines, type ResponseMessage } from './bhttp.js'
import { LARGEST_CLASS, REQUEST_TYPE, RESPONSE_OVERHEAD, RESPONSE_TYPE, pad, sealRequest } from './envelope.js'
import { epochAt, epochKeyId } from './epoch.js'
import { REQUEST_HEADERS } from './gateway.js'
import { agreedEpochKey, type EpochKey, type VerifyStatement } from './keys.js'
import { resolvePath, TOR_PROXY, type GatewayListing, type Hop, type Network, type PathReview, type PathSetting, type RelayListing } from './path.js'
import { RelayError, problemCode, relayCheck, type RelayErrorCode } from './problem.js'
import { LARGEST_STATEMENT, readBounded, type Transport } from './wire.js'

/**
 * Another place that says which key a gateway has signed for a day: a log, another relay, another member. Null: it knows nothing of this gateway.
 * That is let pass for a relay within a chain, and not for the service.
 */
export type KeyWitness = (gateway: string, epoch: number) => Promise<Uint8Array | null>

export interface RelayClientOptions {
  readonly service: GatewayListing
  readonly relays: readonly RelayListing[]
  readonly path: PathSetting
  /** ML-DSA-65: `verifyMLDSA65Sync` of `@chronolog/crypto`. */
  readonly verify: VerifyStatement
  /** All of them have to answer, and to agree with what came over the path. */
  readonly witnesses?: readonly KeyWitness[]
  /** Headers beyond `REQUEST_HEADERS`. The gateway has to take them too. */
  readonly requestHeaders?: readonly string[]
  /** For a path by way of a proxy: `socks5Transport` of `@chronolog/relay/socks`. A browser has none. */
  readonly socks?: (proxy: string) => Transport
  /** The realm's own by default. Used for `direct` and `tor-browser` only. */
  readonly fetch?: Transport
  readonly timeoutMs?: number
  readonly largest?: number
  readonly now?: () => number
}

export interface PickUpOptions {
  /** About how long to wait before each try: between half and one and a half times as long, at random. Default 30 s. */
  readonly everyMs?: number
  /** When to give up. Default: an hour. */
  readonly forMs?: number
  /** Whether the answer is there. Default: any status but 202 and 404. */
  readonly ready?: (response: Response) => boolean
  readonly signal?: AbortSignal
}

export interface RelayClient {
  /** As the realm's `fetch`, for the addresses that the gateway serves. It takes the set path or fails (`RelayError`). */
  readonly fetch: (input: string | URL | Request, init?: RequestInit) => Promise<Response>
  /** Asks at random times until the answer is there. The request must be one that may be sent many times. */
  readonly pickUp: (input: string | URL | Request, init?: RequestInit, options?: PickUpOptions) => Promise<Response>
  /** What each party on the path gets to know. */
  readonly review: PathReview
}

interface Ask { readonly method: string; readonly url: string; readonly headers: HeaderLines; readonly body: Uint8Array }
type Send = (ask: Ask, signal: AbortSignal) => Promise<ResponseMessage>

/** Where the answer came sealed from the gateway, these mean that the service never got the request. */
const UNDONE: ReadonlySet<RelayErrorCode> = new Set<RelayErrorCode>(['RELAY_CLOCK', 'RELAY_HEADER_REFUSED', 'RELAY_TARGET_REFUSED', 'RELAY_MESSAGE_INVALID'])
const typeOf = ({ headers }: ResponseMessage): string | undefined => headers.find(([name]) => name === 'content-type')?.[1]
/** To the minute: a clock's seconds could tell one device from another. */
const dateLine = (now: number): readonly [string, string] => ['date', new Date(Math.floor(now / 60_000) * 60_000).toUTCString()]

/** No cookie, no page to be seen as coming from, nothing kept. */
const UNMARKED = { credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store' } as const

function overWire(transport: Transport, largest: number): Send {
  return async ({ method, url, headers, body }, signal) => {
    let response: Response, read: Uint8Array | null
    try {
      response = await transport(url, {
        method, headers: headers.map(([name, value]): [string, string] => [name, value]), ...(body.length > 0 ? { body: body as BodyInit } : {}),
        ...UNMARKED, redirect: 'manual', signal,
      })
      read = await readBounded(response, Math.max(largest + RESPONSE_OVERHEAD, LARGEST_STATEMENT))
    } catch (cause) { throw new RelayError(signal.aborted ? 'RELAY_TIMEOUT' : 'RELAY_UNREACHABLE', 'the first address on the path gave no answer', { cause, sent: 'maybe' }) }
    if (!read) throw new RelayError('RELAY_ANSWER_INVALID', 'the answer is too long', { sent: 'maybe' })
    return { status: response.status, headers: [...response.headers], body: read }
  }
}

interface Sealing { readonly hop: Hop; readonly verify: VerifyStatement; readonly below: Send; readonly witnesses: readonly KeyWitness[]; readonly isService: boolean; readonly largest: number; readonly now: () => number }

/** One sealing around whatever lies `below`. A chain is this inside itself. */
function sealedSend({ hop: { at, gateway }, verify, below, witnesses, isService, largest, now }: Sealing): Send {
  let held: { readonly epoch: number; readonly key: Promise<EpochKey> } | undefined

  async function readKey(epoch: number, signal: AbortSignal): Promise<EpochKey> {
    const url = new URL(at)
    url.searchParams.set('keys', String(epoch))
    const ask = below({ method: 'GET', url: url.href, headers: [], body: new Uint8Array() }, signal)
    const [answer, others] = await Promise.all([ask, Promise.all(witnesses.map(witness => witness(gateway.url, epoch)))]).catch((cause: unknown) => {
      throw new RelayError('RELAY_KEYS_UNAVAILABLE', `the key of ${gateway.url} could not be read and compared`, { cause })
    })
    if (answer.status !== 200) throw new RelayError('RELAY_KEYS_UNAVAILABLE', `no key of ${gateway.url} (${problemCode(typeOf(answer), answer.body) ?? answer.status})`)
    const said = others.filter(statement => statement !== null)
    relayCheck(!isService || said.length === others.length, 'RELAY_KEYS_UNAVAILABLE', `a witness knows no key of ${gateway.url}`)
    return agreedEpochKey([answer.body, ...said], { gateway: gateway.url, signer: gateway.signer, epoch, verify })
  }
  /** One read for all who ask at once. */
  function keyOf(epoch: number, signal: AbortSignal): Promise<EpochKey> {
    if (held?.epoch === epoch) return held.key
    const mine = { epoch, key: readKey(epoch, signal) }
    held = mine
    mine.key.catch(() => { if (held === mine) held = undefined })
    return mine.key
  }

  async function once(ask: Ask, signal: AbortSignal, clock: number): Promise<ResponseMessage | { readonly clock: number }> {
    const { protocol, host, pathname, search } = new URL(ask.url)
    const message = pad(encodeRequest({ method: ask.method, scheme: protocol.slice(0, -1), authority: host, path: pathname + search, headers: [...ask.headers, dateLine(clock)], body: ask.body }), largest)
    const epoch = epochAt(now()), { publicKey } = await keyOf(epoch, signal)
    const { sealed, openResponse } = await sealRequest(publicKey, epochKeyId(epoch), message)
    const answer = await below({ method: 'POST', url: at, headers: [['content-type', REQUEST_TYPE]], body: sealed }, signal)
    if (answer.status !== 200 || typeOf(answer) !== RESPONSE_TYPE) {
      const code = problemCode(typeOf(answer), answer.body)
      if (code === 'RELAY_KEY_UNKNOWN' || code === 'RELAY_ENVELOPE_INVALID') held = undefined
      // Nothing proves that whoever said this didn't pass the request on, so it isn't sent again from here
      throw new RelayError(code ?? 'RELAY_ANSWER_INVALID', `the way to ${gateway.url} ended with status ${answer.status}`, { sent: 'maybe' })
    }
    let response: ResponseMessage
    try { response = decodeResponse(await openResponse(answer.body)) }
    catch (cause) { throw new RelayError('RELAY_ANSWER_INVALID', `${gateway.url} gave no valid answer`, { cause, sent: 'maybe' }) }
    const code = problemCode(typeOf(response), response.body)
    // A relay behind this gateway reports in the same words, but without the gateway's clock. Those are read one layer up
    const date = response.headers.find(([name]) => name === 'date')
    if (!code || !date) return response
    if (code === 'RELAY_CLOCK') return { clock: Date.parse(date[1]) }
    throw new RelayError(code, `${gateway.url} refused`, { sent: UNDONE.has(code) ? 'no' : 'maybe' })
  }

  return async (ask, signal) => {
    const first = await once(ask, signal, now())
    if (!('clock' in first)) return first
    // The gateway's own sealed word that it did nothing: once more with its clock, for this request alone (RFC 9458 §6.5.2)
    const second = Number.isFinite(first.clock) ? await once(ask, signal, first.clock) : first
    if ('clock' in second) throw new RelayError('RELAY_CLOCK', `the clocks here and at ${gateway.url} differ`)
    return second
  }
}

function networkTransport(network: Network, options: RelayClientOptions): Transport {
  if (network.kind === 'direct' || network.kind === 'tor-browser') return options.fetch ?? ((url, init) => fetch(url, init))
  relayCheck(options.socks, 'RELAY_NETWORK_UNAVAILABLE', 'this path needs a proxy, and nothing here can speak to one')
  return options.socks(network.kind === 'tor' ? network.proxy ?? TOR_PROXY : network.proxy)
}

const pause = (ms: number, signal: AbortSignal | undefined): Promise<void> => new Promise((resolve, reject) => {
  const stop = () => { clearTimeout(timer); reject(signal!.reason) }
  const timer = setTimeout(() => { signal?.removeEventListener('abort', stop); resolve() }, ms)
  if (signal?.aborted) stop(); else signal?.addEventListener('abort', stop, { once: true })
})
const PASSING: ReadonlySet<RelayErrorCode> = new Set<RelayErrorCode>(['RELAY_UNREACHABLE', 'RELAY_TIMEOUT', 'RELAY_BUSY', 'RELAY_LIMITED', 'RELAY_KEYS_UNAVAILABLE', 'RELAY_TARGET_FAILED'])

/**
 * A client for one service over the path that was set. There is no way around the path in here: where it fails, the request fails.
 * Use one client for each name that a person acts under.
 */
export function createRelayClient(options: RelayClientOptions): RelayClient {
  const { service, relays, verify, witnesses = [], largest = LARGEST_CLASS, timeoutMs = 60_000, now = Date.now } = options
  const { hops, network, review } = resolvePath(options.path, relays, service)
  const allowed = new Set([...REQUEST_HEADERS, ...(options.requestHeaders ?? [])])
  const send = hops.reduce<Send>((below, hop, at) => sealedSend({ hop, verify, below, witnesses, isService: at === hops.length - 1, largest, now }), overWire(networkTransport(network, options), largest))

  async function asked(input: string | URL | Request, init?: RequestInit): Promise<{ readonly ask: Ask; readonly signal: AbortSignal }> {
    const request = new Request(input, init), url = new URL(request.url), headers: HeaderLines = [...request.headers]
    relayCheck(!url.username && !url.password, 'RELAY_HEADER_REFUSED', 'an address with a password in it')
    for (const [name] of headers) relayCheck(allowed.has(name), 'RELAY_HEADER_REFUSED', `${name} could tell the service who asks`)
    return { ask: { method: request.method, url: request.url, headers, body: new Uint8Array(await request.arrayBuffer()) }, signal: request.signal }
  }
  async function perform(ask: Ask, own: AbortSignal | undefined): Promise<Response> {
    own?.throwIfAborted()
    const signal = AbortSignal.any([AbortSignal.timeout(timeoutMs), ...(own ? [own] : [])])
    try {
      const { status, headers, body } = await send(ask, signal)
      const empty = ask.method === 'HEAD' || [204, 205, 304].includes(status)
      return new Response(empty ? null : body as BodyInit, { status, headers: headers.map(([name, value]): [string, string] => [name, value]) })
    } catch (error) { own?.throwIfAborted(); throw error }
  }

  return {
    review,
    fetch: async (input, init) => { const { ask, signal } = await asked(input, init); return perform(ask, signal) },
    pickUp: async (input, init, { everyMs = 30_000, forMs = 3_600_000, ready = ({ status }: Response) => status !== 202 && status !== 404, signal } = {}) => {
      const { ask, signal: own } = await asked(input, init), until = now() + forMs, stop = AbortSignal.any([own, ...(signal ? [signal] : [])])
      for (;;) {
        // Also before the first try: fetched right after it was asked for, a result would point back to the asking
        await pause(everyMs * (0.5 + crypto.getRandomValues(new Uint32Array(1))[0]! / 2 ** 32), stop)
        try {
          const response = await perform(ask, stop)
          if (ready(response)) return response
        } catch (error) { if (!(error instanceof RelayError && PASSING.has(error.code))) throw error }
        if (now() >= until) throw new RelayError('RELAY_PICKUP_TIMEOUT', 'the answer was not there in time')
      }
    },
  }
}

/** A second relay as a witness: it is asked for the key only. It sees the address too, so reach it over the same network (`transport`). */
export function relayWitness(relay: string, transport: Transport, timeoutMs = 30_000): KeyWitness {
  return async (gateway, epoch) => {
    const url = new URL(relay)
    url.searchParams.set('gateway', gateway)
    url.searchParams.set('keys', String(epoch))
    const { status, body } = await overWire(transport, LARGEST_STATEMENT)({ method: 'GET', url: url.href, headers: [], body: new Uint8Array() }, AbortSignal.timeout(timeoutMs))
    if (status === 404) return null
    if (status !== 200) throw new RelayError('RELAY_KEYS_UNAVAILABLE', `${relay} gave no key of ${gateway}`)
    return body
  }
}
