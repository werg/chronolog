/**
 * Browser/worker HTTP + WebSocket client for a remote `LogService` (`connectLogService`), kept
 * separate from server-side `LogService` / `createLogServiceHandler` / `ObjectLog` / `HostCopies`
 * so browser Workers never bundle server hosting code.
 */
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import { CHRONOLOG_PROTOCOL, PROTOCOL_MISMATCH_CLOSE } from '@chronolog/protocol'
import type { WholeKey } from './log-keys.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { RelayedSignal } from './log-session-types.js'
import { LOG_CHANGED_SIGNAL, LOG_SERVICE_METHODS, type LogServiceMethod } from './log-session-wire-limits.js'
import { CONTENT_GET_MAX_HASHES, encodeCompactBlobQuery, encodeCompactContentQuery, LOG_WIRE_TYPE } from './log-service-requests.js'
import { decodeLogValue, decodeLogWire, encodeLogValue, encodeLogWire } from './log-wire.js'
import { retryAfterMs } from './retry-after.js'

/** A response body, calling `alive` as each part arrives (the call's deadline counts silence, not size). */
async function readBody(response: Response, alive: () => void): Promise<Uint8Array> {
  if (response.body === null) return new Uint8Array(await response.arrayBuffer())
  const reader = response.body.getReader()
  const parts: Uint8Array[] = []
  let length = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    alive()
    parts.push(value)
    length += value.length
  }
  if (parts.length === 1) return parts[0]!
  const out = new Uint8Array(length)
  let at = 0
  for (const part of parts) { out.set(part, at); at += part.length }
  return out
}

/** For what a cache in front of the service keeps. A Worker's `Request` refuses `cache: 'default'`, and does the same without it. */
const CACHED_GET: RequestInit = { method: 'GET', ...(typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers' ? {} : { cache: 'default' }) }

/** `connectLogService(baseUrl, options)`. An unknown key is refused (`OPTION_UNKNOWN:<key>`). */
export interface ConnectLogServiceOptions {
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>
  /**
   * Signals: a stream at `<base>/signals` (a WebSocket: the realm's, or this constructor) that a
   * session hears its signals on and sends its frames over. `false`, or a realm without
   * WebSockets: no signals at all, a session that syncs facts only (no stream, no relay).
   */
  readonly signals?: false | (new (url: string, protocols?: string | string[]) => WebSocket)
  /**
   * How long one call may wait in silence (for the answer to start, then between parts of its
   * body) before it fails with `LOG_SERVICE_TIMEOUT` (default 60 s). A dropped connection then
   * fails the sync that made it, and the next sync tries again, instead of stalling every later
   * one behind it; a large answer on a slow link finishes while it keeps arriving.
   */
  readonly timeoutMs?: number
}

const CONNECT_LOG_SERVICE_OPTIONS = optionKeys<ConnectLogServiceOptions>()(['fetch', 'signals', 'timeoutMs'])

/**
 * What a service's `error` says. The log service answers a string (`CODE: words`); a host in front of
 * it may answer `{ code, message }` (a page it disabled, say), whose `code` stays readable on the error.
 * The answer's HTTP `status` stays on it too: it tells what the service refused from what was answered for it (`isRefusal`).
 */
function serviceError(error: unknown, status?: number): Error {
  const answered = status === undefined ? {} : { status }
  if (typeof error === 'string') return Object.assign(new Error(error), answered)
  const { code, message } = (error ?? {}) as { readonly code?: unknown; readonly message?: unknown }
  const words = [...new Set([code, message].filter((part): part is string => typeof part === 'string' && part !== ''))].join(': ')
  return Object.assign(new Error(words || `LOG_SERVICE_ERROR: ${status ?? 'unreadable answer'}`), typeof code === 'string' ? { code } : {}, answered)
}

/** What an answer says. A host in front of the service may answer JSON (a page it disabled, say); anything else never came from it. */
function answerOf(response: Response, payload: Uint8Array): { readonly result?: unknown; readonly error?: unknown } {
  const type = response.headers.get('content-type') ?? '', text = () => new TextDecoder().decode(payload)
  try {
    const body = type === LOG_WIRE_TYPE ? decodeLogValue(payload) : !response.ok ? JSON.parse(text()) as unknown : null
    if (body !== null && typeof body === 'object') return body
  } catch { /* told below */ }
  throw new Error(`LOG_SERVICE_UNREACHABLE: ${response.status} ${type === LOG_WIRE_TYPE ? 'an answer nobody can read' : text().slice(0, 200)}`)
}

/** A `LogServiceApi` over HTTP, against a `createLogServiceHandler` at `baseUrl` (say, `https://host/log`). */
export function connectLogService(
  baseUrl: string,
  options?: ConnectLogServiceOptions,
): LogServiceApi {
  assertKnownOptions(options, CONNECT_LOG_SERVICE_OPTIONS, 'connectLogService')
  const base = baseUrl.replace(/\/$/u, '')
  const doFetch = options?.fetch ?? ((input: string, init: RequestInit) => fetch(input, init))
  const timeoutMs = options?.timeoutMs ?? 60_000
  let notice: string | null = null
  let mark = '0'
  let writes = 0
  const heard = (frame: { readonly ring?: unknown; readonly cursor?: unknown; readonly signals?: unknown } | undefined) => {
    if (Array.isArray(frame?.signals)) {
      for (const s of frame.signals as readonly { readonly topic?: unknown; readonly payload?: { readonly mark?: unknown } | null }[]) {
        const m = s?.topic === LOG_CHANGED_SIGNAL ? s.payload?.mark : undefined
        if (typeof m === 'string' && /^[0-9a-f]{24}$/u.test(m)) mark = m
      }
    }
    if (typeof frame?.ring === 'string' && typeof frame.cursor === 'number') notice = `${frame.ring}.${frame.cursor}.${mark}`
  }
  const send = async (method: LogServiceMethod, query: string, init: RequestInit, callerSignal?: AbortSignal): Promise<unknown> => {
    callerSignal?.throwIfAborted()
    const controller = new AbortController()
    const onCallerAbort = (): void => { controller.abort(callerSignal?.reason) }
    callerSignal?.addEventListener('abort', onCallerAbort, { once: true })
    let timer = setTimeout(() => controller.abort(), timeoutMs)
    const alive = (): void => { clearTimeout(timer); timer = setTimeout(() => controller.abort(), timeoutMs) }
    let response: Response
    let payload: Uint8Array
    try {
      response = await doFetch(`${base}/${method}?protocol=${CHRONOLOG_PROTOCOL}${query}`, { ...init, signal: controller.signal })
      alive()
      payload = await readBody(response, alive)
    } catch (err) {
      if (callerSignal?.aborted) throw callerSignal.reason ?? err
      if (controller.signal.aborted) throw new Error(`LOG_SERVICE_TIMEOUT: ${method} was silent for over ${timeoutMs} ms`, { cause: err })
      throw err
    } finally {
      clearTimeout(timer)
      callerSignal?.removeEventListener('abort', onCallerAbort)
    }
    if (response.status === 429) {
      throw Object.assign(new Error('LOG_SERVICE_RATE_LIMITED: 429'), { status: 429, retryAfterMs: retryAfterMs(response.headers.get('retry-after')) ?? 0 })
    }
    const body = answerOf(response, payload)
    if (!response.ok || body.error !== undefined) throw serviceError(body.error, response.status)
    return body.result
  }
  const call = async (method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> => {
    let trimmed = args.length
    while (trimmed > 0 && args[trimmed - 1] === undefined) trimmed--
    if (method === 'submitEntries' || method === 'submitTogether' || method === 'selfAdmit') writes += 1
    const options3 = args[3] as { reader?: unknown; have?: unknown } | undefined
    const unsigned = options3 === undefined || (options3 !== null && typeof options3 === 'object' && options3.reader === undefined)
    const publicPull = method === 'pullAfter' && unsigned && options3?.have === undefined
    const bootArg = method === 'boot' && trimmed === 1 ? args[0] as { reader?: unknown; cursors?: unknown } | null : null
    const publicColdBoot = bootArg !== null && typeof bootArg === 'object' && !Array.isArray(bootArg)
      && bootArg.reader === undefined
      && (bootArg.cursors === undefined || (typeof bootArg.cursors === 'object' && bootArg.cursors !== null && !Array.isArray(bootArg.cursors) && Object.keys(bootArg.cursors).length === 0))
    const wireArgs = args.slice(0, trimmed)
    if (method === 'getContent') {
      const logId = wireArgs[0] as string
      const hashes = (wireArgs[1] ?? []) as readonly string[]
      const rawOpts = wireArgs[2] as { readonly signal?: AbortSignal; readonly encodings?: readonly string[]; readonly closure?: boolean; readonly maxBytes?: number } | undefined
      const callerSignal = rawOpts?.signal
      const contentOpts = rawOpts !== undefined
        ? {
            ...(rawOpts.encodings !== undefined ? { encodings: rawOpts.encodings } : {}),
            ...(rawOpts.closure !== undefined ? { closure: rawOpts.closure } : {}),
            ...(rawOpts.maxBytes !== undefined ? { maxBytes: rawOpts.maxBytes } : {}),
          }
        : undefined
      if (Array.isArray(hashes) && hashes.length > CONTENT_GET_MAX_HASHES) {
        const chunks: Promise<{ readonly nodes: readonly unknown[]; readonly absent: readonly string[] }>[] = []
        for (let i = 0; i < hashes.length; i += CONTENT_GET_MAX_HASHES) {
          const slice = hashes.slice(i, i + CONTENT_GET_MAX_HASHES)
          chunks.push(call('getContent', rawOpts !== undefined ? [logId, slice, rawOpts] : [logId, slice]) as Promise<{ readonly nodes: readonly unknown[]; readonly absent: readonly string[] }>)
        }
        const parts = await Promise.all(chunks)
        const seen = new Set<string>()
        const nodes: unknown[] = []
        const absent = new Set<string>()
        for (const part of parts) {
          for (const n of part.nodes) {
            const h = (n as { hash?: string }).hash
            if (typeof h === 'string' && !seen.has(h)) { seen.add(h); nodes.push(n) }
          }
          for (const a of part.absent) absent.add(a)
        }
        for (const h of seen) absent.delete(h)
        return { nodes, absent: [...absent] }
      }
      return send(method, `&${encodeCompactContentQuery(logId, Array.isArray(hashes) ? hashes : [], contentOpts)}`, CACHED_GET, callerSignal)
    }
    const query = publicPull || publicColdBoot ? encodeLogWire(wireArgs) : ''
    return query !== '' && query.length <= 2048
      ? send(method, `&a=${encodeURIComponent(query)}${publicPull && notice !== null ? `&s=${encodeURIComponent(`${notice}.${writes}`)}` : ''}`, { method: 'GET', cache: 'no-store' })
      : send(method, '', { method: 'POST', cache: 'no-store', headers: { 'content-type': LOG_WIRE_TYPE }, body: encodeLogValue(wireArgs) as BodyInit })
  }
  const methods = Object.fromEntries(LOG_SERVICE_METHODS.map(method => [method, (...args: unknown[]) => call(method, args)]))
  const fetchBlob: NonNullable<LogServiceApi['fetchBlob']> = async (logId, rootHash, blobOptions) => {
    const signal = blobOptions?.signal
    if (signal?.aborted) throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError')
    const query = encodeCompactBlobQuery(logId, rootHash, blobOptions)
    const response = await doFetch(`${base}/getBlob?protocol=${CHRONOLOG_PROTOCOL}&${query}`, {
      ...CACHED_GET,
      ...(signal !== undefined ? { signal } : {}),
    })
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined)
      return null
    }
    return response
  }
  const at = new URL(base, globalThis.location?.href)
  const baseClient = { ...methods, address: at.origin, url: at.href, at: (url: string) => connectLogService(url, options), fetchBlob }
  const Socket = options?.signals === false ? undefined : (options?.signals ?? (globalThis as { WebSocket?: new (url: string, protocols?: string | string[]) => WebSocket }).WebSocket)
  if (Socket === undefined || !/^https?:/u.test(base)) return baseClient as unknown as LogServiceApi
  const streams = new Set<SignalStream>()
  const answeredWaiters = new Set<() => void>()
  let relays = 0
  const streamFor = (logId: string): Promise<SignalStream | null> => {
    const find = () => [...streams].find(s => s.logId === logId && s.answered && s.ws.readyState === SOCKET_OPEN)
    const now = find()
    if (now !== undefined) return Promise.resolve(now)
    return new Promise(resolve => {
      const check = () => {
        const got = find()
        if (got === undefined) return
        clearTimeout(timer)
        answeredWaiters.delete(check)
        resolve(got)
      }
      const timer = setTimeout(() => { answeredWaiters.delete(check); resolve(null) }, Math.min(timeoutMs, SIGNAL_STREAM_WAIT_MS))
      answeredWaiters.add(check)
    })
  }
  const relaySignalFrame = async (logId: string, frame: Uint8Array, to: string | null = null, keys: readonly WholeKey[] = []): Promise<RelayReceipt> => {
    const args = [logId, frame, to, ...(keys.length === 0 ? [] : [keys])] as const
    const stream = await streamFor(logId)
    if (stream === null) throw new Error('SIGNAL_STREAM_UNAVAILABLE: no signal stream is open to send the frame on')
    return new Promise<RelayReceipt>((resolve, reject) => {
      const id = ++relays
      const timer = setTimeout(() => {
        stream.pending.delete(id)
        reject(new Error(`LOG_SERVICE_TIMEOUT: relaySignalFrame took over ${timeoutMs} ms`))
      }, timeoutMs)
      const done = (settle: () => void) => {
        clearTimeout(timer)
        stream.pending.delete(id)
        settle()
      }
      stream.pending.set(id, {
        answer: body => done(() => body.error !== undefined ? reject(serviceError(body.error)) : resolve(body.result as RelayReceipt)),
        lost: () => done(() => reject(new Error('SIGNAL_STREAM_CLOSED: the signal stream closed before it answered the frame'))),
      })
      try {
        stream.ws.send(encodeLogWire({ relay: id, args }))
      } catch {
        stream.pending.get(id)?.lost()
      }
    })
  }
  const watchSignals: NonNullable<LogServiceApi['watchSignals']> = (request, onSignals, signal) =>
    new Promise<void>((resolve, reject) => {
      if (signal.aborted) return resolve()
      const ws = new Socket(`${base.replace(/^http/u, 'ws')}/signals?protocol=${CHRONOLOG_PROTOCOL}`, LOG_SIGNAL_PROTOCOL)
      let opened = false
      const stream: SignalStream = { logId: request.logId, ws, answered: false, pending: new Map() }
      streams.add(stream)
      const ended = () => {
        streams.delete(stream)
        for (const relay of [...stream.pending.values()]) relay.lost()
      }
      const stop = () => {
        ended()
        try {
          ws.close(1000, 'done')
        } catch {
          // Already closed
        }
        resolve()
      }
      signal.addEventListener('abort', stop, { once: true })
      ws.addEventListener('open', () => {
        opened = true
        ws.send(encodeLogWire(request))
      })
      ws.addEventListener('message', event => {
        try {
          const frame = decodeLogWire(String(event.data)) as { readonly error?: string; readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[]; readonly relayed?: unknown; readonly result?: unknown }
          if (typeof frame.relayed === 'number') {
            stream.pending.get(frame.relayed)?.answer(frame)
            return
          }
          if (frame.error !== undefined) {
            signal.removeEventListener('abort', stop)
            ended()
            ws.close(1000, 'refused')
            reject(new Error(frame.error))
            return
          }
          stream.answered = true
          for (const waiter of [...answeredWaiters]) waiter()
          heard(frame)
          onSignals(frame)
        } catch {
          // A malformed frame is skipped
        }
      })
      ws.addEventListener('close', event => {
        signal.removeEventListener('abort', stop)
        ended()
        if (event.code === PROTOCOL_MISMATCH_CLOSE) reject(Object.assign(new Error(`PROTOCOL_MISMATCH: this build speaks protocol ${CHRONOLOG_PROTOCOL} and no other`), { code: 'PROTOCOL_MISMATCH' }))
        else if (opened) resolve()
        else reject(new Error('SIGNAL_WATCH_UNAVAILABLE'))
      })
      ws.addEventListener('error', () => {
        // `close` follows
      })
    })
  return { ...baseClient, relaySignalFrame, watchSignals } as unknown as LogServiceApi
}

type RelayReceipt = { readonly ring: string; readonly seq: number }
interface SignalStream {
  readonly logId: string
  readonly ws: WebSocket
  answered: boolean
  readonly pending: Map<number, { readonly answer: (body: { readonly result?: unknown; readonly error?: string }) => void; readonly lost: () => void }>
}
const SOCKET_OPEN = 1
const SIGNAL_STREAM_WAIT_MS = 5_000

/** The WebSocket subprotocol of a log service's pushed signal stream (`<base>/signals`). */
export const LOG_SIGNAL_PROTOCOL = 'chronolog-log-signals.v1'
