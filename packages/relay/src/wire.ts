import type { Limiter } from './limits.js'
import { PROBLEM_TYPE, problemBody, type RelayErrorCode } from './problem.js'

/** A `fetch` as the others take it (`connectLogService`, a service binding): an address and what to send. */
export type Transport = (url: string, init: RequestInit) => Promise<Response>
/** A handler for a Worker, Node or a test. */
export type Handler = (request: Request) => Promise<Response>

export const KEY_STATEMENT_TYPE = 'application/vnd.chronolog.relay-key'
export const LARGEST_STATEMENT = 32 * 1024
/** Nobody is asked who they are, so any page may ask. */
const ANY_ORIGIN = { 'access-control-allow-origin': '*' }

export function answer(status: number, type: string, body: Uint8Array, headers: Readonly<Record<string, string>> = {}): Response {
  return new Response(body as BodyInit, { status, headers: { ...ANY_ORIGIN, 'content-type': type, 'cache-control': 'no-store', ...headers } })
}
export const refuse = (status: number, code: RelayErrorCode): Response =>
  answer(status, PROBLEM_TYPE, problemBody(code), status === 429 || status === 503 ? { 'retry-after': '60' } : {})
export const preflight = (): Response => new Response(null, { status: 204, headers: {
  ...ANY_ORIGIN, 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '86400',
} })

/** The body, or null as soon as it is longer than `most`. */
export async function readBounded(from: Request | Response, most: number): Promise<Uint8Array | null> {
  if (Number(from.headers.get('content-length') ?? 0) > most) { await from.body?.cancel(); return null }
  if (!from.body) return new Uint8Array()
  const reader = (from.body as ReadableStream<Uint8Array>).getReader(), parts: Uint8Array[] = []
  let length = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    length += value.length
    if (length > most) { await reader.cancel(); return null }
    parts.push(value)
  }
  const out = new Uint8Array(length)
  let at = 0
  for (const part of parts) { out.set(part, at); at += part.length }
  return out
}

export const unlimited: Limiter = { take: async () => true }

/** `?keys=<day>`, or null. */
export function askedEpoch(url: URL): number | null {
  const text = url.searchParams.get('keys')
  return text !== null && /^[1-9]\d{0,7}$/u.test(text) ? Number(text) : null
}
