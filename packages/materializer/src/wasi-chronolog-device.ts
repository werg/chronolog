import { base64ToBytes, decodeUtf8, utf8 } from '@chronolog/canonical'
import { parseJson } from './guest-memory.js'
import type { JsonValue } from '@chronolog/protocol'

/**
 * `/dev/chronolog`: the `chronolog_proc` host calls a program can reach with plain reads and writes,
 * in a one-shot run and in a resident process alike (docs/WASI_PROCESSES.md).
 *
 * A program opens the device read-write and writes one request, a JSON object that ends at a
 * newline (or as soon as the bytes written form a whole object):
 *
 *   {"call":"sql_query"|"sql_exec"|"log_query"|"http"|"link","topic":"db","request":…}
 *
 * The host answers a query or write before the write returns. The program then reads the answer,
 * one JSON object and a newline: `{"value":…}` or `{"error":"<code>"}`, and a read past it returns
 * 0 (end of file). An `http` call is the `await_http` wait: a read answers `AGAIN` until the
 * owner's receipt arrives, then reads `{"value":{"status","headers","sha256","length"}}`, a
 * newline and exactly `length` response bytes. A request that names more addresses of the same site
 * in `also` is answered once, for all of them: `{"value":{"parts":[{"status","headers","length"} |
 * {"error"}, …],"sha256","length"}}`, a newline and the bodies one after the other, in the order the
 * request names them. The next request goes to the same descriptor; writing it discards any unread answer.
 * A `link` call (`{"from":"/pkg/<dir>","to":"/mnt/<dir>"}`, no topic) puts every file below a
 * package directory below a drive directory by reference and answers `{"value":{"files":n}}`: the
 * files are the process's at once, and its step stages them as one drive `writeTree`, so a
 * thousand files cost the output one command. Only a resident process links (a one-shot run
 * answers `chronolog:unavailable`); `link:no_source` when `from` is no package directory,
 * `link:not_a_directory` when `to` or a directory above it is a file.
 * Each request costs what the matching import costs: one host call and the request's bytes (a
 * `link`, a host call and the path's bytes for each file).
 * A call the program may not make answers `{"error":"chronolog:unauthorized"}`.
 */
export const CHRONOLOG_DEVICE = '/dev/chronolog'
/** The longest request a descriptor holds before it answers `chronolog:invalid_request`. */
export const CHRONOLOG_DEVICE_MAX_REQUEST = 64 * 1024
export const CHRONOLOG_DEVICE_UNAUTHORIZED = 'chronolog:unauthorized'
export const CHRONOLOG_DEVICE_INVALID = 'chronolog:invalid_request'

export type ChronologDeviceCall = 'sql_query' | 'sql_exec' | 'log_query' | 'topic_write' | 'source_query' | 'source_push' | 'http' | 'link'

export interface ChronologDeviceRequest {
  readonly call: ChronologDeviceCall
  /** The topic, `db` when a SQL call names none. */
  readonly topic: string
  readonly request: JsonValue
  /** The request's length in bytes, which its charge counts. */
  readonly bytes: number
}

export type ChronologDeviceAnswer = { readonly value: JsonValue } | { readonly error: string }

/** One open description of the device: the request being written, the answer being read. */
export interface ChronologDeviceFd {
  request?: Uint8Array
  /** The answer, or its start when `content` holds the rest. */
  data: Uint8Array
  /** The body of an `http` answer that is stored content: read from there, and kept by a checkpoint as a reference. */
  content?: unknown
  /** How much of the answer has been read. */
  offset: number
  /** An `http` call's `await_http` request, until its receipt arrives. */
  http?: Readonly<Record<string, JsonValue>>
}

/** What the host does with a request: answer it now, or wait (`http`) with the descriptor. */
export type ChronologDeviceReply = ChronologDeviceAnswer | { readonly wait: Readonly<Record<string, JsonValue>> }

/**
 * A topic query the run has no answer for yet. The host runs the attempt again once it has one,
 * so a call finishes inside the step that makes it, and no step ever waits on one.
 */
export class PendingProcQueryError extends Error {
  readonly topic: string
  readonly query: JsonValue
  constructor(topic: string, query: JsonValue) {
    super(`PENDING_PROC_QUERY:${topic}`)
    this.topic = topic
    this.query = query
  }
}

const CALLS: readonly string[] = ['sql_query', 'sql_exec', 'log_query', 'topic_write', 'source_query', 'source_push', 'http', 'link']
const isObject = (v: unknown): v is Record<string, JsonValue> => v !== null && typeof v === 'object' && !Array.isArray(v)
const isSpace = (b: number): boolean => b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d

/** The topic query a `sql_query` request makes, as the `sql_query` import makes it. */
export function sqlTopicQuery(request: { readonly sql?: string; readonly params?: JsonValue }): JsonValue {
  return { query: 'sql', arguments: { sql: String(request.sql ?? ''), params: Array.isArray(request.params) ? request.params : [] } }
}

function parseRequest(line: Uint8Array): ChronologDeviceRequest | { readonly error: string } {
  let raw: unknown
  try { raw = parseJson(decodeUtf8(line)) } catch { return { error: CHRONOLOG_DEVICE_INVALID } }
  if (!isObject(raw) || Object.keys(raw).some(k => k !== 'call' && k !== 'topic' && k !== 'request')) return { error: CHRONOLOG_DEVICE_INVALID }
  const call = raw.call
  if (typeof call !== 'string' || !CALLS.includes(call)) return { error: 'chronolog:unknown_call' }
  const topic = raw.topic ?? (call === 'log_query' || call === 'topic_write' ? '' : call === 'source_query' || call === 'source_push' ? 'source' : call === 'http' ? 'http' : call === 'link' ? 'drive' : 'db')
  if (typeof topic !== 'string' || topic.length === 0) return { error: CHRONOLOG_DEVICE_INVALID }
  const request = raw.request ?? null
  if (call !== 'log_query' && call !== 'source_query' && !isObject(request)) return { error: CHRONOLOG_DEVICE_INVALID }
  return { call: call as ChronologDeviceCall, topic, request, bytes: line.byteLength }
}

/** Whether `bytes`, short of a newline, already hold one whole JSON object. */
function wholeObject(bytes: Uint8Array): boolean {
  let end = bytes.byteLength
  while (end > 0 && isSpace(bytes[end - 1]!)) end--
  if (end === 0 || bytes[end - 1] !== 0x7d) return false
  try { return isObject(parseJson(decodeUtf8(bytes))) } catch { return false }
}

/**
 * Take bytes written to the device. When they complete a request, `answer` makes the call (it may
 * throw `PendingProcQueryError`; the attempt then runs again) and its answer becomes readable.
 */
export function chronologDeviceWrite(fd: ChronologDeviceFd, chunk: Uint8Array, answer: (request: ChronologDeviceRequest) => ChronologDeviceReply): void {
  const held = fd.request ?? new Uint8Array(0)
  let start = 0
  // Blank space between requests (a newline after a whole object) is no request.
  if (held.byteLength === 0) while (start < chunk.byteLength && isSpace(chunk[start]!)) start++
  if (start === chunk.byteLength) return
  const bytes = new Uint8Array(held.byteLength + chunk.byteLength - start)
  bytes.set(held)
  bytes.set(chunk.subarray(start), held.byteLength)
  // A new request discards what is left of the last answer, and abandons a wait.
  fd.data = new Uint8Array(0)
  fd.offset = 0
  delete fd.content
  delete fd.http
  const newline = bytes.indexOf(0x0a)
  let line: Uint8Array
  let result: ChronologDeviceReply
  if (newline >= 0) {
    line = bytes.subarray(0, newline)
    // One request at a time: a second one in the same bytes runs neither.
    result = bytes.subarray(newline).every(isSpace) && line.byteLength <= CHRONOLOG_DEVICE_MAX_REQUEST
      ? requestAnswer(line, answer) : { error: CHRONOLOG_DEVICE_INVALID }
  } else if (bytes.byteLength > CHRONOLOG_DEVICE_MAX_REQUEST) {
    result = { error: CHRONOLOG_DEVICE_INVALID }
  } else if (wholeObject(bytes)) {
    result = requestAnswer(bytes, answer)
  } else {
    fd.request = bytes
    return
  }
  delete fd.request
  if ('wait' in result) fd.http = result.wait
  else fd.data = utf8(`${JSON.stringify(result)}\n`)
}

function requestAnswer(line: Uint8Array, answer: (request: ChronologDeviceRequest) => ChronologDeviceReply): ChronologDeviceReply {
  const request = parseRequest(line)
  return 'error' in request ? request : answer(request)
}

/** The largest response body an `http` answer carries, as the gateway's response limit. */
export const CHRONOLOG_DEVICE_HTTP_MAX_BYTES = 8 * 1024 * 1024
/** The most the bodies of one request for several addresses take together: what one stored blob holds. */
export const CHRONOLOG_DEVICE_HTTP_MAX_ALL_BYTES = 16 * 1024 * 1024

/** The answer to an `http` call: a JSON line and an inline body, then the bytes of `body` when that is stored content. */
export interface ChronologDeviceHttpAnswer<Body> {
  readonly data: Uint8Array
  readonly body?: Body
}

/** What a program reads of a part of a receipt, and its length; null when it is no part. */
function answeredPart(part: JsonValue): { readonly told: JsonValue; readonly length: number } | null {
  if (!isObject(part)) return null
  if (typeof part.error === 'string') return { told: { error: `http:${part.error}` }, length: 0 }
  const { status, length } = part
  if (typeof status !== 'number' || typeof length !== 'number') return null
  return { told: { status, headers: isObject(part.headers) ? part.headers : {}, length }, length }
}

/**
 * The answer to an `http` call from its `chronolog-http-response/v2` receipt. `open` resolves the
 * receipt's `bodyRef` (a content-addressed blob) and `read` gives its bytes, once its size is known to fit.
 */
export function chronologDeviceHttpAnswer<Body extends { readonly byteLength: number }>(
  receiptJson: string, open: (ref: string) => Body, read: (body: Body) => Uint8Array, sha256Hex: (bytes: Uint8Array) => string,
): ChronologDeviceHttpAnswer<Body> {
  const fail = (code: string) => ({ data: utf8(`${JSON.stringify({ error: code })}\n`) })
  let receipt: unknown
  try { receipt = JSON.parse(receiptJson) } catch { return fail('http:invalid_receipt') }
  if (!isObject(receipt)) return fail('http:invalid_receipt')
  if (typeof receipt.error === 'string') return fail(`http:${receipt.error}`)
  const parts = Array.isArray(receipt.parts) ? receipt.parts.map(answeredPart) : null
  if ((parts === null ? typeof receipt.status !== 'number' : parts.includes(null)) || typeof receipt.sha256 !== 'string') return fail('http:invalid_receipt')
  let body: Body | undefined, bytes: Uint8Array
  if (typeof receipt.bodyRef === 'string') {
    body = open(receipt.bodyRef)
    if (body.byteLength > (parts === null ? CHRONOLOG_DEVICE_HTTP_MAX_BYTES : CHRONOLOG_DEVICE_HTTP_MAX_ALL_BYTES)) return fail('http:too_large')
    bytes = read(body)
  } else if (typeof receipt.base64 === 'string') bytes = base64ToBytes(receipt.base64)
  else return fail('http:invalid_receipt')
  const length = bytes.byteLength
  if (sha256Hex(bytes) !== receipt.sha256 || (parts !== null && parts.reduce((sum, part) => sum + part!.length, 0) !== length)) return fail('http:body_mismatch')
  const head = utf8(`${JSON.stringify({ value: parts === null
    ? { status: receipt.status, headers: isObject(receipt.headers) ? receipt.headers : {}, sha256: receipt.sha256, length }
    : { parts: parts.map(part => part!.told), sha256: receipt.sha256, length } })}\n`)
  if (body !== undefined) return { data: head, body }
  const data = new Uint8Array(head.byteLength + length)
  data.set(head)
  data.set(bytes, head.byteLength)
  return { data }
}
