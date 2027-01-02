/**
 * `/dev/http`: exchanges with the world outside, each a descriptor (docs/PROC_HTTP.md). A program writes a line that says what it
 * asks for and then the body, and reads a line with the answer and then what comes of that, as it comes.
 *
 * A run reaches nobody by itself. A long-running job says what it asks (`listed`), a device of the account that asks (`ListedExchange.account`) does it, and
 * what came is delivered in numbered parts (`arrive`). A one-shot run cannot wait: it has the answers from its start (`givenAnswers`), and ends at the first
 * request that has none (`AsksOutsideError`), to be made again with that. Without any `answers` in its inputs, every exchange is `offline`.
 */
import { bytesToBase64, bytesToHex, base64ToBytes, CanonicalError, decodeUtf8, joinBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, parseCasRef } from '@chronolog/records'
import { parseJson } from './guest-memory.js'
import type { PagedFile, StoredContent } from './paged-file.js'
import { InvalidCheckpointError } from './sandbox-errors.js'
import { ENTRY_BYTES } from './wasi-held.js'
import type { PipeBytes, ProcessSchedule } from './process-schedule.js'

export const HTTP_DEVICE = '/dev/http'
/** The exchanges that a job may have open. */
export const MAX_EXCHANGES = 256
const MAX_LINE_BYTES = 65_536, MAX_URL_CHARACTERS = 8192, MAX_HEADERS = 256
/** What the body of a request may have, and what the answers that a one-shot run is given may have together. */
export const MAX_BODY_BYTES = 64 * 1024 * 1024
/** A body is in blobs of this size, since a page reads and stores none of over 16 MiB (`MAX_BLOB_BYTES`). */
const BODY_PART_BYTES = 4 * 1024 * 1024
/** Headers that take more than this in a process's record are a blob. */
const INLINE_HEADERS_BYTES = 2048
/** What the exchanges in a process's record may take, and how many it names: the others come once some of these are over. */
const LISTED_BYTES = 16_384, MAX_LISTED = 64
const LINE_LIMITS = { maxBytes: 4 * MAX_LINE_BYTES, maxNodes: 4 * MAX_HEADERS, maxDepth: 4 }

/** What is asked for, as the process's record has it. `digest` is of the request with the headers themselves and the SHA-256 and size of its body. */
export interface ExchangeRequest {
  readonly digest: string
  /** Whose process asks, where that is not the account that started the job: only a device of theirs answers. */
  readonly account?: string
  readonly method: string
  readonly url: string
  readonly headers: readonly (readonly [string, string])[] | { readonly ref: string; readonly size: number }
  /** Its bytes are those of the blobs one after the other. */
  readonly body: { readonly refs: readonly string[]; readonly bytes: number } | null
}
/** An exchange that waits for parts of its answer: how many have come, with how many bytes of the body, and how many of those are read. */
export interface ListedExchange extends ExchangeRequest { readonly id: number; readonly n: number; readonly got: number; readonly taken: number }

/** A part of an answer. The reducer has checked it. */
export type AnswerPart =
  | { readonly head: { readonly status: number; readonly headers: readonly (readonly [string, string])[]; readonly url: string } }
  | { readonly data: string | { readonly bodyRef: string }; readonly size: number }
  | { readonly end: true }
  | { readonly error: string; readonly detail?: string }
export interface ExchangeAnswer { readonly id: number; readonly n: number; readonly parts: readonly AnswerPart[] }

/** What a job that reaches somebody has for its exchanges. */
export interface ExchangeHost {
  /** An empty file, for a body that is being written. */
  readonly file: () => PagedFile
  /** The bytes that the bodies of its exchanges may have together. */
  readonly room: number
  /** The account of the process that runs, where that did not start the job. */
  readonly account?: () => string | undefined
  /** Of a one-shot run: the answer to its next request, which it has already. */
  readonly given?: (request: ExchangeRequest, blobs: readonly Uint8Array[]) => readonly AnswerPart[]
  /** The bytes of a blob that such an answer names. */
  readonly stored?: (ref: string) => PipeBytes
}

/** A one-shot run asked for something that its inputs have no answer to. `blobs`: what the request names by reference. */
export class AsksOutsideError extends Error {
  readonly request: ExchangeRequest
  readonly blobs: readonly Uint8Array[]
  constructor(request: ExchangeRequest, blobs: readonly Uint8Array[]) {
    super('WASI_ASKS_OUTSIDE')
    this.request = request
    this.blobs = blobs
  }
}
/** A one-shot run that is made again asks for something else than the answer it has is for. */
export class AskedOtherwiseError extends Error {
  constructor() { super('WASI_ASKED_OTHERWISE') }
}

/** The whole answer to one request of a one-shot run, as its inputs have it (`answers`). */
export interface GivenAnswer { readonly digest: string; readonly method: string; readonly url: string; readonly parts: readonly AnswerPart[] }
/** Whether the program can be given `head` as the first line of an answer. */
const isLine = (head: JsonValue): boolean => {
  try { return canonicalJson(head, LINE_LIMITS).length > 0 } catch { return false }
}
/** The answers that a run's inputs give, or null where they are none. */
export function readAnswers(value: JsonValue | undefined): readonly GivenAnswer[] | null {
  const isText = (text: unknown): text is string => typeof text === 'string'
  const object = (at: JsonValue | undefined): Record<string, JsonValue> | null => at !== null && typeof at === 'object' && !Array.isArray(at) ? at as Record<string, JsonValue> : null
  const isPart = (value: JsonValue, i: number, all: readonly JsonValue[]): boolean => {
    const part = object(value), last = i === all.length - 1
    const only = (...keys: string[]) => part !== null && Object.keys(part).every(key => keys.includes(key))
    if (part === null) return false
    if (part.head !== undefined) {
      const head = object(part.head)
      return only('head') && i === 0 && !last && head !== null && Number.isSafeInteger(head.status) &&
        (head.status as number) >= 100 && (head.status as number) <= 599 && isText(head.url) && Array.isArray(head.headers) &&
        head.headers.every(pair => Array.isArray(pair) && pair.length === 2 && pair.every(isText)) && isLine(head)
    }
    if (part.end !== undefined) return only('end') && last && i > 0 && part.end === true
    if (part.error !== undefined) return only('error', 'detail') && last && isText(part.error) && part.error.length > 0 && (part.detail === undefined || (isText(part.detail) && part.detail.length <= 1024))
    const { data, size } = part, ref = isText(data) ? null : object(data)
    if (!only('data', 'size') || i === 0 || last || !Number.isSafeInteger(size) || (size as number) < 1) return false
    if (!isText(data)) return ref !== null && Object.keys(ref).length === 1 && isText(ref.bodyRef) && /^cas:sha256-[0-9a-f]{64}$/u.test(ref.bodyRef)
    try { return base64ToBytes(data).byteLength === size } catch { return false }
  }
  if (!Array.isArray(value)) return null
  return value.every((at: JsonValue) => {
    const answer = object(at)
    return answer !== null && [answer.digest, answer.method, answer.url].every(isText) && Array.isArray(answer.parts) && answer.parts.length > 0 && answer.parts.every(isPart)
  }) ? value : null
}
/**
 * What a run asks gets its `answers` one after the other: up to the first request that has none it is the run that asked for them. A request may say another
 * time or number than then: what counts is its method and address.
 */
export function givenAnswers(answers: readonly GivenAnswer[]): NonNullable<ExchangeHost['given']> {
  let next = 0
  return (request, blobs) => {
    const answer = answers[next++]
    if (answer === undefined) throw new AsksOutsideError(request, blobs)
    if (answer.digest !== request.digest && (answer.method !== request.method || answer.url !== request.url)) throw new AskedOtherwiseError()
    return answer.parts
  }
}

interface Request { readonly method: string; readonly url: string; readonly headers: readonly (readonly [string, string])[]; readonly length: number }
interface Exchange {
  readonly id: number
  /** What it reads comes by this pipe of the schedule. The end that is written to is kept until the answer is whole. */
  readonly pipe: number
  /** What there is of its first line. */
  line: { readonly parts: Uint8Array[]; size: number }
  /** Once that is whole, and until the body is. */
  writes?: { readonly request: Request; readonly body: PagedFile }
  /** Once that is, too: nothing can be written any more. `asks`: until the answer is whole. */
  sent?: true
  asks?: ExchangeRequest
  n: number
  got: number
  /** It was answered here, and nobody outside heard of it. */
  refused?: true
  /** The first line of the answer has come. */
  begun?: true
  /** The answer broke off after that. */
  broken?: true
}
/** An exchange in a checkpoint. */
interface StoredExchange extends Partial<Pick<Exchange, 'n' | 'got' | 'sent' | 'refused' | 'begun' | 'broken' | 'asks'>> {
  readonly id: number
  readonly pipe: number
  readonly lineBase64?: string
  readonly writes?: { readonly request: Request; readonly body: StoredContent }
}
export interface StoredExchanges { readonly nextId: number; readonly open: readonly StoredExchange[] }

const NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$/u
const VALUE = /^[\t\x20-\x7e\x80-\xff]*$/u
const PLACEHOLDER = /chronolog-secret-[0-9a-f]{32}/u
/** What a browser or the device says itself. Clients send some of these with every request, so they are left out and nobody is told. */
const NOT_SENT = new Set(['accept-encoding', 'connection', 'content-length', 'expect', 'host', 'keep-alive', 'te', 'trailer', 'transfer-encoding', 'upgrade'])
const isSent = (name: string, value: string): boolean =>
  !NOT_SENT.has(name) && !name.startsWith('proxy-') && !name.startsWith('sec-') && (name !== 'cookie' || PLACEHOLDER.test(value))

/** The request that the first line `text` makes, or what is wrong with it. */
export function readRequest(text: string): Request | string {
  let given: JsonValue
  try { given = parseJson(text) } catch { return 'the first line is not JSON' }
  if (given === null || typeof given !== 'object' || Array.isArray(given)) return 'the first line is not an object'
  const { method, url, headers = [], length = 0, ...rest } = given as Record<string, JsonValue>
  const [unknown] = Object.keys(rest)
  if (unknown !== undefined) return `unknown field: ${unknown.slice(0, 64)}`
  if (typeof method !== 'string' || !/^[A-Za-z]{1,32}$/u.test(method)) return 'method'
  const verb = method.toUpperCase()
  if (['CONNECT', 'TRACE', 'TRACK'].includes(verb)) return `method: ${verb} cannot be sent`
  if (typeof url !== 'string' || url.length > MAX_URL_CHARACTERS) return 'url'
  const parts = /^(https?):\/\/([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?([/?][\x21\x22\x24-\x5b\x5d-\x7e]*)?(?:#[\x21-\x7e]*)?$/iu.exec(url)
  if (parts === null) return 'url: an http or https address of ASCII characters, without a user'
  const [, scheme = '', host = '', port = '', path = '/'] = parts
  if (typeof length !== 'number' || !Number.isSafeInteger(length) || length < 0) return 'length'
  if (length > 0 && (verb === 'GET' || verb === 'HEAD')) return `${verb} has no body`
  if (!Array.isArray(headers) || headers.length > MAX_HEADERS) return 'headers'
  const kept: [string, string][] = []
  for (const header of headers) {
    if (!Array.isArray(header) || header.length !== 2) return 'headers: pairs of a name and a value'
    const [name, value] = header as readonly JsonValue[]
    if (typeof name !== 'string' || !NAME.test(name)) return 'headers: a name that is none'
    if (typeof value !== 'string' || !VALUE.test(value)) return `headers: the value of ${name}`
    if (isSent(name.toLowerCase(), value)) kept.push([name.toLowerCase(), value.replace(/^[\t ]+|[\t ]+$/gu, '')])
  }
  return { method: verb, url: `${scheme.toLowerCase()}://${host.toLowerCase()}${port}${path.startsWith('?') ? '/' : ''}${path}`, headers: kept, length }
}

/** The digest by which an answer names what it answers. */
export const requestDigest = ({ method, url, headers }: Omit<Request, 'length'>, body: { readonly sha256: string; readonly size: number } | null): string =>
  bytesToHex(sha256Sync(utf8(`chronolog/http/request/v3:${canonicalJson({ method, url, headers, body: body === null ? null : { sha256: body.sha256, size: body.size } }, LINE_LIMITS)}`)))

/** The exchanges that a job has open. */
export class Exchanges {
  readonly #open = new Map<number, Exchange>()
  /** Blobs that a request names and no checkpoint has stored yet, by the exchange. */
  readonly #unstored = new Map<number, Uint8Array[]>()
  #nextId = 1

  get size(): number { return this.#open.size }
  has(id: number): boolean { return this.#open.has(id) }
  /** Whether there has been any: the numbers go on from there. */
  get used(): boolean { return this.#nextId > 1 }

  /** A new one, whose answer comes by `pipe`: its number. */
  open(pipe: number): number {
    const id = this.#nextId++
    this.#open.set(id, { id, pipe, line: { parts: [], size: 0 }, n: 0, got: 0 })
    return id
  }

  /** The last descriptor of it is closed: nobody reads what comes. The pipe whose other end was kept for that, if it still was. */
  close(id: number): number | undefined {
    const x = this.#open.get(id)
    this.#open.delete(id)
    this.#unstored.delete(id)
    return x === undefined || this.#isOver(x) ? undefined : x.pipe
  }
  /** Whether nothing comes any more. */
  #isOver(x: Exchange): boolean { return x.refused === true || x.sent === true && x.asks === undefined }
  isBroken(id: number): boolean { return this.#open.get(id)?.broken === true }

  /**
   * Takes what the program writes. Answers how much: none once the request is whole. With its last byte that is out. `host`: who it reaches somebody by. After
   * an answer from here, such as `invalid`, the rest is taken and dropped, so that the program comes to read it.
   */
  write(id: number, bytes: Uint8Array, schedule: ProcessSchedule, host: ExchangeHost | undefined): number {
    const x = this.#open.get(id)!
    if (x.refused === true) return bytes.byteLength
    if (x.sent === true) return 0
    let at = 0, { writes } = x
    if (writes === undefined) {
      const end = bytes.indexOf(0x0a), part = bytes.subarray(0, end < 0 ? bytes.byteLength : end)
      const refuse = (error: string, detail?: string): number => {
        this.#refuse(x, error, detail, schedule)
        return bytes.byteLength
      }
      if (x.line.size + part.byteLength > MAX_LINE_BYTES) return refuse('invalid', 'the first line is longer than 64 KiB')
      if (end < 0) {
        x.line.parts.push(part)
        x.line.size += part.byteLength
        return bytes.byteLength
      }
      let text: string
      try { text = decodeUtf8(joinBytes([...x.line.parts, part])) } catch (error) {
        if (error instanceof CanonicalError) return refuse('invalid', 'the first line is not UTF-8')
        throw error
      }
      const request = readRequest(text)
      if (typeof request === 'string') return refuse('invalid', request)
      if (host === undefined) return refuse('offline')
      if (request.length > MAX_BODY_BYTES) return refuse('too_large', 'the body is longer than 64 MiB')
      if (request.length + this.#bodies() > host.room) return refuse('too_large', 'the bodies of the open exchanges are larger than the memory of a process')
      writes = { request, body: host.file() }
      at = end + 1
    }
    const { request, body } = writes, part = bytes.subarray(at, at + request.length - body.byteLength)
    at += part.byteLength
    if (body.byteLength + part.byteLength === request.length) this.#send(x, request, joinBytes([body.bytes(), part]), schedule, host!)
    else {
      body.write(body.byteLength, part)
      x.line = { parts: [], size: 0 }
      x.writes = writes
    }
    return at
  }
  /** The bytes of all bodies that a request has here or asks for with. */
  #bodies(): number { return [...this.#open.values()].reduce((sum, { writes, asks }) => sum + (writes?.request.length ?? asks?.body?.bytes ?? 0), 0) }

  #send(x: Exchange, { method, url, headers }: Request, bytes: Uint8Array, schedule: ProcessSchedule, host: ExchangeHost): void {
    const unstored: Uint8Array[] = []
    const store = (blob: Uint8Array): { readonly ref: string; readonly size: number } => {
      unstored.push(blob)
      return { ref: casRef(computeBlobDagHash(blob)), size: blob.byteLength }
    }
    const size = bytes.byteLength, parts = Array.from({ length: Math.ceil(size / BODY_PART_BYTES) }, (_, i) => bytes.subarray(i * BODY_PART_BYTES, (i + 1) * BODY_PART_BYTES))
    const body = size === 0 ? null : { refs: parts.map(part => store(part).ref), bytes: size }
    const text = utf8(canonicalJson(headers, LINE_LIMITS))
    const account = host.account?.()
    const asks = { digest: requestDigest({ method, url, headers }, body && { sha256: bytesToHex(sha256Sync(bytes)), size }), method, url, headers: text.byteLength > INLINE_HEADERS_BYTES ? store(text) : headers, body, ...(account === undefined ? {} : { account }) }
    x.line = { parts: [], size: 0 }
    delete x.writes
    Object.assign(x, { sent: true, asks })
    this.#unstored.set(x.id, unstored)
    schedule.feed(x.pipe, true)
    if (host.given !== undefined) this.arrive([{ id: x.id, n: 0, parts: host.given(asks, unstored) }], schedule, host.stored!)
  }

  /** Answers the program itself. */
  #refuse(x: Exchange, error: string, detail: string | undefined, schedule: ProcessSchedule): void {
    x.line = { parts: [], size: 0 }
    delete x.writes
    x.refused = true
    this.#fails(x, error, detail, schedule)
  }
  #over(x: Exchange, schedule: ProcessSchedule): void {
    delete x.asks
    this.#unstored.delete(x.id)
    schedule.feed(x.pipe, false)
    schedule.leave({ pipe: x.pipe, end: 'write' })
  }

  /** The program says that it writes no more. A request that is not whole is none. */
  end(id: number, schedule: ProcessSchedule): void {
    const x = this.#open.get(id)!
    if (x.sent !== true && x.refused !== true) this.#refuse(x, 'invalid', 'the request is not whole', schedule)
  }

  /** What has come from outside, each part once and in order. Of an exchange that is closed, or whose answer is whole, nobody hears. `stored`: the bytes of a blob. */
  arrive(answers: readonly ExchangeAnswer[], schedule: ProcessSchedule, stored: (ref: string, size: number) => PipeBytes): void {
    for (const { id, n, parts } of answers) {
      const x = this.#open.get(id)
      if (x === undefined || n > x.n) continue
      for (const part of parts.slice(x.n - n)) {
        if (x.asks === undefined) break
        x.n++
        if ('head' in part) {
          x.begun = true
          schedule.put(x.pipe, utf8(`${canonicalJson(part.head, LINE_LIMITS)}\n`))
        } else if ('data' in part) {
          x.got += part.size
          schedule.put(x.pipe, typeof part.data === 'string' ? base64ToBytes(part.data) : stored(part.data.bodyRef, part.size))
        } else if ('error' in part) this.#fails(x, part.error, part.detail, schedule)
        else this.#over(x, schedule)
      }
    }
  }
  #fails(x: Exchange, error: string, detail: string | undefined, schedule: ProcessSchedule): void {
    if (x.begun === true) x.broken = true
    else schedule.put(x.pipe, utf8(`${canonicalJson({ error, ...(detail === undefined ? {} : { detail }) })}\n`))
    this.#over(x, schedule)
  }

  /** The job is a copy of the one that asked, which gets the answers. Nobody knows here whether they come. */
  forked(schedule: ProcessSchedule): void {
    for (const x of this.#open.values()) if (x.asks !== undefined) this.#fails(x, 'uncertain', undefined, schedule)
  }

  /** Those that wait for parts of their answers, as the process's record has them: the first ones, if they are many. */
  listed(schedule: ProcessSchedule): ListedExchange[] {
    const listed: ListedExchange[] = []
    let bytes = 0
    for (const { id, pipe, asks, n, got } of this.#open.values()) {
      if (asks === undefined) continue
      // The first line lies before all of the body
      const entry = { id, ...asks, n, got, taken: got - Math.min(got, schedule.state(pipe).length) }
      bytes += utf8(JSON.stringify(entry)).byteLength
      if (listed.length > 0 && (bytes > LISTED_BYTES || listed.length === MAX_LISTED)) break
      listed.push(entry)
    }
    return listed
  }

  /** `save` keeps a body that is being written, `keep` a blob that a request names, of which `link` says that the checkpoint has it. */
  snapshot(save: (file: PagedFile) => StoredContent, keep: (blob: Uint8Array) => void, link: (hash: string) => void): StoredExchanges {
    for (const blobs of this.#unstored.values()) blobs.forEach(keep)
    return {
      nextId: this.#nextId,
      open: [...this.#open.values()].map(({ id, pipe, line, writes, sent, asks, n, got, refused, begun, broken }) => {
        for (const ref of refsOf(asks)) link(parseCasRef(ref))
        return {
          id, pipe, ...(line.size === 0 ? {} : { lineBase64: bytesToBase64(joinBytes(line.parts)) }), ...(writes === undefined ? {} : { writes: { request: writes.request, body: save(writes.body) } }),
          ...(sent === undefined ? {} : { sent }), ...(asks === undefined ? {} : { asks }), ...(n === 0 ? {} : { n }), ...(got === 0 ? {} : { got }),
          ...(refused === undefined ? {} : { refused }), ...(begun === undefined ? {} : { begun }), ...(broken === undefined ? {} : { broken }),
        }
      }),
    }
  }
  restore(state: StoredExchanges, load: (body: StoredContent) => PagedFile, schedule: ProcessSchedule): void {
    if (state.open.length > MAX_EXCHANGES || state.open.some(({ pipe, asks }) => asks !== undefined && !schedule.state(pipe).writers)) throw new InvalidCheckpointError()
    this.#nextId = state.nextId
    for (const { lineBase64 = '', writes, ...x } of state.open) {
      const line = base64ToBytes(lineBase64)
      this.#open.set(x.id, { n: 0, got: 0, ...x, line: { parts: [line], size: line.byteLength }, ...(writes === undefined ? {} : { writes: { request: writes.request, body: load(writes.body) } }) })
      if (x.asks !== undefined) schedule.feed(x.pipe, true)
    }
  }

  /** The bytes that they take, for the bound on a one-shot run. */
  get held(): number { return [...this.#open.values()].reduce((sum, { line }) => sum + ENTRY_BYTES + line.size, 0) }
}

const refsOf = (asks: ExchangeRequest | undefined): string[] => asks === undefined ? [] : [...asks.body?.refs ?? [], ...'ref' in asks.headers ? [asks.headers.ref] : []]
/** What a checkpoint that keeps `state` links for it. */
export const exchangeContents = (state: StoredExchanges | undefined): { readonly refs: readonly string[]; readonly bodies: readonly StoredContent[] } => ({
  refs: (state?.open ?? []).flatMap(({ asks }) => refsOf(asks)), bodies: (state?.open ?? []).flatMap(({ writes }) => writes === undefined ? [] : [writes.body]),
})
