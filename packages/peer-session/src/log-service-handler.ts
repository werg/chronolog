/** Serves a log's calls over HTTP (`createLogServiceHandler`): what a service's host runs and no page needs. */
import { assertKnownOptions, bytesToHex, optionKeys } from '@chronolog/canonical'
import { protocolMismatch } from '@chronolog/protocol'
import {
  CAS_BLOB_ENCODING_HEADER,
  CAS_PACK_MAGIC,
  CAS_PACK_MEDIA_TYPE,
  compressedCasBodyPlainLength,
  decodeCasNode,
  encodeCasPackEnd,
  encodeCasPackFrame,
  MERKLE_FANOUT,
  plainCasTransferBody,
  tryDecodeBlobTreeNode,
  tryDecodeMerklePageManifest,
} from '@chronolog/records'
import type { LogServiceHost } from './log-service.js'
import { decodeCompactBlobQuery, decodeCompactContentQuery, LOG_WIRE_TYPE } from './log-service-requests.js'
import { LOG_SERVICE_METHODS, type LogServiceApi, type LogServiceMethod } from './log-session.js'
import { decodeLogValue, decodeLogWire, encodeLogValue } from './log-wire.js'

/** Default request limit, except for individually bounded CAS uploads. */
export const LOG_SERVICE_MAX_BODY_BYTES = 4 * 1024 * 1024


async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const body = request.body
  if (body === null) return new Uint8Array(0)
  const reader = body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > maxBytes) {
        try {
          await reader.cancel()
        } catch {
          // ignore stream cancel errors after rejecting oversize body
        }
        return null
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  if (chunks.length === 1) return chunks[0]!
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return merged
}

function acceptsGzip(request: Request): boolean {
  const encoding = request.headers.get('accept-encoding')
  return encoding !== null && /\bgzip\b/iu.test(encoding)
}

/** `compress`: whether the caller takes gzip, where the answer goes by that. None: it is sent as it is to everybody. */
function reply(status: number, body: unknown, cache = 'no-store', compress?: boolean): Response {
  const encoded = encodeLogValue(body)
  if (compress === true && encoded.byteLength >= 1024 && typeof CompressionStream === 'function') {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoded)
        controller.close()
      },
    }).pipeThrough(new CompressionStream('gzip') as unknown as TransformStream<Uint8Array, Uint8Array>)
    return new Response(stream, {
      status,
      headers: {
        'content-type': LOG_WIRE_TYPE,
        'content-encoding': 'gzip',
        'vary': 'Accept-Encoding',
        'cache-control': cache,
      },
      encodeBody: 'manual',
    } as ResponseInit)
  }
  return new Response(encoded as BodyInit, { status, headers: { 'content-type': LOG_WIRE_TYPE, ...(compress === undefined ? {} : { 'vary': 'Accept-Encoding' }), 'cache-control': cache } })
}

/** `createLogServiceHandler(host, options)`. An unknown key is refused (`OPTION_UNKNOWN:<key>`). */
export interface LogServiceHandlerOptions {
  readonly prefix?: string
  /** The methods to serve (default `LOG_SERVICE_METHODS`); a host may withhold `openLog`, say. */
  readonly methods?: readonly LogServiceMethod[]
  /** A name for whom a request comes from, such as its network address (`LogServiceHost.call`). Without it all callers share one limit. */
  readonly caller?: (request: Request) => string | undefined
  readonly maxBodyBytes?: number
  /** Maximum uncompressed bytes emitted in one `GET /getBlob?...&t=pack` stream before `PACK_PARTIAL` (default 64 MiB). */
  readonly maxStreamPackBytes?: number
  /** Maximum CAS nodes emitted in one `GET /getBlob?...&t=pack` stream before `PACK_PARTIAL` (default 32,768). */
  readonly maxStreamPackNodes?: number
}

/** Calls that may carry content, and so more than the others. */
const CARRIES_CONTENT: ReadonlySet<string> = new Set(['putContent', 'submitEntries', 'submitTogether'])

const LOG_SERVICE_HANDLER_OPTIONS = optionKeys<LogServiceHandlerOptions>()(['prefix', 'methods', 'caller', 'maxBodyBytes', 'maxStreamPackBytes', 'maxStreamPackNodes'])

/**
 * Serve `POST {prefix}/{method}` for each allowed method, its arguments and its answer as `LOG_WIRE_TYPE`. `getContent` is compact `GET`-only
 * (immutable edge/browser cacheable); public `pullAfter` also accepts `GET`.
 * Every request names its protocol (`?protocol=<CHRONOLOG_PROTOCOL>`); another one is answered 409 `PROTOCOL_MISMATCH`.
 * Unmatched paths return `null`.
 */
export function createLogServiceHandler(
  host: { call(method: LogServiceMethod, args: readonly unknown[], caller?: string): Promise<unknown> },
  options?: LogServiceHandlerOptions,
): (request: Request) => Promise<Response | null> {
  assertKnownOptions(options, LOG_SERVICE_HANDLER_OPTIONS, 'createLogServiceHandler')
  const prefix = (options?.prefix ?? '/log').replace(/\/$/u, '')
  const allowed = new Set<string>(options?.methods ?? LOG_SERVICE_METHODS)
  return async request => {
    const { pathname: path, searchParams } = new URL(request.url)
    if (path !== prefix && !path.startsWith(`${prefix}/`)) return null
    // Before anything is read: what another protocol means by its bytes nobody here knows
    const mismatch = protocolMismatch(searchParams.get('protocol'))
    if (mismatch !== null) return reply(409, { error: mismatch.message })
    const method = path.slice(prefix.length + 1)
    if (method === 'getBlob' && allowed.has('getContent')) {
      if (request.method !== 'GET') return reply(405, { error: 'LOG_METHOD_NOT_ALLOWED: getBlob uses GET' })
      return blobByGet(host, request, options)
    }
    if (!allowed.has(method)) return reply(404, { error: `LOG_METHOD_UNKNOWN: ${method}` })
    if (method === 'getContent') {
      if (request.method !== 'GET') return reply(405, { error: 'LOG_METHOD_NOT_ALLOWED: getContent uses GET' })
      return contentByGet(host, request)
    }
    if (request.method === 'GET' && method === 'pullAfter') return pullByGet(host, new URL(request.url), acceptsGzip(request))
    if (request.method === 'GET' && method === 'boot') return bootByGet(host, new URL(request.url), acceptsGzip(request))
    if (request.method !== 'POST') return reply(405, { error: 'LOG_METHOD_NOT_ALLOWED: use POST' })
    if (request.headers.get('content-type') !== LOG_WIRE_TYPE) return reply(415, { error: `LOG_WIRE_TYPE: send ${LOG_WIRE_TYPE}` })
    // Allow one 4 MiB node, its link envelope, and signed root list (or the content sent with entries).
    // Explicit deployment limits still take precedence for every method.
    const maxBody = options?.maxBodyBytes ?? (CARRIES_CONTENT.has(method) || method === 'openLog' ? 6 * 1024 * 1024 : LOG_SERVICE_MAX_BODY_BYTES)
    const declaredHeader = request.headers.get('content-length')
    if (declaredHeader !== null) {
      const declared = Number(declaredHeader)
      if (!Number.isFinite(declared) || declared < 0 || declared > maxBody) return reply(413, { error: 'LOG_BODY_TOO_LARGE' })
    }
    const bytes = await readBoundedBytes(request, maxBody)
    if (bytes === null) return reply(413, { error: 'LOG_BODY_TOO_LARGE' })
    let args: unknown
    try {
      args = bytes.byteLength === 0 ? [] : decodeLogValue(bytes)
    } catch {
      return reply(400, { error: 'LOG_WIRE_MALFORMED: the body cannot be read' })
    }
    if (!Array.isArray(args)) return reply(400, { error: 'LOG_WIRE_MALFORMED: the body must be an argument list' })
    try {
      const result = await host.call(method as LogServiceMethod, args, options?.caller?.(request))
      return reply(200, { result }, 'no-store', acceptsGzip(request))
    } catch (err) {
      return reply(400, { error: err instanceof Error ? err.message : String(err) })
    }
  }
}

/** How long a cache may keep an unsigned public cold-start `boot` answer (writes invalidate at edge; clients pull tail after boot). */
export const BOOT_CACHE_PUBLIC_SECONDS = 300
/** How long a cache may keep a public pull's page whose entries are all settled (`more`). */
export const PULL_CACHE_SETTLED_SECONDS = 300
/** How long a cache may keep a public pull's last page, when the pull names the notice it follows. */
export const PULL_CACHE_TAIL_SECONDS = 30
/** Public content is addressed by hash; a missing node can still be published later. */
export const CONTENT_CACHE_IMMUTABLE_SECONDS = 31_536_000
const IMMUTABLE_CACHE = `public, max-age=${CONTENT_CACHE_IMMUTABLE_SECONDS}, immutable`

function getArguments(url: URL): unknown {
  try {
    const a = url.searchParams.get('a')
    return a === null || a.length > 4096 ? null : decodeLogWire(a)
  } catch {
    return null
  }
}

async function contentByGet(host: Pick<LogServiceHost, 'call'>, request: Request): Promise<Response> {
  const args = decodeCompactContentQuery(new URL(request.url))
  if (args === null) return reply(400, { error: 'LOG_WIRE_MALFORMED: GET getContent requires the compact query parameter h, and l where it names a log' })
  try {
    const result = await host.call('getContent', args) as Awaited<ReturnType<LogServiceApi['getContent']>>
    // A byte-limited prefix is immutable too: omitted hashes are requested separately, not absent.
    const cache = Array.isArray(result.absent) && result.absent.length === 0 && Array.isArray(result.nodes) && result.nodes.length > 0
      ? IMMUTABLE_CACHE : 'no-store'
    // Who takes nodes compressed gets them so: once more would only take time
    return reply(200, { result }, cache, args.length === 3 && args[2].encodings?.includes('deflate-raw') === true ? undefined : acceptsGzip(request))
  } catch (err) {
    return reply(400, { error: err instanceof Error ? err.message : String(err) })
  }
}

const MAX_STREAM_BLOB_BYTES = 128 * 1024 * 1024
const DEFAULT_MAX_STREAM_PACK_BYTES = 64 * 1024 * 1024
const DEFAULT_MAX_STREAM_PACK_NODES = 32_768
const PACK_BFS_BATCH = 64
const BLOB_LEAF_BATCH = 8
const MERKLE_LEAF_BATCH = 256
const MERKLE_INTERIOR_BATCH = 16
const MERKLE_ZERO_HASH = '0'.repeat(64)
const MERKLE_ZERO_CHUNK = new Uint8Array(65_536)

type MerkleStackItem =
  | { readonly kind: 'node'; readonly hash: string; readonly depth: number; readonly pageCount: number }
  | { readonly kind: 'zero'; readonly pages: number }

function blobStreamResponse(
  stream: ReadableStream<Uint8Array>,
  contentType: string,
  wantGzip: boolean,
  rawContentLength?: number,
  cacheControl = IMMUTABLE_CACHE,
): Response {
  if (wantGzip && typeof CompressionStream === 'function') {
    const compressed = stream.pipeThrough(new CompressionStream('gzip') as unknown as TransformStream<Uint8Array, Uint8Array>)
    return new Response(compressed, {
      status: 200,
      headers: {
        'content-type': contentType,
        [CAS_BLOB_ENCODING_HEADER]: 'gzip',
        'cache-control': cacheControl,
      },
    })
  }
  return new Response(stream, {
    status: 200,
    headers: {
      'content-type': contentType,
      ...(rawContentLength !== undefined ? { 'content-length': String(rawContentLength) } : {}),
      'cache-control': cacheControl,
    },
  })
}

async function blobByGet(
  host: Pick<LogServiceHost, 'call'>,
  request: Request,
  handlerOptions?: Pick<LogServiceHandlerOptions, 'maxStreamPackBytes' | 'maxStreamPackNodes'>,
): Promise<Response> {
  const parsed = decodeCompactBlobQuery(new URL(request.url))
  if (parsed === null) return reply(400, { error: 'LOG_WIRE_MALFORMED: GET getBlob requires the compact query parameter h, and l where it names a log' })
  const { logId, hash, mediaType, encoding } = parsed
  const wantGzip = encoding === 'gzip'
  const contentType = mediaType === 'wasm'
    ? 'application/wasm'
    : mediaType === 'pack'
      ? CAS_PACK_MEDIA_TYPE
      : 'application/octet-stream'
  const loadNodes = async (hashes: readonly string[]): Promise<Map<string, { readonly bytes: Uint8Array; readonly links: readonly string[]; readonly encoded: Uint8Array }>> => {
    const unique = [...new Set(hashes)]
    const out = new Map<string, { readonly bytes: Uint8Array; readonly links: readonly string[]; readonly encoded: Uint8Array }>()
    let remaining = unique
    while (remaining.length > 0) {
      const res = await host.call('getContent', [logId, remaining, { closure: false, maxBytes: 2 * 1024 * 1024 }]) as Awaited<ReturnType<LogServiceApi['getContent']>>
      let added = 0
      for (const entry of res.nodes ?? []) {
        if (out.has(entry.hash)) continue
        const plain = plainCasTransferBody(entry.hash, entry.encoded, MAX_STREAM_BLOB_BYTES)
        const decoded = decodeCasNode(plain)
        out.set(entry.hash, { bytes: decoded.bytes, links: decoded.links, encoded: plain })
        added++
      }
      if (added === 0) break
      remaining = remaining.filter(h => !out.has(h))
    }
    return out
  }
  try {
    const rootMap = await loadNodes([hash])
    const root = rootMap.get(hash)
    if (root === undefined) return reply(404, { error: 'LOG_BLOB_NOT_FOUND' })
    // A graph still on its way here (children come first) has no root yet that vouches for it. A file of it isn't given: its reader couldn't tell that some is
    // missing. A pack says where it ends, so it brings what is here, and the reader asks for the rest. Nobody keeps that answer
    const whole = root.links.length === 0
      || (await host.call('holdsContent', [logId, [hash]]) as Awaited<ReturnType<LogServiceApi['holdsContent']>>).held.includes(hash)
    if (!whole && mediaType !== 'pack') return reply(404, { error: 'LOG_BLOB_NOT_FOUND' })
    if (mediaType === 'pack') {
      const maxPackBytes = handlerOptions?.maxStreamPackBytes ?? DEFAULT_MAX_STREAM_PACK_BYTES
      const maxPackNodes = handlerOptions?.maxStreamPackNodes ?? DEFAULT_MAX_STREAM_PACK_NODES
      // Each node goes as the log has it stored: this host neither packs it again nor unpacks it
      const prefetched = new Map<string, { readonly body: Uint8Array; readonly plainBytes: number; readonly links: readonly string[] }>([
        [hash, { body: root.encoded, plainBytes: root.encoded.byteLength, links: root.links }],
      ])
      const queue: string[] = [hash]
      const enqueued = new Set<string>([hash])
      const emitted = new Set<string>()
      const stream = new ReadableStream<Uint8Array>({
        async start(controller) {
          try {
            controller.enqueue(CAS_PACK_MAGIC)
            let emittedBytes = 0
            let emittedNodes = 0
            let partial = false, gaps = false
            while (queue.length > 0 && !partial) {
              const batch = queue.splice(0, PACK_BFS_BATCH)
              let missing = batch.filter(h => !prefetched.has(h))
              while (missing.length > 0) {
                const res = await host.call('getContent', [logId, missing, { encodings: ['deflate-raw'], closure: true, links: true }]) as Awaited<ReturnType<LogServiceApi['getContent']>>
                let added = 0
                for (const entry of res.nodes ?? []) {
                  if (prefetched.has(entry.hash) || emitted.has(entry.hash)) continue
                  const links = entry.links ?? decodeCasNode(plainCasTransferBody(entry.hash, entry.encoded, MAX_STREAM_BLOB_BYTES)).links
                  prefetched.set(entry.hash, { body: entry.encoded, plainBytes: compressedCasBodyPlainLength(entry.encoded) ?? entry.encoded.byteLength, links })
                  added++
                }
                if (added === 0) break
                missing = missing.filter(h => !prefetched.has(h))
              }
              for (const h of batch) {
                const entry = prefetched.get(h)
                prefetched.delete(h)
                if (entry === undefined && whole) throw new Error(`LOG_BLOB_NODE_MISSING:${h}`)
                if (entry === undefined) { gaps = true; continue }
                if (emittedNodes > 0 && (emittedNodes + 1 > maxPackNodes || emittedBytes + entry.plainBytes > maxPackBytes)) {
                  partial = true
                  break
                }
                controller.enqueue(encodeCasPackFrame(entry.body))
                emitted.add(h)
                emittedNodes++
                emittedBytes += entry.plainBytes
                for (const link of entry.links) {
                  if (!enqueued.has(link)) {
                    enqueued.add(link)
                    queue.push(link)
                  }
                }
              }
            }
            controller.enqueue(encodeCasPackEnd(!partial && !gaps))
            controller.close()
          } catch (err) {
            controller.error(err)
          }
        },
      })
      // Its nodes are compressed one by one already: once more takes as long as sending it, for 0.3 %
      return blobStreamResponse(stream, contentType, false, undefined, whole ? IMMUTABLE_CACHE : 'no-store')
    }
    const tree = tryDecodeBlobTreeNode(root.bytes, root.links)
    if (tree === null) {
      const merkle = tryDecodeMerklePageManifest(root.bytes, root.links)
      if (merkle !== null) {
        if (merkle.byteLength > MAX_STREAM_BLOB_BYTES) return reply(413, { error: 'LOG_BLOB_TOO_LARGE' })
        if (merkle.byteLength === 0) {
          return new Response(new Uint8Array(0), {
            status: 200,
            headers: {
              'content-type': contentType,
              'content-length': '0',
              'cache-control': IMMUTABLE_CACHE,
            },
          })
        }
        const totalBytes = merkle.byteLength
        const pageSize = merkle.pageSize
        const totalPages = Math.ceil(totalBytes / pageSize)
        const stack: MerkleStackItem[] = merkle.treeRoot === null
          ? [{ kind: 'zero', pages: totalPages }]
          : [{ kind: 'node', hash: merkle.treeRoot, depth: merkle.depth, pageCount: totalPages }]
        const pushZero = (pages: number): void => {
          if (pages <= 0) return
          const top = stack[stack.length - 1]
          if (top !== undefined && top.kind === 'zero') {
            stack[stack.length - 1] = { kind: 'zero', pages: top.pages + pages }
          } else {
            stack.push({ kind: 'zero', pages })
          }
        }
        const stream = new ReadableStream<Uint8Array>({
          async start(controller) {
            try {
              let emitted = 0
              const emitZeros = (countBytes: number): void => {
                let left = Math.min(countBytes, totalBytes - emitted)
                while (left > 0) {
                  const n = Math.min(left, MERKLE_ZERO_CHUNK.byteLength)
                  controller.enqueue(n === MERKLE_ZERO_CHUNK.byteLength ? MERKLE_ZERO_CHUNK : MERKLE_ZERO_CHUNK.subarray(0, n))
                  emitted += n
                  left -= n
                }
              }
              while (stack.length > 0) {
                const head = stack[stack.length - 1]!
                if (head.kind === 'zero') {
                  stack.pop()
                  emitZeros(head.pages * pageSize)
                  continue
                }
                if (head.depth > 0) {
                  const targetDepth = head.depth
                  const interiors: Extract<MerkleStackItem, { kind: 'node' }>[] = []
                  while (stack.length > 0 && interiors.length < MERKLE_INTERIOR_BATCH) {
                    const top = stack[stack.length - 1]!
                    if (top.kind !== 'node' || top.depth !== targetDepth) break
                    interiors.push(stack.pop() as Extract<MerkleStackItem, { kind: 'node' }>)
                  }
                  const loaded = await loadNodes(interiors.map(item => item.hash))
                  const stride = MERKLE_FANOUT ** (targetDepth - 1)
                  // Expand in reverse so `interiors[0]`'s children end up on top of `stack` in exact order.
                  for (let idx = interiors.length - 1; idx >= 0; idx--) {
                    const item = interiors[idx]!
                    const node = loaded.get(item.hash)
                    if (node === undefined) throw new Error(`LOG_BLOB_NODE_MISSING:${item.hash}`)
                    if (node.bytes.byteLength !== MERKLE_FANOUT * 32) throw new Error('LOG_BLOB_MERKLE_INTERIOR_INVALID')
                    const slotCount = Math.ceil(item.pageCount / stride)
                    for (let slot = slotCount - 1; slot >= 0; slot--) {
                      const slotPages = Math.min(stride, item.pageCount - slot * stride)
                      const childHex = bytesToHex(node.bytes.subarray(slot * 32, (slot + 1) * 32))
                      if (childHex === MERKLE_ZERO_HASH) {
                        pushZero(slotPages)
                      } else {
                        stack.push({ kind: 'node', hash: childHex, depth: targetDepth - 1, pageCount: slotPages })
                      }
                    }
                  }
                  continue
                }
                // Leaf run: batch up to MERKLE_LEAF_BATCH non-zero leaves in one getContent call.
                const items: MerkleStackItem[] = []
                const leafHashes: string[] = []
                while (stack.length > 0 && leafHashes.length < MERKLE_LEAF_BATCH) {
                  const top = stack[stack.length - 1]!
                  if (top.kind === 'node' && top.depth > 0) break
                  stack.pop()
                  items.push(top)
                  if (top.kind === 'node') leafHashes.push(top.hash)
                }
                const loaded = leafHashes.length > 0 ? await loadNodes(leafHashes) : new Map<string, { readonly bytes: Uint8Array; readonly links: readonly string[] }>()
                for (const item of items) {
                  if (item.kind === 'zero') {
                    emitZeros(item.pages * pageSize)
                  } else {
                    const node = loaded.get(item.hash)
                    if (node === undefined) throw new Error(`LOG_BLOB_NODE_MISSING:${item.hash}`)
                    if (node.bytes.byteLength !== pageSize) throw new Error('LOG_BLOB_MERKLE_LEAF_INVALID')
                    const take = Math.min(pageSize, totalBytes - emitted)
                    if (take > 0) {
                      controller.enqueue(take === pageSize ? node.bytes : node.bytes.subarray(0, take))
                      emitted += take
                    }
                  }
                }
              }
              if (emitted !== totalBytes) throw new Error('LOG_BLOB_SIZE_MISMATCH')
              controller.close()
            } catch (err) {
              controller.error(err)
            }
          },
        })
        return blobStreamResponse(stream, contentType, wantGzip, totalBytes)
      }
      if (root.bytes.byteLength > MAX_STREAM_BLOB_BYTES) return reply(413, { error: 'LOG_BLOB_TOO_LARGE' })
      if (wantGzip && typeof CompressionStream === 'function') {
        const leafStream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(root.bytes)
            controller.close()
          },
        })
        return blobStreamResponse(leafStream, contentType, true, root.bytes.byteLength)
      }
      return new Response(root.bytes as BodyInit, {
        status: 200,
        headers: {
          'content-type': contentType,
          'content-length': String(root.bytes.byteLength),
          'cache-control': IMMUTABLE_CACHE,
        },
      })
    }
    if (tree.bytes > MAX_STREAM_BLOB_BYTES) return reply(413, { error: 'LOG_BLOB_TOO_LARGE' })
    // Stream interior/leaf `chronolog-blob/v1` nodes in exact order without holding the full blob in RAM.
    const stack: { readonly hash: string; readonly depth: number }[] = tree.children.map(c => ({ hash: c.hash, depth: 1 })).reverse()
    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        try {
          let emitted = 0
          while (stack.length > 0) {
            const batchItems: { readonly hash: string; readonly depth: number }[] = []
            while (stack.length > 0 && batchItems.length < BLOB_LEAF_BATCH) {
              batchItems.push(stack.pop()!)
            }
            const loaded = await loadNodes(batchItems.map(item => item.hash))
            for (let i = 0; i < batchItems.length; i++) {
              const item = batchItems[i]!
              const node = loaded.get(item.hash)
              if (node === undefined) throw new Error(`LOG_BLOB_NODE_MISSING:${item.hash}`)
              const sub = tryDecodeBlobTreeNode(node.bytes, node.links)
              if (sub !== null) {
                if (item.depth > 8) throw new Error('LOG_BLOB_DEPTH_EXCEEDED')
                // Push remaining batch items back first, then sub's children on top so order is exact.
                for (let j = batchItems.length - 1; j > i; j--) stack.push(batchItems[j]!)
                for (let j = sub.children.length - 1; j >= 0; j--) {
                  stack.push({ hash: sub.children[j]!.hash, depth: item.depth + 1 })
                }
                break
              }
              emitted += node.bytes.byteLength
              if (emitted > tree.bytes) throw new Error('LOG_BLOB_SIZE_MISMATCH')
              controller.enqueue(node.bytes)
            }
          }
          if (emitted !== tree.bytes) throw new Error('LOG_BLOB_SIZE_MISMATCH')
          controller.close()
        } catch (err) {
          controller.error(err)
        }
      },
    })
    return blobStreamResponse(stream, contentType, wantGzip, tree.bytes)
  } catch (err) {
    return reply(400, { error: err instanceof Error ? err.message : String(err) })
  }
}

/**
 * A public domain's pull as a GET (`<prefix>/pullAfter?a=<wire args>&s=<notice>`), which caches in
 * front of the service (an edge cache, the browser's) may keep: a page with more after it never
 * changes (the service appends after it), kept `PULL_CACHE_SETTLED_SECONDS`; the last page is kept `PULL_CACHE_TAIL_SECONDS`
 * only when the pull names the notice it follows (`s`: the client's last signal and the settlement
 * mark of the last `$log` notice it heard), so a pull after a notice gets a page made after it. A
 * withdrawn entry's body may stay in such a cache that long.
 * A signed (non-public) pull is a POST.
 */
async function pullByGet(host: { call(method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> }, url: URL, compress = false): Promise<Response> {
  const args = getArguments(url)
  if (!Array.isArray(args) || args.length < 3 || args.length > 4) return reply(400, { error: 'LOG_WIRE_MALFORMED: a GET pull carries its arguments in a' })
  const options = args[3] as { reader?: unknown; limit?: unknown } | undefined
  if (options !== undefined && (options === null || typeof options !== 'object' || options.reader !== undefined || Object.keys(options).some(k => k !== 'limit' && k !== 'votesAfter'))) {
    return reply(400, { error: 'LOG_WIRE_MALFORMED: a signed pull is a POST' })
  }
  try {
    const result = (await host.call('pullAfter', args)) as { readonly more?: boolean }
    const cache = result.more === true ? `public, max-age=${PULL_CACHE_SETTLED_SECONDS}`
      : url.searchParams.has('s') ? `public, max-age=${PULL_CACHE_TAIL_SECONDS}` : 'no-store'
    return reply(200, { result }, cache, compress)
  } catch (err) {
    return reply(400, { error: err instanceof Error ? err.message : String(err) })
  }
}

/**
 * An unsigned cold-start `boot` (`<prefix>/boot?a=<wire args>`) carries only public authority,
 * public domain checkpoints, and public entries, so an edge cache can absorb anonymous landing
 * bursts in a single edge hit without scanning R2 per visitor. Signed or cursor-resuming boots
 * stay `POST` (`no-store`).
 */
async function bootByGet(host: { call(method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> }, url: URL, compress = false): Promise<Response> {
  const args = getArguments(url)
  if (!Array.isArray(args) || args.length !== 1) return reply(400, { error: 'LOG_WIRE_MALFORMED: a GET boot carries its arguments in a' })
  const req = args[0] as { reader?: unknown; cursors?: unknown } | null
  if (req === null || typeof req !== 'object' || Array.isArray(req)) {
    return reply(400, { error: 'LOG_WIRE_MALFORMED: a GET boot requires a boot request object' })
  }
  if (req.reader !== undefined) {
    return reply(400, { error: 'LOG_WIRE_MALFORMED: a signed boot is a POST' })
  }
  if (req.cursors !== undefined && (typeof req.cursors !== 'object' || req.cursors === null || Array.isArray(req.cursors) || Object.keys(req.cursors).length > 0)) {
    return reply(400, { error: 'LOG_WIRE_MALFORMED: a cursor boot is a POST' })
  }
  try {
    const result = await host.call('boot', args)
    return reply(200, { result }, `public, max-age=${BOOT_CACHE_PUBLIC_SECONDS}`, compress)
  } catch (err) {
    return reply(400, { error: err instanceof Error ? err.message : String(err) })
  }
}
