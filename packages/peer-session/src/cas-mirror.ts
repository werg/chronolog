import {
  assertCanonicalCbor,
  assertKnownOptions,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  equalBytes,
  optionKeys,
  type CborMapKey,
  type CborValue,
} from '@chronolog/canonical'
import {
  casRef,
  computeCasHash,
  CAS_TRANSFER_MAX_INFLATED_BYTES,
  decodeCasBody,
  decodeCasNode,
  decodeTreeNode,
  encodeCasBody,
  encodeCasNode,
  hashCasNode,
  isCompressedCasBody,
  type CasCompression,
  normalizePosixPath,
  parseCasRef,
  tryParseCasRef,
  type BytesStore,
  type ContentAddressedStore,
} from '@chronolog/records'

const HEX32 = /^[0-9a-f]{64}$/u

export const CAS_NODE_MEDIA_TYPE = 'application/vnd.chronolog.cas-node+cbor'
export const CAS_SUBGRAPH_MEDIA_TYPE = 'application/vnd.chronolog.cas-subgraph+cbor'
/**
 * Says which node body encodings a side reads (`deflate-raw`). On a request: the client reads
 * compressed bodies in a subgraph reply. On a response: the server reads them in a pushed batch
 * or node. Only the plain canonical bytes are ever hashed; a body's encoding is in its first bytes
 * (`encodeCasBody`), so a reader never relies on this header to decode one.
 */
export const CAS_BODY_ENCODING_HEADER = 'Chronolog-Cas-Encoding'

export interface MirrorCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
}

export interface CasMirrorStore {
  getNode(hash: string): Promise<Uint8Array | null>
  hasNode?(hash: string): Promise<boolean>
  putNode?(hash: string, encodedNode: Uint8Array): Promise<void>
}

/**
 * Verify raw, pre-encoded or compressed (`encodeCasBody`) CAS node bytes against expectedHash and
 * return canonical CasNode bytes. A compressed body is inflated within `maxBytes` and checked by
 * the hash of what it inflates to; `budget.inflated` totals one transfer's inflated bytes.
 */
export function normalizeVerifiedCasNode(
  expectedHash: string, raw: Uint8Array, maxBytes = 4 * 1024 * 1024,
  budget: { inflated: number; readonly max?: number } = { inflated: 0 },
): Uint8Array | null {
  if (!HEX32.test(expectedHash)) return null
  if (raw.byteLength > maxBytes + 65_536) return null
  if (isCompressedCasBody(raw)) {
    let plain: Uint8Array | null = null
    try { plain = decodeCasBody(raw, maxBytes + 65_536) } catch { /* maybe a bare leaf that looks like a frame */ }
    if (plain !== null) {
      budget.inflated += plain.byteLength
      if (budget.inflated > (budget.max ?? CAS_TRANSFER_MAX_INFLATED_BYTES)) return null
      if (hashCasNode(plain) === expectedHash) return normalizeVerifiedCasNode(expectedHash, plain, maxBytes)
    }
  }
  if (hashCasNode(raw) === expectedHash) {
    try {
      const node = decodeCasNode(raw)
      if (!equalBytes(encodeCasNode(node.bytes, node.links), raw)) return null
      return raw.slice()
    } catch {
      return null
    }
  }
  if (raw.byteLength <= maxBytes && computeCasHash(raw, []) === expectedHash) {
    return encodeCasNode(raw, [])
  }
  return null
}

/** Encode a CAS subgraph response/batch payload as canonical CBOR. */
export function encodeCasSubgraphBundle(rootHash: string, nodes: readonly MirrorCasNode[]): Uint8Array {
  const entries: CborValue[] = nodes.map(n => [n.hash, n.bytes])
  return encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
    ['format', 'chronolog-cas-subgraph/v1'],
    ['nodes', entries],
    ['root', rootHash],
  ]))
}

/** Decode a CAS subgraph bundle produced by `encodeCasSubgraphBundle`. */
export function decodeCasSubgraphBundle(bytes: Uint8Array): { readonly root: string; readonly nodes: readonly MirrorCasNode[] } {
  const decoded = assertCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: 32 * 1024 * 1024 })
  if (!(decoded instanceof Map)) throw new Error('CAS_SUBGRAPH_BUNDLE_INVALID')
  const map = decoded as ReadonlyMap<CborMapKey, CborValue>
  if (map.get('format') !== 'chronolog-cas-subgraph/v1') throw new Error('CAS_SUBGRAPH_BUNDLE_INVALID')
  const root = map.get('root')
  const rawNodes = map.get('nodes')
  if (typeof root !== 'string' || !HEX32.test(root) || !Array.isArray(rawNodes)) {
    throw new Error('CAS_SUBGRAPH_BUNDLE_INVALID')
  }
  const nodes: MirrorCasNode[] = []
  for (const item of rawNodes) {
    if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string' || !(item[1] instanceof Uint8Array)) {
      throw new Error('CAS_SUBGRAPH_BUNDLE_INVALID')
    }
    if (!HEX32.test(item[0])) throw new Error('CAS_SUBGRAPH_BUNDLE_INVALID')
    nodes.push({ hash: item[0], bytes: item[1].slice() })
  }
  return { root, nodes }
}

export interface BytesStoreCasMirrorStoreOptions {
  /** Key prefix for every mirror record (default `mirror/`). */
  readonly prefix?: string
  /** How node bodies are held (`deflate-raw`, the default, or `none`); either reads back. */
  readonly compression?: CasCompression
}

const BYTES_STORE_CAS_MIRROR_STORE_OPTIONS = optionKeys<BytesStoreCasMirrorStoreOptions>()(['prefix', 'compression'])

/** Back a `CasMirrorStore` with any Chronolog `BytesStore` (Memory, node:sqlite, DO SQLite, IndexedDB). */
export function createBytesStoreCasMirrorStore(store: BytesStore, options: BytesStoreCasMirrorStoreOptions = {}): CasMirrorStore {
  assertKnownOptions(options, BYTES_STORE_CAS_MIRROR_STORE_OPTIONS, 'createBytesStoreCasMirrorStore')
  const prefix = options.prefix ?? 'mirror/'
  return {
    async getNode(hash: string): Promise<Uint8Array | null> {
      return store.get(`${prefix}cas/${hash}`)
    },
    async hasNode(hash: string): Promise<boolean> {
      return (await store.get(`${prefix}cas/${hash}`)) !== null
    },
    // Held compressed when that saves (`encodeCasBody`); `getNode` returns the stored body, which
    // the handler verifies by inflating and hashing it.
    async putNode(hash: string, encodedNode: Uint8Array): Promise<void> {
      await store.put(`${prefix}cas/${hash}`, options.compression === 'none' ? encodedNode : encodeCasBody(encodedNode))
    },
  }
}

/**
 * Expose the **public** partition of an existing `ContentAddressedStore` as a `CasMirrorStore`.
 * The private partition is never reachable through a mirror: mirrors are public HTTP surfaces.
 */
export function createCasAdapterMirrorStore(cas: ContentAddressedStore): CasMirrorStore {
  return {
    // The stored compressed body where there is one, so a subgraph reply need not deflate again.
    getNode: async hash => (await cas.getTransferBody(hash))?.body ?? null,
    hasNode: async hash => cas.hasSync(hash, 'public') || (await cas.getRaw(hash, 'public')) !== null,
    putNode: async (hash, encodedNode) => {
      await cas.putRaw(hash, encodedNode, 'public')
    },
  }
}

function parseHashSegment(segment: string): string | null {
  const stripped = segment.startsWith('sha256-') ? segment.slice('sha256-'.length) : segment
  return HEX32.test(stripped) ? stripped : null
}

function etagMatches(condition: string | null, etag: string): boolean {
  if (condition === null) return false
  const cleanTarget = etag.replace(/^W\//u, '')
  return condition.split(',').some(part => {
    const t = part.trim()
    return t === '*' || t.replace(/^W\//u, '') === cleanTarget
  })
}

function guessMediaType(path: string): string {
  const ext = path.slice(path.lastIndexOf('.') + 1).toLowerCase()
  switch (ext) {
    case 'html': case 'htm': return 'text/html; charset=utf-8'
    case 'js': case 'mjs': return 'text/javascript; charset=utf-8'
    case 'css': return 'text/css; charset=utf-8'
    case 'json': return 'application/json; charset=utf-8'
    case 'svg': return 'image/svg+xml'
    case 'png': return 'image/png'
    case 'jpg': case 'jpeg': return 'image/jpeg'
    case 'webp': return 'image/webp'
    case 'wasm': return 'application/wasm'
    case 'txt': case 'md': return 'text/plain; charset=utf-8'
    default: return 'application/octet-stream'
  }
}

async function readBlobBytesFromMirrorStore(
  store: CasMirrorStore,
  hash: string,
  maxBytes: number,
  depth = 0,
): Promise<Uint8Array | null> {
  if (depth > 8) throw new Error('CAS_BLOB_DEPTH_EXCEEDED')
  const raw = await store.getNode(hash)
  if (raw === null) return null
  const verified = normalizeVerifiedCasNode(hash, raw, maxBytes)
  if (verified === null) throw new Error(`CAS_CORRUPT:${hash}`)
  const node = decodeCasNode(verified)
  if (node.links.length === 0) {
    if (node.bytes.byteLength > maxBytes) throw new Error('CAS_BLOB_TOO_LARGE')
    return node.bytes
  }
  // Try decoding as chronolog-blob/v1 interior tree node
  try {
    const decoded = assertCanonicalCbor(node.bytes, DEFAULT_DECODE_LIMITS)
    if (decoded instanceof Map && decoded.get('format') === 'chronolog-blob/v1') {
      const map = decoded as ReadonlyMap<CborMapKey, CborValue>
      const totalBytes = map.get('bytes')
      const children = map.get('children')
      if (typeof totalBytes === 'bigint' && Number(totalBytes) <= maxBytes && Array.isArray(children)) {
        const out = new Uint8Array(Number(totalBytes))
        let offset = 0
        for (const child of children) {
          if (!Array.isArray(child) || child.length !== 2 || typeof child[0] !== 'string') {
            throw new Error('CAS_BLOB_INVALID')
          }
          const part = await readBlobBytesFromMirrorStore(store, child[0], maxBytes - offset, depth + 1)
          if (part === null) return null
          out.set(part, offset)
          offset += part.byteLength
        }
        return out
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('CAS_BLOB_')) throw err
  }
  return node.bytes
}

function applyRangeResponse(request: Request, bytes: Uint8Array, headers: Headers): Response {
  const size = bytes.byteLength
  headers.set('Accept-Ranges', 'bytes')
  const rangeHeader = request.headers.get('Range')
  const match = rangeHeader === null ? null : /^bytes=(\d*)-(\d*)$/u.exec(rangeHeader)
  if (match !== null && (match[1] !== '' || match[2] !== '')) {
    const start = match[1] !== '' ? Number(match[1]) : Math.max(0, size - Number(match[2]))
    const end = match[1] !== '' && match[2] !== '' ? Math.min(size - 1, Number(match[2])) : size - 1
    if (Number.isSafeInteger(start) && Number.isSafeInteger(end)) {
      if (start >= size || end < start) {
        headers.set('Content-Range', `bytes */${size}`)
        headers.set('Content-Length', '0')
        return new Response(null, { status: 416, headers })
      }
      const slice = bytes.subarray(start, end + 1)
      headers.set('Content-Range', `bytes ${start}-${end}/${size}`)
      headers.set('Content-Length', String(slice.byteLength))
      return new Response(slice.slice(), { status: 206, headers })
    }
  }
  headers.set('Content-Length', String(size))
  return new Response(bytes.slice(), { status: 200, headers })
}

export interface CasMirrorHandlerOptions {
  readonly store: CasMirrorStore
  /** Optional path prefix stripped before matching `/cas/...`, `/trees/...`. */
  readonly basePath?: string
  /** Whether PUT/POST writes are enabled (default false unless authorizeWrite is supplied). */
  readonly allowWrites?: boolean
  /** Optional write authorization hook for PUT /cas/:hash and POST /cas/batch. */
  readonly authorizeWrite?: (request: Request) => boolean | Promise<boolean>
  /**
   * Allowlist for rendering `/trees/:treeHash/*path` files as web content. Only trees for which this
   * returns true are served with their resolved media type and an immutable cache policy. Every
   * other tree (and every tree when the predicate is omitted) is served inert: `application/octet-stream`,
   * `Content-Disposition: attachment`, `Content-Security-Policy: sandbox`, `Cache-Control: no-store`,
   * so a writer who can PUT CAS nodes cannot obtain same-origin script execution.
   * Allowlisted responses are cached `immutable`; keep allowlist decisions permanent per hash.
   */
  readonly isServableTree?: (treeHash: string, request: Request) => boolean | Promise<boolean>
  /** Optional custom media-type resolver for files of allowlisted (`isServableTree`) trees. */
  readonly resolveMediaType?: (path: string) => string
  readonly maxNodeBytes?: number
  readonly maxSubgraphNodes?: number
  readonly maxSubgraphBytes?: number
  readonly maxTreeFileBytes?: number
  /** Extra CORS headers (e.g. `{ 'Access-Control-Allow-Origin': '*' }`). */
  readonly headers?: Readonly<Record<string, string>>
  /**
   * `deflate-raw` (default): subgraph replies to a client that sends `Chronolog-Cas-Encoding:
   * deflate-raw` carry the store's compressed bodies as they are, and every response says the
   * handler reads compressed pushes. `none`: every body is served plain. Pushed compressed bodies
   * are read either way. Single-node `GET`s are always plain (they serve `Range` requests).
   */
  readonly compression?: CasCompression
}

const CAS_MIRROR_HANDLER_OPTIONS = optionKeys<CasMirrorHandlerOptions>()([
  'store', 'basePath', 'allowWrites', 'authorizeWrite', 'isServableTree', 'resolveMediaType', 'maxNodeBytes', 'maxSubgraphNodes',
  'maxSubgraphBytes', 'maxTreeFileBytes', 'headers', 'compression',
])

/** True when a request or response says its side reads `deflate-raw` node bodies. */
export function acceptsCompressedCasBodies(headers: Headers): boolean {
  return (headers.get(CAS_BODY_ENCODING_HEADER) ?? '').split(',').some(value => value.trim().toLowerCase() === 'deflate-raw')
}

function jsonResponse(body: unknown, status = 200, extra?: Readonly<Record<string, string>>): Response {
  const headers = new Headers(extra)
  headers.set('Content-Type', 'application/json; charset=utf-8')
  headers.set('X-Content-Type-Options', 'nosniff')
  return new Response(JSON.stringify(body), { status, headers })
}

/**
 * Create a reusable, WinterCG-native (Cloudflare Workers, Deno, Bun, Node 24.5+) HTTP handler
 * serving content-addressed CAS nodes, BFS subgraphs (`?subgraph=1`) and `chronolog-tree/v1` static files with metadata-first 304 & Range/206.
 */
export function createCasMirrorHandler(options: CasMirrorHandlerOptions): (request: Request) => Promise<Response> {
  assertKnownOptions(options, CAS_MIRROR_HANDLER_OPTIONS, 'createCasMirrorHandler')
  const handle = createCasMirrorRoutes(options)
  if (options.compression === 'none') return handle
  return async request => {
    const response = await handle(request)
    response.headers.set(CAS_BODY_ENCODING_HEADER, 'deflate-raw')
    return response
  }
}

function createCasMirrorRoutes(options: CasMirrorHandlerOptions): (request: Request) => Promise<Response> {
  const basePath = (options.basePath ?? '').replace(/\/+$/u, '')
  const maxNodeBytes = options.maxNodeBytes ?? 4 * 1024 * 1024
  const maxSubgraphNodes = options.maxSubgraphNodes ?? 2048
  const maxSubgraphBytes = options.maxSubgraphBytes ?? 8 * 1024 * 1024
  const maxTreeFileBytes = options.maxTreeFileBytes ?? 16 * 1024 * 1024

  const canWrite = async (request: Request): Promise<boolean> => {
    if (options.authorizeWrite !== undefined) return Boolean(await options.authorizeWrite(request))
    return options.allowWrites === true
  }

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url)
    let path = url.pathname
    if (basePath.length > 0) {
      if (!path.startsWith(`${basePath}/`) && path !== basePath) {
        return jsonResponse({ error: 'not_found' }, 404, options.headers)
      }
      path = path.slice(basePath.length)
    }

    // 1. POST /cas/batch
    if (path === '/cas/batch' && request.method === 'POST') {
      if (!(await canWrite(request)) || options.store.putNode === undefined) {
        return jsonResponse({ error: 'forbidden' }, 403, options.headers)
      }
      const raw = new Uint8Array(await request.arrayBuffer())
      if (raw.byteLength > maxSubgraphBytes + 65_536) {
        return jsonResponse({ error: 'payload_too_large' }, 413, options.headers)
      }
      let bundle: { readonly root: string; readonly nodes: readonly MirrorCasNode[] }
      try {
        bundle = decodeCasSubgraphBundle(raw)
      } catch {
        return jsonResponse({ error: 'invalid_subgraph_bundle' }, 400, options.headers)
      }
      if (bundle.nodes.length > maxSubgraphNodes) {
        return jsonResponse({ error: 'too_many_nodes' }, 413, options.headers)
      }
      let stored = 0
      // Compressed bodies may inflate to the plain bytes a batch could carry, no more.
      const budget = { inflated: 0, max: maxSubgraphBytes + 65_536 }
      for (const item of bundle.nodes) {
        const verified = normalizeVerifiedCasNode(item.hash, item.bytes, maxNodeBytes, budget)
        if (verified === null) {
          return budget.inflated > budget.max
            ? jsonResponse({ error: 'payload_too_large' }, 413, options.headers)
            : jsonResponse({ error: 'hash_mismatch', hash: item.hash }, 400, options.headers)
        }
        await options.store.putNode(item.hash, verified)
        stored += 1
      }
      return jsonResponse({ ok: true, root: bundle.root, stored }, 201, options.headers)
    }

    // 2. GET / HEAD / PUT /cas/:hash
    if (path.startsWith('/cas/')) {
      const seg = path.slice('/cas/'.length)
      const hash = parseHashSegment(seg)
      if (hash === null) return jsonResponse({ error: 'invalid_cas_hash' }, 400, options.headers)

      if (request.method === 'PUT') {
        if (!(await canWrite(request)) || options.store.putNode === undefined) {
          return jsonResponse({ error: 'forbidden' }, 403, options.headers)
        }
        const body = new Uint8Array(await request.arrayBuffer())
        const verified = normalizeVerifiedCasNode(hash, body, maxNodeBytes)
        if (verified === null) return jsonResponse({ error: 'hash_mismatch' }, 400, options.headers)
        const existed = options.store.hasNode !== undefined ? await options.store.hasNode(hash) : false
        if (!existed) await options.store.putNode(hash, verified)
        return jsonResponse({ ok: true, hash, ref: casRef(hash) }, existed ? 200 : 201, options.headers)
      }

      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return jsonResponse({ error: 'method_not_allowed' }, 405, options.headers)
      }

      const wantsSubgraph = url.searchParams.get('subgraph') === '1' || url.searchParams.get('subgraph') === 'true'
      const etag = `"${hash}"`
      if (!wantsSubgraph && etagMatches(request.headers.get('If-None-Match'), etag)) {
        const exists = options.store.hasNode !== undefined
          ? await options.store.hasNode(hash)
          : (await options.store.getNode(hash)) !== null
        if (!exists) return jsonResponse({ error: 'not_found' }, 404, options.headers)
        const headers = new Headers(options.headers)
        headers.set('ETag', etag)
        headers.set('Cache-Control', 'public, max-age=31536000, immutable')
        headers.set('X-Content-Type-Options', 'nosniff')
        return new Response(null, { status: 304, headers })
      }

      if (wantsSubgraph) {
        const limitNodes = Math.min(maxSubgraphNodes, Math.max(1, Number(url.searchParams.get('maxNodes') ?? maxSubgraphNodes) || maxSubgraphNodes))
        const limitBytes = Math.min(maxSubgraphBytes, Math.max(1024, Number(url.searchParams.get('maxBytes') ?? maxSubgraphBytes) || maxSubgraphBytes))
        const visited = new Set<string>([hash])
        const queue: string[] = [hash]
        const collected: MirrorCasNode[] = []
        // A stored compressed body goes out as it is to a client that reads it; the byte limit
        // still counts plain bytes, so a reply holds the same nodes either way.
        const compressed = options.compression !== 'none' && acceptsCompressedCasBodies(request.headers)
        let totalBytes = 0
        while (queue.length > 0 && collected.length < limitNodes) {
          const cur = queue.shift()!
          const raw = await options.store.getNode(cur)
          if (raw === null) {
            if (cur === hash) return jsonResponse({ error: 'not_found' }, 404, options.headers)
            continue
          }
          const verified = normalizeVerifiedCasNode(cur, raw, maxNodeBytes)
          if (verified === null) return jsonResponse({ error: 'integrity_mismatch', hash: cur }, 503, options.headers)
          if (totalBytes + verified.byteLength > limitBytes && collected.length > 0) break
          collected.push({ hash: cur, bytes: compressed && isCompressedCasBody(raw) ? raw : verified })
          totalBytes += verified.byteLength
          const decoded = decodeCasNode(verified)
          for (const link of decoded.links) {
            if (!visited.has(link)) { visited.add(link); queue.push(link) }
          }
        }
        const encoded = encodeCasSubgraphBundle(hash, collected)
        const headers = new Headers(options.headers)
        headers.set('Content-Type', CAS_SUBGRAPH_MEDIA_TYPE)
        headers.set('Cache-Control', 'public, max-age=31536000, immutable')
        headers.set('ETag', `"subgraph:${hash}:${collected.length}${compressed ? ':deflate-raw' : ''}"`)
        headers.set('Vary', CAS_BODY_ENCODING_HEADER)
        headers.set('X-Content-Type-Options', 'nosniff')
        headers.set('Content-Length', String(encoded.byteLength))
        if (request.method === 'HEAD') return new Response(null, { status: 200, headers })
        return new Response(encoded.slice(), { status: 200, headers })
      }

      const raw = await options.store.getNode(hash)
      if (raw === null) return jsonResponse({ error: 'not_found' }, 404, options.headers)
      const verified = normalizeVerifiedCasNode(hash, raw, maxNodeBytes)
      if (verified === null) return jsonResponse({ error: 'integrity_mismatch' }, 503, options.headers)
      const headers = new Headers(options.headers)
      headers.set('Content-Type', CAS_NODE_MEDIA_TYPE)
      headers.set('ETag', etag)
      headers.set('Cache-Control', 'public, max-age=31536000, immutable')
      headers.set('X-Content-Type-Options', 'nosniff')
      if (request.method === 'HEAD') {
        headers.set('Content-Length', String(verified.byteLength))
        return new Response(null, { status: 200, headers })
      }
      return applyRangeResponse(request, verified, headers)
    }

    // 3. GET / HEAD /trees/:treeHash/*filePath
    if (path.startsWith('/trees/')) {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return jsonResponse({ error: 'method_not_allowed' }, 405, options.headers)
      }
      const rest = path.slice('/trees/'.length)
      const slash = rest.indexOf('/')
      const treeSeg = slash < 0 ? rest : rest.slice(0, slash)
      const rawFilePath = slash < 0 ? 'index.html' : (rest.slice(slash + 1) || 'index.html')
      const treeHash = parseHashSegment(treeSeg)
      if (treeHash === null) return jsonResponse({ error: 'invalid_tree_hash' }, 400, options.headers)

      let filePath: string
      try { filePath = normalizePosixPath(decodeURIComponent(rawFilePath)) } catch {
        return jsonResponse({ error: 'invalid_path' }, 400, options.headers)
      }

      const rawTree = await options.store.getNode(treeHash)
      if (rawTree === null) return jsonResponse({ error: 'not_found' }, 404, options.headers)
      const verifiedTree = normalizeVerifiedCasNode(treeHash, rawTree, maxNodeBytes)
      if (verifiedTree === null) return jsonResponse({ error: 'integrity_mismatch' }, 503, options.headers)
      let treeEntries: Readonly<Record<string, string>>
      try {
        treeEntries = decodeTreeNode(decodeCasNode(verifiedTree).bytes).entries
      } catch {
        return jsonResponse({ error: 'not_a_tree' }, 400, options.headers)
      }
      const targetRef = treeEntries[filePath]
      if (targetRef === undefined) return jsonResponse({ error: 'not_found' }, 404, options.headers)
      const targetHash = parseCasRef(targetRef)
      const etag = `"${targetHash}"`
      const servable = options.isServableTree !== undefined && (await options.isServableTree(treeHash, request)) === true
      const treeFileHeaders = (): Headers => {
        const headers = new Headers(options.headers)
        headers.set('ETag', etag)
        headers.set('X-Content-Type-Options', 'nosniff')
        if (servable) {
          headers.set('Content-Type', options.resolveMediaType !== undefined ? options.resolveMediaType(filePath) : guessMediaType(filePath))
          headers.set('Cache-Control', 'public, max-age=31536000, immutable')
        } else {
          const name = filePath.slice(filePath.lastIndexOf('/') + 1).replace(/[^A-Za-z0-9._-]/gu, '_') || 'file'
          headers.set('Content-Type', 'application/octet-stream')
          headers.set('Content-Disposition', `attachment; filename="${name}"`)
          headers.set('Content-Security-Policy', "sandbox; default-src 'none'")
          headers.set('Cache-Control', 'no-store')
        }
        return headers
      }

      if (etagMatches(request.headers.get('If-None-Match'), etag)) {
        return new Response(null, { status: 304, headers: treeFileHeaders() })
      }

      const fileBytes = await readBlobBytesFromMirrorStore(options.store, targetHash, maxTreeFileBytes)
      if (fileBytes === null) return jsonResponse({ error: 'not_found' }, 404, options.headers)

      const headers = treeFileHeaders()
      if (request.method === 'HEAD') {
        headers.set('Content-Length', String(fileBytes.byteLength))
        return new Response(null, { status: 200, headers })
      }
      return applyRangeResponse(request, fileBytes, headers)
    }

    return jsonResponse({ error: 'not_found' }, 404, options.headers)
  }
}

export interface CasMirrorClientOptions {
  readonly fetch?: typeof fetch
  readonly headers?: Readonly<Record<string, string>>
  /**
   * `deflate-raw` (default): ask for compressed bodies in subgraph replies, and push compressed
   * bodies once the mirror has said it reads them (`Chronolog-Cas-Encoding` on any response).
   * `none`: plain bodies only. Compressed bodies received are inflated and hash-checked either way.
   */
  readonly compression?: CasCompression
}

const CAS_MIRROR_CLIENT_OPTIONS = optionKeys<CasMirrorClientOptions>()(['fetch', 'headers', 'compression'])

export interface CasMirrorClient {
  readonly baseUrl: string
  fetchNode(hash: string): Promise<MirrorCasNode | null>
  fetchSubgraph(hash: string, options?: { readonly maxNodes?: number; readonly maxBytes?: number }): Promise<readonly MirrorCasNode[]>
  pushNode(hash: string, bytes: Uint8Array): Promise<boolean>
  pushSubgraph(rootHash: string, nodes: readonly MirrorCasNode[]): Promise<boolean>
}

/**
 * Client of any Chronolog CAS mirror. The hash of every node is checked here. A mirror says nothing about what is in them: who built
 * something, or what they think of it, stands in a log (`chronolog/builders`, `chronolog/registry`).
 */
export function createCasMirrorClient(baseUrl: string, options: CasMirrorClientOptions = {}): CasMirrorClient {
  assertKnownOptions(options, CAS_MIRROR_CLIENT_OPTIONS, 'createCasMirrorClient')
  const base = baseUrl.replace(/\/+$/u, '')
  const compression = options.compression ?? 'deflate-raw'
  // Pushes stay plain until a response from this mirror says it reads compressed bodies.
  let mirrorReadsCompressed = false
  const fetchMirror: typeof fetch = async (input, init) => {
    const response = await (options.fetch ?? fetch)(input, init)
    if (compression !== 'none' && acceptsCompressedCasBodies(response.headers)) mirrorReadsCompressed = true
    return response
  }
  const doFetch = fetchMirror
  const baseHeaders: Readonly<Record<string, string>> = compression === 'none' ? options.headers ?? {}
    : { ...options.headers, [CAS_BODY_ENCODING_HEADER]: 'deflate-raw' }
  // Only a canonical node is compressed: a bare leaf is pushed as it is.
  const pushBody = (hash: string, bytes: Uint8Array): Uint8Array =>
    mirrorReadsCompressed && bytes[0] === 0x82 && hashCasNode(bytes) === hash ? encodeCasBody(bytes) : bytes

  const fetchNode = async (hash: string): Promise<MirrorCasNode | null> => {
    const clean = tryParseCasRef(hash) ?? hash
    if (!HEX32.test(clean)) return null
    const resp = await doFetch(`${base}/cas/sha256-${clean}`, { headers: baseHeaders })
    if (!resp.ok) return null
    const raw = new Uint8Array(await resp.arrayBuffer())
    const verified = normalizeVerifiedCasNode(clean, raw)
    return verified === null ? null : { hash: clean, bytes: verified }
  }

  // Static mirrors serve one node at a time. Reserve only the remaining slots, and expand
  // verified children in queue order regardless of which request completed first.
  const fetchStaticSubgraph = async (root: MirrorCasNode, limit: number): Promise<MirrorCasNode[]> => {
    if (limit <= 0) return []
    const out = [root]
    const seen = new Set([root.hash])
    const queue: string[] = []
    const enqueue = (node: MirrorCasNode) => {
      for (const link of decodeCasNode(node.bytes).links) {
        if (seen.has(link)) continue
        seen.add(link)
        queue.push(link)
      }
    }
    enqueue(root)
    for (let i = 0; i < queue.length && out.length < limit;) {
      const batch = queue.slice(i, i + Math.min(6, Math.ceil(limit - out.length)))
      i += batch.length
      for (const child of await Promise.all(batch.map(fetchNode))) {
        if (child === null) continue
        out.push(child)
        enqueue(child)
      }
    }
    return out
  }

  const fetchSubgraph = async (
    hash: string,
    opts: { readonly maxNodes?: number; readonly maxBytes?: number } = {},
  ): Promise<readonly MirrorCasNode[]> => {
    const clean = tryParseCasRef(hash) ?? hash
    if (!HEX32.test(clean)) return []
    const params = new URLSearchParams({ subgraph: '1' })
    if (opts.maxNodes !== undefined) params.set('maxNodes', String(opts.maxNodes))
    if (opts.maxBytes !== undefined) params.set('maxBytes', String(opts.maxBytes))
    try {
      const resp = await doFetch(`${base}/cas/sha256-${clean}?${params.toString()}`, { headers: baseHeaders })
      if (resp.ok) {
        const contentType = resp.headers.get('Content-Type') ?? ''
        const buf = new Uint8Array(await resp.arrayBuffer())
        if (contentType.includes('cas-subgraph')) {
          const decoded = decodeCasSubgraphBundle(buf)
          const verified: MirrorCasNode[] = []
          const budget = { inflated: 0 }
          for (const item of decoded.nodes) {
            const norm = normalizeVerifiedCasNode(item.hash, item.bytes, undefined, budget)
            if (norm !== null) verified.push({ hash: item.hash, bytes: norm })
          }
          if (verified.length > 0) return verified
        } else {
          // Plain static HTTP mirror that ignored ?subgraph=1 and returned the single node
          const norm = normalizeVerifiedCasNode(clean, buf)
          if (norm !== null) return await fetchStaticSubgraph({ hash: clean, bytes: norm }, opts.maxNodes ?? 128)
        }
      }
    } catch { /* fall through to single-node BFS */ }
    // Fallback for static mirrors / path-exact servers that reject ?subgraph=1 query strings
    const root = await fetchNode(clean)
    return root === null ? [] : fetchStaticSubgraph(root, opts.maxNodes ?? 128)
  }

  return {
    baseUrl: base,
    fetchNode,
    fetchSubgraph,
    async pushNode(hash: string, bytes: Uint8Array): Promise<boolean> {
      const clean = tryParseCasRef(hash) ?? hash
      const resp = await doFetch(`${base}/cas/sha256-${clean}`, {
        method: 'PUT',
        headers: { ...baseHeaders, 'Content-Type': CAS_NODE_MEDIA_TYPE },
        body: pushBody(clean, bytes).slice(),
      })
      return resp.ok
    },
    async pushSubgraph(rootHash: string, nodes: readonly MirrorCasNode[]): Promise<boolean> {
      const clean = tryParseCasRef(rootHash) ?? rootHash
      const bundle = encodeCasSubgraphBundle(clean, nodes.map(node => ({ hash: node.hash, bytes: pushBody(node.hash, node.bytes) })))
      const resp = await doFetch(`${base}/cas/batch`, {
        method: 'POST',
        headers: { ...baseHeaders, 'Content-Type': CAS_SUBGRAPH_MEDIA_TYPE },
        body: bundle.slice(),
      })
      return resp.ok
    },
  }
}
