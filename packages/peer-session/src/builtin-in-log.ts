/**
 * Heavy reducer builtins as content of a log (`chronolog:sqlite`, mirroring `interpreter-in-log.ts`):
 * the build this device came with (`LogSession.carryBuiltins`), and others that bindings name.
 * Loaded lazily only when carrying or checking a foreign builtin.
 */
import { sqliteBuiltinBody } from '@chronolog/materializer/sqlite-builtin'
import { CasContentInvalidError, CasMissingNodeError, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import type { ContentToSend } from './log-content-probe.js'
import { PROGRAM_MAX_BYTES, programRef } from './program-bodies.js'
import { SQLITE_BUILTIN_REF } from './program-registry.js'

/**
 * This build's own `chronolog:sqlite` body (`sqlite-cas.wasm` + `chronolog.builtin` shim section),
 * assembled from `rawWasm` (or read from disk on Node/Deno/Bun when omitted). Null when the host
 * only holds a pre-compiled `WebAssembly.Module` or its bytes do not hash to `SQLITE_BUILTIN_REF`.
 */
export async function ownSqliteBody(rawWasm?: Uint8Array | null): Promise<Uint8Array | null> {
  const wasm = rawWasm !== undefined
    ? rawWasm
    : await import(/*! @chronolog-lazy */ 'chronolog-db').then(m => m.ownSqliteWasmBytes())
  if (wasm === null) return null
  const body = sqliteBuiltinBody(wasm)
  return programRef(body) === SQLITE_BUILTIN_REF ? body : null
}

/**
 * Ensure the service holds this device's own builtin body `ref`: already there (`probe`), or
 * uploaded now (`put`, each node before those it links). Returns false when this host cannot read
 * the raw bytes (e.g. a Cloudflare Worker with only a static `WebAssembly.Module`).
 */
export async function carryBuiltin(
  ref: string,
  getBody: () => Promise<Uint8Array | null>,
  probe: (hashes: readonly string[]) => Promise<readonly string[]>,
  put: (cas: ContentToSend, hashes: readonly string[], root: string) => Promise<void>,
): Promise<boolean> {
  const root = parseCasRef(ref)
  if ((await probe([root])).includes(root)) return true
  const body = await getBody()
  if (body === null || programRef(body) !== ref) return false
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), nodes: string[] = []
  await putBlobDag({ put: async (...node) => { const hash = await cas.put(...node); nodes.unshift(hash); return hash } }, body, 'public')
  await put(cas, nodes, root)
  return true
}

/** Whether `cas` holds all of the builtin `ref`. One that is here and malformed is for the sandbox to refuse. */
export async function builtinIsHere(cas: ContentAddressedStore, ref: string): Promise<boolean> {
  try { return await readBlobDag(cas, parseCasRef(ref), 'public', { maxBytes: PROGRAM_MAX_BYTES }) !== null } catch (err) {
    if (err instanceof CasMissingNodeError) return false
    if (err instanceof CasContentInvalidError || (err instanceof Error && err.message === 'CAS_BLOB_READ_LIMIT_EXCEEDED')) return true
    throw err
  }
}
