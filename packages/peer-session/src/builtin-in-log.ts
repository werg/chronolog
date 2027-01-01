/** The heavy reducer builtin that this device was built with (`chronolog:sqlite`), as its log has it (`LogSession.carryBuiltins`, `body-in-log.ts`). Loaded when it is needed. */
import { sqliteBuiltinBody } from '@chronolog/materializer/sqlite-builtin'
import { programRef } from './program-bodies.js'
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
