/**
 * Built-in modules as a log carries them (`chronolog:sqlite`, mirroring `quickjs-interpreter.ts`):
 * one body, named by its content-addressed blob-DAG ref (`cas:sha256-...`).
 *
 * The body is `sqlite-cas.wasm` with one trailing custom section (`chronolog.builtin`) holding
 * `${bridge}\n${shim}` (`sqlite-bridge@2\n<QuickJS ES module shim>`). When a binding names this
 * build's own `SQLITE_BUILTIN_REF`, the device runs its own copy with zero CAS reads or downloads
 * (fast path). When a log pins another `cas:sha256-...` ref, any replica fetches the body from
 * the log's public CAS, checks its hash, bridge, imports, exports and memory bounds identically,
 * compiles it, and runs it with the carried shim (sovereign path).
 */
import { compileWasm, decodeUtf8, perfCount, throwHostFault, utf8 } from '@chronolog/canonical'
import {
  CasContentInvalidError,
  CasMissingNodeError,
  computeBlobDagHash,
  ContentAddressedStore,
  MemoryBytesStore,
  parseCasRef,
  readBlobDag,
} from '@chronolog/records'
import { BUILTIN_SECTION, SQLITE_BRIDGE_ID, SQLITE_BUILTIN_REF } from './sqlite-builtin-artifact.js'
import type { SqliteBuiltinDriver } from './sqlite-driver.js'
import { SQLITE_MODULE_SHIM } from './sqlite-shim.js'
import { HostFaultError, MissingDependencyError, UnsupportedReducerRuntimeError } from './sandbox-errors.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import { WasmModuleRejectedError, WasmReader } from './wasm-reader.js'

export { BUILTIN_SECTION, SQLITE_BRIDGE_ID, SQLITE_BUILTIN_REF, SQLITE_MODULE_SHIM }

const BRIDGE_NAME = /^sqlite-bridge@[1-9][0-9]{0,8}$/u
const SQLITE_MEMORY_INITIAL = 256 // 16 MiB
const SQLITE_MEMORY_MAX = 2048 // 128 MiB

const IMPORTS = 'js_chronolog_topic_json=i:i js_chronolog_topic_last_op=i:i js_chronolog_author_last_op=i:i '
  + 'js_chronolog_topic_query=ii:i js_chronolog_can=iii:i js_chronolog_via_head=iii:i js_chronolog_in_circle=ii:i js_ddl_authorize=iii:i js_progress=:i '
  + 'js_cas_filesize=:d js_cas_read=dii:i js_cas_write=dii:i js_cas_truncate=d:i '
  + 'js_chronolog_topics_count=:i js_chronolog_topics_col=ii:i emscripten_resize_heap=i:i'

const EXPORTS = '__wasm_call_ctors=: malloc=i:i free=i: chronolog_init=:i chronolog_set_context=iiid: '
  + 'chronolog_set_tx_meta=ii: chronolog_set_mode=i: chronolog_open=:i chronolog_close=i:i '
  + 'chronolog_errmsg=i:i chronolog_changes=i:i chronolog_last_insert_rowid=i:d chronolog_reset_rowid=i: '
  + 'chronolog_prepare=iiiii:i chronolog_step=i:i chronolog_finalize=i:i '
  + 'chronolog_bind_null=ii:i chronolog_bind_int64=iid:i chronolog_bind_double=iid:i '
  + 'chronolog_bind_text=iiii:i chronolog_bind_blob=iiii:i '
  + 'chronolog_column_count=i:i chronolog_column_name=ii:i chronolog_column_type=ii:i '
  + 'chronolog_column_double=ii:d chronolog_column_text=ii:i chronolog_column_bytes=ii:i '
  + 'chronolog_column_blob=ii:i chronolog_validate_expr=ii:i'

const table = (text: string): ReadonlyMap<string, string> => new Map(text.split(' ').map(entry => entry.split('=') as [string, string]))

const leb = (n: number): number[] => n < 128 ? [n] : [(n & 127) | 128, ...leb(n >>> 7)]

/** Build a log-carried `chronolog:sqlite` body from `sqlite-cas.wasm` bytes, a QuickJS shim and a bridge id. */
export function sqliteBuiltinBody(
  wasm: Uint8Array,
  shim: string = SQLITE_MODULE_SHIM,
  bridge: string = SQLITE_BRIDGE_ID,
): Uint8Array<ArrayBuffer> {
  const name = utf8(BUILTIN_SECTION)
  const says = utf8(`${bridge}\n${shim}`)
  const head = [...leb(name.length), ...name]
  const section = [0, ...leb(head.length + says.length), ...head]
  const body = new Uint8Array(wasm.length + section.length + says.length)
  body.set(wasm)
  body.set(section, wasm.length)
  body.set(says, wasm.length + section.length)
  return body
}

/** Whether `ref` is this build's own `chronolog:sqlite` body (fast path: zero CAS reads or downloads). */
export const isOwnSqliteBuiltin = (ref: string | undefined): boolean => ref === SQLITE_BUILTIN_REF

/**
 * Validate a log-carried `chronolog:sqlite` body deterministically from its bytes.
 * Throws `WasmModuleRejectedError` for any malformed or non-conforming body, and
 * `UnsupportedReducerRuntimeError` when it requires a different host bridge than `SQLITE_BRIDGE_ID`.
 */
export function readSqliteBuiltin(bytes: Uint8Array): { readonly bridge: string; readonly shim: string } {
  const refuse = (why: string): never => { throw new WasmModuleRejectedError(`builtin_${why}`) }
  if (bytes.length < 8 || ![0, 0x61, 0x73, 0x6d, 1, 0, 0, 0].every((b, i) => bytes[i] === b)) refuse('not_wasm')
  const r = new WasmReader(bytes)
  const types: string[] = []
  const functions: number[] = []
  const given: [string, number][] = []
  const exportedFuncs = new Map<string, number>()
  let exportedMemory = false
  let says: string | undefined
  let memories = 0
  const letters = (): string => Array.from({ length: r.u32() }, () => ({ 0x7f: 'i', 0x7e: 'j', 0x7d: 'f', 0x7c: 'd' })[r.byte()] ?? refuse('type')).join('')
  r.pos = 8
  while (!r.done) {
    const id = r.byte(), size = r.u32(), end = r.pos + size
    if (end > bytes.length) refuse('section')
    if (id === 0) {
      if (r.name() === BUILTIN_SECTION) {
        if (says !== undefined || r.pos > end) refuse('section')
        try { says = decodeUtf8(bytes.subarray(r.pos, end)) } catch { refuse('text') }
      }
    } else if (id === 1) {
      for (let n = r.u32(); n > 0; n--) {
        if (r.byte() !== 0x60) refuse('type')
        const params = letters()
        types.push(`${params}:${letters()}`)
      }
    } else if (id === 2) {
      for (let n = r.u32(); n > 0; n--) {
        const from = r.name(), name = r.name(), kind = r.byte()
        if (from !== 'env' || kind !== 0) refuse('import')
        const type = r.u32()
        functions.push(type)
        given.push([name, type])
      }
    } else if (id === 3) {
      for (let n = r.u32(); n > 0; n--) functions.push(r.u32())
    } else if (id === 5) {
      const n = r.u32()
      if (n !== 1 || ++memories > 1) refuse('memory')
      const flags = r.byte()
      if (flags !== 1) refuse('memory')
      const min = r.u32(), max = r.u32()
      if (min < 1 || min > SQLITE_MEMORY_INITIAL || max < min || max > SQLITE_MEMORY_MAX) refuse('memory')
    } else if (id === 7) {
      for (let n = r.u32(); n > 0; n--) {
        const name = r.name(), kind = r.byte(), index = r.u32()
        if (kind === 0) exportedFuncs.set(name, index)
        else if (kind === 2 && name === 'memory') exportedMemory = true
      }
    }
    r.pos = end
  }
  const line = says?.indexOf('\n') ?? -1
  const bridge = says?.slice(0, line)
  if (says === undefined || line < 0 || !BRIDGE_NAME.test(bridge!)) return refuse('section')
  if (bridge !== SQLITE_BRIDGE_ID) {
    throw new UnsupportedReducerRuntimeError(
      `the chronolog:sqlite builtin requires ${bridge} (this build provides ${SQLITE_BRIDGE_ID})`,
      { js: bridge!, builtins: { 'chronolog:sqlite': bridge! } },
      { js: SQLITE_BRIDGE_ID, builtins: { 'chronolog:sqlite': SQLITE_BUILTIN_REF } },
    )
  }
  if (memories !== 1 || !exportedMemory) refuse('memory')
  const imports = table(IMPORTS)
  for (const [name, type] of given) {
    if (types[type] === undefined || imports.get(name) !== types[type]) refuse('import')
  }
  for (const [name, type] of table(EXPORTS)) {
    if (types[functions[exportedFuncs.get(name) ?? -1] ?? -1] !== type) refuse('export')
  }
  if (!WebAssembly.validate(bytes as Uint8Array<ArrayBuffer>)) refuse('invalid_module')
  return { bridge, shim: says.slice(line + 1) }
}

/** Deterministic refusal of a foreign builtin body: identical on every replica (`vm:module_rejected`). */
export class BuiltinRejectedError extends Error {
  readonly code = 'BUILTIN_REJECTED' as const
  constructor(message: string) { super(message); this.name = 'BuiltinRejectedError' }
}

/** Instantiate a compiled foreign SQLite WASM module into a `SqliteBuiltinDriver`. */
export type SqliteBuiltinInstantiator = (options: {
  readonly wasmModule: WebAssembly.Module
  readonly builtinId: string
  readonly shim: string
}) => Promise<SqliteBuiltinDriver>

const MAX_BUILTIN_BYTES = 16 << 20
const MAX_KEPT = 4
const kept = new Map<string, SqliteBuiltinDriver | BuiltinRejectedError>()
const loading = new Map<string, Promise<SqliteBuiltinDriver | BuiltinRejectedError>>()

/** A previously loaded foreign `chronolog:sqlite` driver, or its deterministic rejection. */
export function keptSqliteBuiltin(ref: string): SqliteBuiltinDriver | BuiltinRejectedError | undefined {
  const entry = kept.get(ref)
  if (entry !== undefined) { kept.delete(ref); kept.set(ref, entry) }
  return entry
}

/**
 * Load, verify, compile and smoke-test a foreign `chronolog:sqlite` builtin body from public CAS.
 * Missing CAS nodes throw `MissingDependencyError` so the session fetches the body and retries;
 * malformed bodies are remembered as `BuiltinRejectedError` (deterministic `vm:module_rejected`).
 */
export async function loadSqliteBuiltin(
  ref: string,
  cas: ContentAddressedStore,
  instantiate: SqliteBuiltinInstantiator,
): Promise<SqliteBuiltinDriver | BuiltinRejectedError> {
  const known = keptSqliteBuiltin(ref)
  if (known !== undefined) return known
  let bytes: Uint8Array | null | undefined
  try { bytes = await readBlobDag(cas, parseCasRef(ref), 'public', { maxBytes: MAX_BUILTIN_BYTES }) } catch (err) {
    if (err instanceof CasMissingNodeError) throw new MissingDependencyError(err.hash, 'cas')
    if (!(err instanceof CasContentInvalidError) && !(err instanceof Error && err.message === 'CAS_BLOB_READ_LIMIT_EXCEEDED')) throw err
  }
  if (bytes === null) throw new MissingDependencyError(parseCasRef(ref), 'cas')
  let pending = loading.get(ref)
  if (pending === undefined) {
    pending = makeSqliteBuiltin(ref, bytes, instantiate).then(result => {
      while (kept.size >= MAX_KEPT) kept.delete(kept.keys().next().value!)
      kept.set(ref, result)
      return result
    }).finally(() => { loading.delete(ref) })
    loading.set(ref, pending)
  }
  return pending
}

async function makeSqliteBuiltin(
  ref: string,
  bytes: Uint8Array | undefined,
  instantiate: SqliteBuiltinInstantiator,
): Promise<SqliteBuiltinDriver | BuiltinRejectedError> {
  const rejected = (why: string) => new BuiltinRejectedError(`builtin ${ref}: ${why}`)
  if (bytes === undefined || `cas:sha256-${computeBlobDagHash(bytes)}` !== ref) return rejected('builtin_content')
  let shim: string
  try { ({ shim } = readSqliteBuiltin(bytes)) } catch (err) {
    if (err instanceof WasmModuleRejectedError) return rejected(err.reason)
    throw err
  }
  try { assertWasmCompilable(bytes) } catch (err) {
    if (err instanceof WasmModuleRejectedError) return rejected(err.reason)
    throw err
  }
  let wasmModule: WebAssembly.Module
  try { wasmModule = await compileWasm(bytes, 'builtin-sqlite') } catch (cause) {
    throw new HostFaultError(`builtin ${ref} did not compile`, { cause })
  }
  perfCount('programs.loads')
  let driver: SqliteBuiltinDriver
  try {
    driver = await instantiate({ wasmModule, builtinId: ref, shim })
    // Deterministic smoke probe: verifies `_chronolog_init`, VFS, and query execution succeed.
    const probeCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const db = driver.openDb({
      dbRoot: null, cas: probeCas, partition: 'public',
      actor: '0'.repeat(64), opId: '0'.repeat(64), opTimeMs: 0n, readOnly: true,
      onMissingCas: hash => { throw new Error(`probe_missing:${hash}`) },
    })
    try {
      const res = db.query('SELECT 1 AS ok')
      if (res.rows.length !== 1 || res.rows[0]?.[0] !== 1) return rejected('builtin_start')
    } finally { db.close() }
  } catch (err) {
    // No memory for it here is no answer: a rejection is kept, and every other device would run it
    throwHostFault(err)
    if (err instanceof UnsupportedReducerRuntimeError) throw err
    return rejected('builtin_start')
  }
  return driver
}
