import { bytesToHex, compileWasm, instantiateWasm } from '@chronolog/canonical'
import createSqliteCasWasm from '../wasm/sqlite-cas.mjs'
// The narrow subpaths, not the package index: the driver needs the fuel meter and the driver
// contract, never the sandbox, compiler or standard programs the index loads
import { FuelExhaustedError, HOST_BYTES_PER_FUEL, type FuelMeter } from '@chronolog/materializer/fuel'
import type {
  SqliteBuiltinDriver,
  SqliteDbHandle,
  SqliteDdlAllowlist,
  SqliteExecOptions,
  SqliteExecResult,
  SqliteIntrospectionHooks,
  SqliteQueryResult,
} from '@chronolog/materializer/sqlite-driver'

export const SQLITE_CAS_BUILTIN_ID = 'cas:sha256-eda72a3f2bfd1e949138c19bef623689edae9c2909a6be29f17a0b442ad8f69e'
import type { JsonValue } from '@chronolog/protocol'
import { MerklePageFile } from '@chronolog/records'

const SQLITE_OK = 0
const SQLITE_INTERRUPT = 9
const SQLITE_IOERR = 10
const SQLITE_IOERR_SHORT_READ = 522
const SQLITE_ROW = 100
const SQLITE_DONE = 101

const SQLITE_INTEGER = 1
const SQLITE_FLOAT = 2
const SQLITE_TEXT = 3
const SQLITE_BLOB = 4
const SQLITE_NULL = 5

const SQLITE_CREATE_INDEX = 1
const SQLITE_CREATE_TABLE = 2
const SQLITE_CREATE_VIEW = 8
const SQLITE_DROP_INDEX = 10
const SQLITE_DROP_TABLE = 11
const SQLITE_DROP_VIEW = 17
const SQLITE_ALTER_TABLE = 26
const SQLITE_REINDEX = 27
const SQLITE_CREATE_VTABLE = 29
const SQLITE_DROP_VTABLE = 30

interface EmscriptenSqliteModule {
  HEAPU8: Uint8Array
  UTF8ToString(ptr: number): string
  stringToUTF8(str: string, outPtr: number, maxBytes: number): void
  lengthBytesUTF8(str: string): number
  getValue(ptr: number, type: string): number
  _malloc(size: number): number
  _free(ptr: number): void
  _chronolog_init(): number
  _chronolog_set_context(actorPtr: number, opIdPtr: number, factIdPtr: number, opTimeMs: number): void
  _chronolog_set_tx_meta(operationIdPtr: number, visibilityPtr: number): void
  _chronolog_set_mode(mode: number): void
  _chronolog_open(): number
  _chronolog_close(db: number): number
  _chronolog_errmsg(db: number): number
  _chronolog_changes(db: number): number
  _chronolog_last_insert_rowid(db: number): number
  _chronolog_reset_rowid(db: number): void
  _chronolog_prepare(db: number, sqlPtr: number, requireSingle: number, outStmtPtr: number, outTailPtr: number): number
  _chronolog_step(stmt: number): number
  _chronolog_finalize(stmt: number): number
  _chronolog_bind_null(stmt: number, idx: number): number
  _chronolog_bind_int64(stmt: number, idx: number, val: number): number
  _chronolog_bind_double(stmt: number, idx: number, val: number): number
  _chronolog_bind_text(stmt: number, idx: number, ptr: number, len: number): number
  _chronolog_bind_blob(stmt: number, idx: number, ptr: number, len: number): number
  _chronolog_column_count(stmt: number): number
  _chronolog_column_name(stmt: number, idx: number): number
  _chronolog_column_type(stmt: number, idx: number): number
  _chronolog_column_double(stmt: number, idx: number): number
  _chronolog_column_text(stmt: number, idx: number): number
  _chronolog_column_bytes(stmt: number, idx: number): number
  _chronolog_column_blob(stmt: number, idx: number): number
  _chronolog_validate_expr(db: number, sqlPtr: number): number
  _casHooks: {
    read(offset: number, bufPtr: number, amt: number): number
    write(offset: number, bufPtr: number, amt: number): number
    truncate(size: number): number
    filesize(): number
    ddlAuthorize(action: number, arg1: string, arg2: string): number
    topicJson?(name: string): string | null
    topicLastOpId?(name: string): string | null
    authorLastOpId?(author: string): string | null
    topicQueryJson?(topic: string, inputJson: string): string | null
    topicsCount?(): number
    topicsCol?(row: number, col: number): string | null
    can?(word: string, who: string, at?: string): boolean
    viaHead?(word: string, who: string, at?: string): string | null
    inCircle?(circle: string, who: string): boolean
    /** Called every 1000 VDBE opcodes; nonzero interrupts the statement (fuel exhausted). */
    progress?(): number
  }
}

export interface CreateSqliteCasDriverOptions {
  /** Optional static pre-compiled WebAssembly.Module (for Cloudflare Workers / strict CSP). */
  readonly wasmModule?: WebAssembly.Module
  /** Pinned builtin identity when instantiating a carried module from the log. */
  readonly builtinId?: string
  /** Module source shim carried alongside a foreign builtin wasm. */
  readonly shim?: string
}

function allocCString(mod: EmscriptenSqliteModule, text: string): number {
  const len = mod.lengthBytesUTF8(text) + 1
  const ptr = mod._malloc(len)
  mod.stringToUTF8(text, ptr, len)
  return ptr
}

function withCString<T>(mod: EmscriptenSqliteModule, text: string, fn: (ptr: number) => T): T {
  const ptr = allocCString(mod, text)
  try { return fn(ptr) } finally { mod._free(ptr) }
}

function quoteIdent(name: string): string {
  if (!/^[A-Za-z][A-Za-z0-9_]*$/u.test(name)) throw new Error(`SQLITE_INVALID_IDENT:${name}`)
  return `"${name}"`
}

let defaultDriverPromise: Promise<SqliteBuiltinDriver> | null = null

/**
 * The emscripten glue is built for web and worker only (`-sENVIRONMENT=web,worker`): it never
 * imports `node:module` or reads files, so a bundle that sees `process.versions.node` without
 * being Node (workerd with `nodejs_compat`, where `import.meta.url` is undefined) cannot take a
 * Node path. Callers that bundle hand in `wasmModule`; an unbundled install whose wasm sits on
 * disk (Node, Deno, Bun) is read here; anywhere else the glue fetches it through `locateFile`.
 */
/** Raw bytes of this build's bundled `sqlite-cas.wasm` when sitting on disk (Node/Deno/Bun); null otherwise. */
export async function ownSqliteWasmBytes(): Promise<Uint8Array<ArrayBuffer> | null> {
  let url: URL
  try { url = new URL('../wasm/sqlite-cas.wasm', import.meta.url) } catch { return null }
  if (url.protocol !== 'file:') return null
  const { readFile } = await import(['node:fs', 'promises'].join('/')) as { readFile: (path: URL) => Promise<Uint8Array<ArrayBuffer>> }
  return readFile(url)
}

async function fileWasmModule(): Promise<WebAssembly.Module | undefined> {
  const bytes = await ownSqliteWasmBytes()
  return bytes === null ? undefined : compileWasm(bytes, 'sqlite-cas', { cacheCode: true })
}

export async function createSqliteCasDriver(options: CreateSqliteCasDriverOptions = {}): Promise<SqliteBuiltinDriver> {
  const isDefault = options.wasmModule === undefined && options.builtinId === undefined && options.shim === undefined
  if (isDefault && defaultDriverPromise !== null) {
    return defaultDriverPromise
  }
  const init = async (): Promise<SqliteBuiltinDriver> => {
    const builtinId = options.builtinId ?? SQLITE_CAS_BUILTIN_ID
    const wasmConfig: Record<string, unknown> = {
      locateFile: (path: string) => new URL(`../wasm/${path}`, import.meta.url).href,
    }
    const staticMod = options.wasmModule ?? await fileWasmModule()
    if (staticMod !== undefined) {
      wasmConfig.instantiateWasm = (imports: WebAssembly.Imports, receiveInstance: (inst: WebAssembly.Instance) => void) => {
        // Stays synchronous: the module is already compiled (no compile here), and an async callback
        // that failed would leave the driver promise hanging without an error
        const instance = instantiateWasm(staticMod, imports)
        receiveInstance(instance)
        return instance.exports
      }
    }
    const factory = createSqliteCasWasm as (moduleArg?: Record<string, unknown>) => Promise<EmscriptenSqliteModule>
    const mod = await factory(wasmConfig)
    let activeFile: MerklePageFile | null = null
    let activeIntrospection: SqliteIntrospectionHooks | undefined
    /** Deterministic fuel of the open handle: 1 unit per 1000 VDBE opcodes and per 32 KiB of page I/O. */
    let activeFuel: { readonly meter: FuelMeter; ioBytes: number; charged: number } | null = null
    let activeRestore: (() => void) | null = null
    let missingCasError: Error | null = null
    let activeDdl: {
      allow: SqliteDdlAllowlist
      preExistingTables: Set<string>
      preExistingViews: Set<string>
      createdTables: Set<string>
      droppedTables: Set<string>
      createdIndexes: Set<string>
      createdViews: Set<string>
      droppedViews: Set<string>
    } | null = null

    const chargeIo = (amt: number, kind: 'pageReads' | 'pageWrites'): boolean => {
      if (activeFuel === null || amt <= 0) return true
      activeFuel.ioBytes += amt
      const due = Math.floor(activeFuel.ioBytes / HOST_BYTES_PER_FUEL)
      const unscheduledDelta = due > activeFuel.charged ? due - activeFuel.charged : 0
      const pages = Math.max(1, Math.ceil(amt / 4096))
      try {
        activeFuel.meter.chargeResource(kind, pages, unscheduledDelta)
      } catch {
        return false
      }
      if (due > activeFuel.charged) activeFuel.charged = due
      return true
    }
    // A synchronous state lookup may discover a cold CAS path. Return through C normally, then
    // surface the original host signal after the statement so no reducer can consume a fake NULL.
    const readIntrospection = <T>(read: () => T, fallback: T): T => {
      try { return read() } catch (error) {
        missingCasError ??= error instanceof Error ? error : new Error(String(error))
        return fallback
      }
    }

    // A rights question of a statement. Its hook may run SQL on another handle; what it throws is raised after the statement
    const askRights = <T>(question: () => T, no: T): T => {
      const prevRestore = activeRestore
      const prevDdl = activeDdl
      try {
        return question()
      } catch (err) {
        if (missingCasError === null) missingCasError = err instanceof Error ? err : new Error(String(err))
        return no
      } finally {
        prevRestore?.()
        activeDdl = prevDdl
      }
    }

    mod._casHooks = {
      read(offset, bufPtr, amt) {
        if (activeFile === null) return SQLITE_IOERR
        if (!chargeIo(amt, 'pageReads')) return SQLITE_IOERR
        try {
          const dest = mod.HEAPU8.subarray(bufPtr, bufPtr + amt)
          const full = activeFile.readInto(offset, dest)
          return full ? SQLITE_OK : SQLITE_IOERR_SHORT_READ
        } catch (err) {
          missingCasError = err instanceof Error ? err : new Error(String(err))
          return SQLITE_IOERR
        }
      },
      write(offset, bufPtr, amt) {
        if (activeFile === null) return SQLITE_IOERR
        if (!chargeIo(amt, 'pageWrites')) return SQLITE_IOERR
        const src = mod.HEAPU8.subarray(bufPtr, bufPtr + amt)
        activeFile.writeFrom(offset, src)
        return SQLITE_OK
      },
      truncate(size) {
        if (activeFile === null) return SQLITE_IOERR
        activeFile.truncate(size)
        return SQLITE_OK
      },
      filesize() {
        return activeFile === null ? 0 : activeFile.byteLength
      },
      ddlAuthorize(action, arg1, arg2) {
        if (activeDdl === null) return 0
        const { allow, preExistingTables, preExistingViews, createdTables, droppedTables, createdIndexes, createdViews } = activeDdl
        if (action === SQLITE_CREATE_TABLE || action === SQLITE_CREATE_VTABLE) {
          if (allow.createTable !== true) return 0
          if (!preExistingTables.has(arg1.toLowerCase())) createdTables.add(arg1)
          return 1
        }
        if (action === SQLITE_ALTER_TABLE) {
          return (createdTables.has(arg2) || (allow.alterTable?.includes(arg2) ?? false)) ? 1 : 0
        }
        if (action === SQLITE_DROP_TABLE || action === SQLITE_DROP_VTABLE) {
          const ok = createdTables.has(arg1) || (allow.dropTable?.includes(arg1) ?? false)
          if (ok) { createdTables.delete(arg1); droppedTables.add(arg1) }
          return ok ? 1 : 0
        }
        if (action === SQLITE_CREATE_INDEX || action === SQLITE_DROP_INDEX) {
          const ok = createdTables.has(arg2) || (allow.indexOn?.includes(arg2) ?? false)
          if (ok && action === SQLITE_CREATE_INDEX) createdIndexes.add(arg1)
          return ok ? 1 : 0
        }
        if (action === SQLITE_REINDEX) {
          return createdIndexes.has(arg1) ? 1 : 0
        }
        if (action === SQLITE_CREATE_VIEW) {
          if (allow.createView !== true) return 0
          if (!preExistingViews.has(arg1.toLowerCase())) createdViews.add(arg1)
          return 1
        }
        if (action === SQLITE_DROP_VIEW) {
          const ok = createdViews.has(arg1) || (allow.dropView?.includes(arg1) ?? false)
          if (ok) { createdViews.delete(arg1); activeDdl.droppedViews.add(arg1) }
          return ok ? 1 : 0
        }
        return 0
      },
      topicJson(name) {
        return readIntrospection(() => activeIntrospection?.topicJson?.(name) ?? null, null)
      },
      topicLastOpId(name) {
        return readIntrospection(() => activeIntrospection?.topicLastOpId?.(name) ?? null, null)
      },
      authorLastOpId(author) {
        return readIntrospection(() => activeIntrospection?.authorLastOpId?.(author) ?? null, null)
      },
      topicQueryJson(topic, inputJson) {
        const fn = activeIntrospection?.topicQueryJson
        if (fn === undefined) return null
        const prevRestore = activeRestore
        const prevDdl = activeDdl
        try {
          return fn(topic, inputJson) ?? null
        } catch (err) {
          if (missingCasError === null) missingCasError = err instanceof Error ? err : new Error(String(err))
          return null
        } finally {
          prevRestore?.()
          activeDdl = prevDdl
        }
      },
      can(word, who, at) {
        const fn = activeIntrospection?.can
        return fn !== undefined && askRights(() => fn(word, who, at), false)
      },
      viaHead(word, who, at) {
        const fn = activeIntrospection?.viaHead
        return fn === undefined ? null : askRights(() => fn(word, who, at), null)
      },
      inCircle(circle, who) {
        const fn = activeIntrospection?.inCircle
        return fn !== undefined && askRights(() => fn(circle, who), false)
      },
      topicsCount() {
        return readIntrospection(() => activeIntrospection?.topics?.length ?? 0, 0)
      },
      topicsCol(row, col) {
        return readIntrospection(() => {
          const item = activeIntrospection?.topics?.[row]
          if (item === undefined) return null
          if (col === 0) return item.topic
          if (col === 1) return item.lastOpId
          if (col === 2) return item.stateJson
          return null
        }, null)
      },
      progress() {
        if (activeFuel === null) return 0
        try { activeFuel.meter.chargeResource('sqlSteps', 1000, 1); return 0 } catch { return 1 }
      },
    }

    /** What the module's statements read as the caller now (null: unknown, set it again). */
    let contextInModule: { readonly actor: string; readonly opId: string; readonly factId: string; readonly opTimeMs: number; readonly operationId: string; readonly visibility: string } | null = null
    /** The last author's key as a C string: a few thousand characters that seldom change between commands. */
    let actorInModule: { readonly actor: string; readonly ptr: number } | null = null
    const actorPointer = (actor: string): number => {
      if (actorInModule?.actor === actor) return actorInModule.ptr
      if (actorInModule !== null) mod._free(actorInModule.ptr)
      actorInModule = null
      const ptr = allocCString(mod, actor)
      actorInModule = { actor, ptr }
      return ptr
    }

    const initRc = mod._chronolog_init()
    if (initRc !== SQLITE_OK) throw new Error(`SQLITE_CAS_INIT_FAILED:${initRc}`)

    const throwIfMissing = (): void => {
      if (missingCasError !== null) {
        const err = missingCasError
        missingCasError = null
        throw err
      }
      if (activeFuel?.meter.exhausted === true) throw new FuelExhaustedError()
    }

    const bindParams = (stmt: number, params: readonly JsonValue[]): void => {
      for (let i = 0; i < params.length; i++) {
        const idx = i + 1
        const val = params[i]
        let rc: number
        if (val === null || val === undefined) {
          rc = mod._chronolog_bind_null(stmt, idx)
        } else if (typeof val === 'boolean') {
          rc = mod._chronolog_bind_int64(stmt, idx, val ? 1 : 0)
        } else if (typeof val === 'number') {
          rc = Number.isSafeInteger(val)
            ? mod._chronolog_bind_int64(stmt, idx, val)
            : mod._chronolog_bind_double(stmt, idx, val)
        } else if (typeof val === 'string') {
          const len = mod.lengthBytesUTF8(val)
          const ptr = allocCString(mod, val)
          try { rc = mod._chronolog_bind_text(stmt, idx, ptr, len) } finally { mod._free(ptr) }
        } else {
          const json = JSON.stringify(val)
          const len = mod.lengthBytesUTF8(json)
          const ptr = allocCString(mod, json)
          try { rc = mod._chronolog_bind_text(stmt, idx, ptr, len) } finally { mod._free(ptr) }
        }
        if (rc !== SQLITE_OK) throw new Error(`SQLITE_BIND_FAILED:${rc}`)
      }
    }

    const readRow = (stmt: number, colCount: number): JsonValue[] => {
      const row: JsonValue[] = []
      for (let i = 0; i < colCount; i++) {
        const type = mod._chronolog_column_type(stmt, i)
        if (type === SQLITE_NULL) row.push(null)
        else if (type === SQLITE_INTEGER || type === SQLITE_FLOAT) {
          const v = mod._chronolog_column_double(stmt, i)
          row.push(Number.isFinite(v) ? (Object.is(v, -0) ? 0 : v) : null)
        }
        else if (type === SQLITE_TEXT) row.push(mod.UTF8ToString(mod._chronolog_column_text(stmt, i)))
        else if (type === SQLITE_BLOB) {
          const len = mod._chronolog_column_bytes(stmt, i)
          const ptr = mod._chronolog_column_blob(stmt, i)
          row.push(bytesToHex(mod.HEAPU8.subarray(ptr, ptr + len)))
        } else row.push(null)
      }
      return row
    }

    return {
      builtinId,
      ...(options.shim === undefined ? {} : { shim: options.shim }),
      ...(staticMod === undefined ? {} : { wasmModule: staticMod }),
      openDb(openOpts): SqliteDbHandle {
        missingCasError = null
        const pageFile = new MerklePageFile({
          dbRoot: openOpts.dbRoot,
          cas: openOpts.cas,
          partition: openOpts.partition,
          onMissingCas: openOpts.onMissingCas,
        })
        const fuelState = openOpts.fuel === undefined ? null : { meter: openOpts.fuel, ioBytes: 0, charged: 0 }
        let currentMode = 0
        activeFile = pageFile
        activeIntrospection = openOpts.introspection
        activeFuel = fuelState

        const { actor, opId } = openOpts
        const factId = openOpts.factId ?? opId, opTimeMs = Number(openOpts.opTimeMs)
        const operationId = openOpts.introspection?.operationId ?? '', visibility = openOpts.introspection?.visibility ?? ''
        // Before every statement; copied into the module only when another handle's context is there
        const setContext = (): void => {
          const at = contextInModule
          if (at !== null && at.opId === opId && at.factId === factId && at.opTimeMs === opTimeMs && at.actor === actor &&
              at.operationId === operationId && at.visibility === visibility) return
          contextInModule = null
          withCString(mod, opId, opIdPtr => {
            withCString(mod, factId, factIdPtr => {
              mod._chronolog_set_context(actorPointer(actor), opIdPtr, factIdPtr, opTimeMs)
            })
          })
          withCString(mod, operationId, opNamePtr => {
            withCString(mod, visibility, visPtr => {
              mod._chronolog_set_tx_meta(opNamePtr, visPtr)
            })
          })
          contextInModule = { actor, opId, factId, opTimeMs, operationId, visibility }
        }
        const restoreHandle = (): void => {
          activeFile = pageFile
          activeIntrospection = openOpts.introspection
          activeFuel = fuelState
          activeRestore = restoreHandle
          setContext()
          mod._chronolog_set_mode(currentMode)
        }
        setContext()

        const db = mod._chronolog_open()
        if (missingCasError !== null || activeFuel?.meter.exhausted === true) {
          if (db !== 0) mod._chronolog_close(db)
          if (activeFile === pageFile) {
            activeFile = null
            activeIntrospection = undefined
            activeFuel = null
            activeRestore = null
          }
          throwIfMissing()
        }
        if (db === 0) throw new Error('SQLITE_CAS_OPEN_FAILED')

        let closed = false
        const ensureOpen = (): void => {
          if (closed) throw new Error('SQLITE_HANDLE_CLOSED')
          restoreHandle()
        }

        const snapshotMaster = (): { readonly tables: Set<string>; readonly views: Set<string> } => {
          const tables = new Set<string>()
          const views = new Set<string>()
          currentMode = 2
          mod._chronolog_set_mode(2)
          const qStmtPtr = mod._malloc(4)
          const qTailPtr = mod._malloc(4)
          const qSqlPtr = allocCString(mod, "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'view')")
          try {
            if (mod._chronolog_prepare(db, qSqlPtr, 1, qStmtPtr, qTailPtr) === SQLITE_OK) {
              const s = mod.getValue(qStmtPtr, 'i32')
              if (s !== 0) {
                try {
                  while (mod._chronolog_step(s) === SQLITE_ROW) {
                    const t = mod.UTF8ToString(mod._chronolog_column_text(s, 0))
                    const n = mod.UTF8ToString(mod._chronolog_column_text(s, 1)).toLowerCase()
                    if (t === 'table') tables.add(n)
                    else if (t === 'view') views.add(n)
                  }
                } finally {
                  mod._chronolog_finalize(s)
                }
              }
            }
          } finally {
            mod._free(qSqlPtr)
            mod._free(qStmtPtr)
            mod._free(qTailPtr)
          }
          return { tables, views }
        }

        const runSql = (
          sql: string,
          params: readonly JsonValue[],
          modeNum: number,
          ddl: SqliteDdlAllowlist | undefined,
          requireSingle: boolean,
        ): { readonly columns: string[]; readonly rows: JsonValue[][]; readonly changes: number; readonly lastInsertRowid: number; readonly createdTables: string[]; readonly droppedTables: string[]; readonly createdViews: string[]; readonly droppedViews: string[] } => {
          ensureOpen()
          const pre = modeNum === 1 && (ddl?.createTable === true || ddl?.createView === true)
            ? snapshotMaster()
            : { tables: new Set<string>(), views: new Set<string>() }
          currentMode = modeNum
          mod._chronolog_set_mode(modeNum)
          const createdTables = new Set<string>()
          const droppedTables = new Set<string>()
          const createdViews = new Set<string>()
          const droppedViews = new Set<string>()
          activeDdl = modeNum === 1 ? { allow: ddl ?? {}, preExistingTables: pre.tables, preExistingViews: pre.views, createdTables, droppedTables, createdIndexes: new Set(), createdViews, droppedViews } : null

          const outStmtPtr = mod._malloc(4)
          const outTailPtr = mod._malloc(4)
          let sqlPtr = allocCString(mod, sql)
          const baseSqlPtr = sqlPtr
          const columns: string[] = []
          const rows: JsonValue[][] = []
          let isFirstStmt = true
          try {
            while (true) {
              const rc = mod._chronolog_prepare(db, sqlPtr, requireSingle ? 1 : 0, outStmtPtr, outTailPtr)
              throwIfMissing()
              if (rc !== SQLITE_OK) {
                const msg = mod.UTF8ToString(mod._chronolog_errmsg(db))
                throw new Error(`SQLITE_PREPARE_ERROR(${rc}): ${msg}`)
              }
              const stmt = mod.getValue(outStmtPtr, 'i32')
              const tailPtr = mod.getValue(outTailPtr, 'i32')
              if (stmt === 0) {
                if (tailPtr === 0 || tailPtr === sqlPtr || mod.HEAPU8[tailPtr] === 0) break
                sqlPtr = tailPtr
                continue
              }
              try {
                if (isFirstStmt && params.length > 0) bindParams(stmt, params)
                isFirstStmt = false
                const colCount = mod._chronolog_column_count(stmt)
                if (colCount > 0 && columns.length === 0) {
                  for (let i = 0; i < colCount; i++) columns.push(mod.UTF8ToString(mod._chronolog_column_name(stmt, i)))
                }
                while (true) {
                  const stepRc = mod._chronolog_step(stmt)
                  throwIfMissing()
                  if (stepRc === SQLITE_ROW) {
                    rows.push(readRow(stmt, colCount))
                    continue
                  }
                  if (stepRc === SQLITE_DONE) break
                  if (stepRc === SQLITE_INTERRUPT && fuelState?.meter.exhausted === true) throw new FuelExhaustedError()
                  const msg = mod.UTF8ToString(mod._chronolog_errmsg(db))
                  throw new Error(`SQLITE_STEP_ERROR(${stepRc}): ${msg}`)
                }
              } finally {
                mod._chronolog_finalize(stmt)
              }
              if (tailPtr === 0 || mod.HEAPU8[tailPtr] === 0) break
              sqlPtr = tailPtr
            }
            return {
              columns,
              rows,
              changes: mod._chronolog_changes(db),
              lastInsertRowid: mod._chronolog_last_insert_rowid(db),
              createdTables: [...createdTables].sort(),
              droppedTables: [...droppedTables].sort(),
              createdViews: [...createdViews].sort(),
              droppedViews: [...droppedViews].sort(),
            }
          } finally {
            activeDdl = null
            mod._free(baseSqlPtr)
            mod._free(outStmtPtr)
            mod._free(outTailPtr)
          }
        }

        return {
          exec(sql: string, params: readonly JsonValue[] = [], opts: SqliteExecOptions = {}): SqliteExecResult {
            if (openOpts.readOnly) throw new Error('SQLITE_READ_ONLY')
            const mode = opts.mode ?? 'admin'
            const modeNum = mode === 'admin' ? 0 : mode === 'user' ? 1 : 2
            const res = runSql(sql, params, modeNum, opts.ddl, false)
            return {
              changes: res.changes,
              lastInsertRowid: res.lastInsertRowid,
              createdTables: res.createdTables,
              droppedTables: res.droppedTables,
              createdViews: res.createdViews,
              droppedViews: res.droppedViews,
            }
          },
          query(sql: string, params: readonly JsonValue[] = []): SqliteQueryResult {
            const res = runSql(sql, params, 2, undefined, true)
            return { columns: res.columns, rows: res.rows }
          },
          validateExpr(table: string, sqlOp: 'INSERT' | 'UPDATE' | 'DELETE', expr: string): void {
            ensureOpen()
            if (expr.includes(';')) throw new Error('RLS_EXPR_SEMICOLON_FORBIDDEN')
            const qTable = quoteIdent(table)
            // Build a single read-only SELECT referencing NEW/OLD aliases mapped to table columns
            const info = runSql(`PRAGMA table_info(${qTable})`, [], 0, undefined, true)
            if (info.rows.length === 0) throw new Error(`RLS_TABLE_NOT_FOUND:${table}`)
            const aliasClauses =
              sqlOp === 'INSERT' ? `FROM ${qTable} AS NEW`
              : sqlOp === 'DELETE' ? `FROM ${qTable} AS OLD`
              : `FROM ${qTable} AS OLD JOIN ${qTable} AS NEW ON 1=1`
            const testSql = `SELECT 1 ${aliasClauses} WHERE (${expr})`
            const rc = withCString(mod, testSql, ptr => mod._chronolog_validate_expr(db, ptr))
            throwIfMissing()
            if (rc !== SQLITE_OK) {
              const msg = mod.UTF8ToString(mod._chronolog_errmsg(db))
              throw new Error(`RLS_EXPR_INVALID(${rc}): ${msg}`)
            }
          },
          commit(): string {
            ensureOpen()
            if (openOpts.readOnly) throw new Error('SQLITE_READ_ONLY')
            // Closing flushes SQLite's page cache cleanly to our MerklePageFile before computing dbRoot
            try {
              mod._chronolog_close(db)
              closed = true
              throwIfMissing()
              return pageFile.commit()
            } finally {
              if (activeFile === pageFile) {
                activeFile = null
                activeIntrospection = undefined
                activeFuel = null
                activeRestore = null
              }
            }
          },
          close(): void {
            if (!closed) {
              activeFile = pageFile
              mod._chronolog_close(db)
              closed = true
            }
            if (activeFile === pageFile) {
              activeFile = null
              activeIntrospection = undefined
              activeFuel = null
              activeRestore = null
            }
          },
        }
      },
    }
  }

  if (isDefault) {
    defaultDriverPromise = init().catch(err => { defaultDriverPromise = null; throw err })
    return defaultDriverPromise
  }
  return init()
}
