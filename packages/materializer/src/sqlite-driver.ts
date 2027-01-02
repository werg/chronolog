/**
 * What a SQLite builtin driver (`chronolog:sqlite`, e.g. `chronolog-db`) implements for the sandbox,
 * as types only: `@chronolog/materializer/sqlite-driver`, which a driver imports without loading
 * the sandbox.
 */
import type { JsonValue } from '@chronolog/protocol'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import type { FuelMeter } from './fuel.js'

export interface SqliteDdlAllowlist {
  readonly createTable?: boolean
  readonly alterTable?: readonly string[]
  readonly dropTable?: readonly string[]
  readonly indexOn?: readonly string[]
  readonly createView?: boolean
  readonly dropView?: readonly string[]
}

export interface SqliteExecOptions {
  readonly mode?: 'admin' | 'user' | 'readonly'
  readonly ddl?: SqliteDdlAllowlist
}

export interface SqliteExecResult {
  readonly changes: number
  readonly lastInsertRowid: number
  readonly createdTables: readonly string[]
  readonly droppedTables: readonly string[]
  readonly createdViews?: readonly string[]
  readonly droppedViews?: readonly string[]
}

export interface SqliteQueryResult {
  readonly columns: readonly string[]
  readonly rows: readonly (readonly JsonValue[])[]
}

export interface SqliteDbHandle {
  exec(sql: string, params?: readonly JsonValue[], options?: SqliteExecOptions): SqliteExecResult
  query(sql: string, params?: readonly JsonValue[]): SqliteQueryResult
  validateExpr(table: string, sqlOp: 'INSERT' | 'UPDATE' | 'DELETE', expr: string): void
  commit(): string
  close(): void
}

export interface SqliteIntrospectionHooks {
  readonly operationId?: string
  readonly visibility?: 'public' | 'encrypted'
  readonly topicJson?: (name: string) => string | null
  readonly topicLastOpId?: (name: string) => string | null
  readonly authorLastOpId?: (author: string) => string | null
  readonly topicQueryJson?: (topic: string, inputJson: string) => string | null
  /** `at`: a place as a program writes it, or undefined for the topic that runs. It throws for what is no word or no place. */
  readonly can?: (word: string, who: string, at?: string) => boolean
  /** Asked as `can`: who is at the head of the power by which `who` has the word, or null. */
  readonly viaHead?: (word: string, who: string, at?: string) => string | null
  readonly inCircle?: (circle: string, who: string) => boolean
  readonly topics?: readonly { readonly topic: string; readonly lastOpId: string | null; readonly stateJson: string }[]
}

export interface SqliteBuiltinDriver {
  readonly builtinId: string
  /** Optional QuickJS ES module shim carried in a log-pinned builtin body (`chronolog.builtin`). */
  readonly shim?: string
  /** The compiled SQLite-CAS module the driver runs: a reducer worker instantiates the same one (never a second download). */
  readonly wasmModule?: WebAssembly.Module
  openDb(options: {
    readonly dbRoot: string | null
    readonly cas: ContentAddressedStore
    readonly partition: CasPartition
    readonly actor: string
    readonly opId: string
    /**
     * `chronolog_tx.fact_id`: the id the fold's last-write lookups name this write by (a page log's
     * `tx.factId`). Defaults to `opId` when omitted.
     */
    readonly factId?: string
    readonly opTimeMs: bigint
    readonly readOnly: boolean
    readonly onMissingCas: (hash: string, parent?: string) => never
    readonly introspection?: SqliteIntrospectionHooks
    /**
     * Deterministic fuel budget of the calling invocation. When set, SQLite VM steps and page reads
     * charge it and a statement that exhausts it aborts (the invocation ends `vm:fuel_exhausted`).
     * Omitted only by local non-consensus tooling (e.g. SQL branches).
     */
    readonly fuel?: FuelMeter
  }): SqliteDbHandle
}
