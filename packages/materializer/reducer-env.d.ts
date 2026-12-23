/**
 * Ambient TypeScript module declarations for the Chronolog deterministic QuickJS-NG
 * sandbox builtins (`chronolog:*`) and pinned standard modules (`chronolog/*`).
 *
 * Verified against `packages/materializer/src/quickjs-sandbox.ts` and
 * `packages/materializer/src/std/programs/manifest.mjs` by `tools/check-reducer-env.mjs`.
 *
 * Enable in any external reducer TypeScript project by adding one of:
 *   - `"types": ["@chronolog/pack/reducer-env"]` in `tsconfig.json`
 *   - `/// <reference types="@chronolog/pack/reducer-env" />`
 *   - `/// <reference types="@chronolog/peer-session/reducer-env" />`
 */

declare module 'chronolog:crypto' {
  export function sha256(input: string | Uint8Array): string
  /**
   * A crypto `message` is its UTF-8 bytes when a string, its bytes when a Uint8Array; any other type
   * throws `crypto:message_invalid`.
   */
  export function hmacSha256(keyHex: string, message: string | Uint8Array): string
  export function verifyMLDSA65(pubKeyHex: string, message: string | Uint8Array, sigHex: string): boolean
  export function verifyP256(pubKeyHex: string, message: string | Uint8Array, sigHex: string, format?: 'der' | 'compact'): boolean
  /** `limits`, when given, names all three bounds (at most 2 MiB, 65,536 nodes and depth 32). */
  export function canonicalJson(value: unknown, limits?: { readonly maxDepth: number; readonly maxBytes: number; readonly maxNodes: number }): string
  export function applicationEffectId(
    request: {
      readonly logId: string
      readonly owner: string
      readonly scope: string
      readonly author: string
      readonly commandId: string
    },
    slot: string,
    generation?: number,
  ): string
  export function commandRequestKey(request: {
    readonly logId: string
    readonly owner: string
    readonly scope: string
    readonly author: string
    readonly commandId: string
  }): string
}

declare module 'chronolog:cas' {
  export function put(bytes: string | readonly number[] | Uint8Array, links?: readonly string[]): string
  /**
   * The node as JSON text, `{"bytesHex":"…","links":[…]}`: parse it before use. A node this replica
   * does not hold interrupts the call until it is fetched.
   */
  export function get(hash: string): string
}

declare module 'chronolog:blob' {
  /** Logical bytes of a raw CAS leaf or canonical blob-DAG root; null for other linked nodes. */
  export function size(ref: string): number | null
  /**
   * `blob@2`: up to `length` (at most 16 MiB) bytes of a canonical blob DAG from `offset`, charged
   * per byte; fewer at its end. A missing node interrupts the call until it is fetched.
   */
  export function read(ref: string, offset: number, length: number): Uint8Array
}

declare module 'chronolog:derive' {
  export interface DeriveRequest {
    readonly fn: string
    readonly inputs?: unknown
    readonly context?: unknown
    /** Answer `{ output, reads }` with the read set. Not part of any key. */
    readonly reads?: boolean
  }
  /** The derivation's output (with `reads: true`, `{ output, reads }`): the same whether this replica ran it or took a claim. */
  export function derive(request: DeriveRequest): ReturnType<typeof JSON.parse>
}

declare module 'chronolog:wasm' {
  export function invoke(wasmHashOrRef: string, exportName: string, args?: readonly unknown[]): unknown
  export function invokeJson(wasmHashOrRef: string, exportName: string, input?: unknown): unknown
}

declare module 'chronolog:sqlite' {
  export interface SqliteDdlGrant {
    readonly createTable?: boolean
    /** Table names, or null for none. */
    readonly alterTable?: readonly string[] | null
    readonly dropTable?: readonly string[] | null
    readonly indexOn?: readonly string[] | null
    readonly createView?: boolean
    readonly dropView?: readonly string[] | null
  }
  export interface SqliteExecOptions {
    readonly mode?: 'admin' | 'user' | 'readonly'
    readonly ddl?: SqliteDdlGrant
  }
  export interface SqliteExecResult {
    readonly changes: number
    readonly lastInsertRowid?: number
    /** The schema objects a `mode: 'user'` statement with `ddl` created or dropped. */
    readonly createdTables?: readonly string[]
    readonly createdViews?: readonly string[]
    readonly droppedTables?: readonly string[]
    readonly droppedViews?: readonly string[]
  }
  export interface SqliteQueryResult {
    readonly columns: readonly string[]
    readonly rows: readonly (readonly (string | number | boolean | null)[])[]
  }
  export interface SqliteDb {
    exec(sql: string, params?: readonly (string | number | boolean | null)[], options?: SqliteExecOptions): SqliteExecResult
    query(sql: string, params?: readonly (string | number | boolean | null)[]): SqliteQueryResult
    validateExpr(table: string, sqlOp: 'INSERT' | 'UPDATE' | 'DELETE', expr: string): void
    commit(): string
    close(): void
  }
  export function openDb(dbRoot?: string | null): SqliteDb
}

declare module 'chronolog:pages' {
  export interface MerklePagesOpenOptions {
    /** Page size of a new file (default 4096). A reopened root keeps the size its manifest records. */
    readonly pageSize?: 4096 | 16384 | 65536
    readonly readOnly?: boolean
  }
  export interface MerklePagesDiff {
    readonly baseRoot: string | null
    readonly nextRoot: string | null
    readonly baseByteLength: number
    readonly nextByteLength: number
    readonly addedPages: readonly number[]
    readonly removedPages: readonly number[]
    readonly modifiedPages: readonly number[]
    readonly totalChangedPages: number
  }
  /** Content to write: UTF-8 text, bytes (typed array, ArrayBuffer, array of byte values), or `{ base64 }` / `{ text }`. */
  export type MerklePagesData = string | Uint8Array | ArrayBuffer | ArrayBufferView | readonly number[] | { readonly base64: string } | { readonly text: string }
  export interface MerklePageFileHandle {
    size(): number
    pageSize(): 4096 | 16384 | 65536
    /** Bytes from `offset` (default 0), `length` of them (default: to the end); zeros past the end. */
    read(offset?: number, length?: number): Uint8Array
    /** The same range decoded as UTF-8 (invalid sequences become U+FFFD). */
    readText(offset?: number, length?: number): string
    /** The same range as padded base64 (RFC 4648): JSON-safe for any size. */
    readBase64(offset?: number, length?: number): string
    write(offset: number, data: MerklePagesData): void
    truncate(size: number): void
    /** The committed root, a `cas:sha256-` reference. */
    commit(): string
    close(): void
  }
  export function open(root?: string | null, options?: MerklePagesOpenOptions): MerklePageFileHandle
  export function diffRoots(fromRoot: string | null, toRoot: string | null): MerklePagesDiff
}

declare module 'chronolog:prolly' {
  export interface ProllyCreateOptions {
    readonly keyMode?: 'order-keyed' | 'hash-keyed'
    readonly domain?: string
  }
  export interface ProllyRangeQueryOptions {
    readonly prefix?: string
    readonly start?: string
    readonly end?: string
    readonly limit?: number
  }
  export type ProllyStringMutation =
    | { readonly type: 'set'; readonly key: string; readonly value: string }
    | { readonly type: 'delete'; readonly key: string }
  export interface ProllyStringEntry {
    readonly key: string
    readonly value: string
    readonly valueHash: string
  }
  /**
   * Roots are `cas:sha256-` references (a bare hash is accepted too). A value naming a
   * `cas:sha256-` reference links it, so the tree's CAS closure (GC, export, sync) includes it.
   */
  export interface ProllySpliceTreeSpec {
    readonly path: string
    readonly tree: string
    readonly nextIno: number
    readonly author: string
    readonly opId: string
    readonly nowMs: number
    readonly maxFileBytes?: number
    readonly adminPrefixes?: readonly string[]
    readonly lockedPrefixes?: readonly string[]
    readonly homePrefix?: string | null
    readonly homeUserPrefix?: string | null
  }
  export type ProllySpliceTreeResult =
    | { readonly ok: true; readonly treeRoot: string; readonly nextIno: number; readonly files: number }
    | { readonly ok: false; readonly code: string; readonly detail?: string }
  export function createEmpty(options?: ProllyCreateOptions): string
  export function get(root: string, key: string): string | null
  export function set(root: string, key: string, value: string): string
  export function del(root: string, key: string): string
  /** `type: string` admits plain JavaScript literals; the host refuses any other than `set` and `delete`. */
  export function mutate(root: string, ops: readonly (ProllyStringMutation | { readonly type: string; readonly key: string; readonly value?: string })[]): string
  export function range(root: string, options?: ProllyRangeQueryOptions): readonly ProllyStringEntry[]
  export function count(root: string): number
  export function spliceTree(root: string, spec: ProllySpliceTreeSpec): ProllySpliceTreeResult
}

declare module 'chronolog/reducer' {
  export interface InputSchema {
    readonly type?: 'string' | 'number' | 'integer' | 'boolean' | 'null' | 'object' | 'array'
    readonly enum?: readonly unknown[]
    readonly const?: unknown
    readonly properties?: Readonly<Record<string, InputSchema>>
    readonly required?: readonly string[]
    readonly additionalProperties?: boolean | InputSchema
    readonly items?: InputSchema
    readonly minLength?: number
    readonly maxLength?: number
    readonly minimum?: number
    readonly maximum?: number
    readonly minItems?: number
    readonly maxItems?: number
    /** Strings only. */
    readonly pattern?: string
  }
  export interface ReducerEvent {
    readonly type: string
    readonly payload?: unknown
    readonly effectId?: string
  }
  export interface ReducerTx<TPayload = unknown> {
    /** This write's id: the operation id (a page log: the intent id). */
    readonly opId: string
    /**
     * Page log: the fact id of the write being folded, shared by every part of a multi-part write.
     * It is the id the fold's last writes name once the write is accepted (`ctx.topicLastOpId`,
     * `ctx.authorLastOpId`, SQL `chronolog_topic_last_op`, `chronolog_author_last_op`). SQL
     * `chronolog_tx.fact_id` defaults to `opId` when the fact id is absent.
     */
    readonly factId?: string
    readonly author: string
    readonly authorTimestampMs: number
    readonly operationId: string
    readonly payload: TPayload
    readonly logId?: string
    readonly visibility?: 'public' | 'encrypted'
    readonly updateIndex?: number
    /** Set on a write imported from another log or replayed from history. */
    readonly importedFrom?: unknown
    readonly historyInclusion?: unknown
  }
  export interface ReducerContext<TConfig = unknown> {
    readonly logId: string | null
    readonly config: TConfig
    readonly views: unknown
    topic<T = unknown>(name: string): T | undefined
    query<T = unknown>(topic: string, input?: unknown): T
    can(capability: string, actor?: string): boolean
    reject(code: string, detail?: string): never
    /** A page log keeps no outcome per fact: there it throws `op_outcome:unavailable`. */
    opOutcome(opId: string): 'accepted' | 'rejected' | null
    /** Inside a write, as before it. Page log: a fact id (compare with `tx.factId`). */
    topicLastOpId(topic: string): string | null
    authorLastOpId(author: string): string | null
    authorLastOpTime(author: string): number | null
    effectId(slot: string, generation?: number): string
    /**
     * What this topic's newest commands returned as their `result`, oldest first. For a query an
     * application asks; null in a command and in a query a program asks: no write depends on results.
     */
    results<T = unknown>(): readonly ReducerWriteResult<T>[] | null
    /**
     * What an earlier update of this write answered as its `result`, by its place in `tx.updates`:
     * null when it answered nothing, for this update, a later one, and in a query.
     */
    resultOf<T = unknown>(updateIndex: number): T | null
    /** A view this device registered locally. Ephemeral topics only: a durable reduce that calls it is rejected. */
    importLocalView<T = unknown>(domain: string, viewName: string, key: string): T | undefined
  }
  /** One kept result: what the command returned, and the write that carried it. */
  export interface ReducerWriteResult<T = unknown> {
    readonly factId: string
    readonly operationId: string
    readonly authorHex: string
    readonly timeMs: number
    readonly result: T
  }
  /**
   * `result` is what the command answers; the topic keeps the newest (`config.results` of them).
   * `keep: true` leaves the state as it was: such commands on one topic run at once.
   */
  export type ReducerOutcome<TState = unknown> =
    | { readonly ok: true; readonly keep: true; readonly state?: undefined; readonly result?: unknown }
    | { readonly ok: true; readonly keep?: false; readonly state: TState; readonly result?: unknown; readonly events?: readonly ReducerEvent[]; readonly applies?: readonly string[] }
    | { readonly ok: false; readonly code: string; readonly detail?: string }
  export interface CommandSpec<TState = unknown, TArgs = Record<string, unknown>> {
    readonly description?: string
    readonly input?: InputSchema
    readonly requiredCapability?: string
    readonly requiredScope?: string
    readonly pre?: unknown
    readonly post?: unknown
    run(state: TState, args: TArgs, tx: ReducerTx, ctx: ReducerContext): TState | ReducerOutcome<TState> | { readonly state: TState; readonly events?: readonly ReducerEvent[]; readonly applies?: readonly string[] }
  }
  export interface QuerySpec<TState = unknown, TArgs = Record<string, unknown>, TOut = unknown> {
    readonly description?: string
    readonly input?: InputSchema
    readonly requiredCapability?: string
    readonly requiredScope?: string
    run(state: TState, args: TArgs, ctx: ReducerContext): TOut
  }
  export interface DefineReducerSpec<TState = unknown> {
    readonly initialState?: TState
    readonly commands?: Readonly<Record<string, CommandSpec<TState, Record<string, unknown>> | ((state: TState, args: Record<string, unknown>, tx: ReducerTx, ctx: ReducerContext) => unknown)>>
    readonly queries?: Readonly<Record<string, QuerySpec<TState, Record<string, unknown>, unknown> | ((state: TState, args: Record<string, unknown>, ctx: ReducerContext) => unknown)>>
    readonly pre?: unknown
    readonly post?: unknown
  }
  export interface BuiltReducer<TState = unknown> {
    reduce(state: TState | null, tx: ReducerTx, ctx: ReducerContext): ReducerOutcome<TState>
    query(state: TState | null, envelope: unknown, ctx: ReducerContext): unknown
    describe(): {
      readonly commands: readonly { readonly name: string; readonly description: string; readonly input: InputSchema }[]
      readonly queries: readonly { readonly name: string; readonly description: string; readonly input: InputSchema }[]
    }
  }
  export function defineReducer<TState = Record<string, unknown>>(spec: DefineReducerSpec<TState>): BuiltReducer<TState>
  export function componentProgram(component: {
    reduce?(state: unknown, tx: ReducerTx, ctx: ReducerContext): unknown
    query?(state: unknown, input: unknown, ctx: ReducerContext): unknown
    /** `input` is an `InputSchema`; typed `object` so plain JavaScript literals (`type: string`) fit. */
    describe(): { readonly commands: readonly { readonly name: string; readonly description?: string; readonly input?: object }[]; readonly queries: readonly { readonly name: string; readonly description?: string; readonly input?: object }[] }
    onConflict?(state: unknown, tx: ReducerTx, ctx: ReducerContext, failure: unknown): unknown
  }): BuiltReducer
  export default defineReducer
}

declare module 'chronolog/schema' {
  import type { InputSchema } from 'chronolog/reducer'
  export function checkedInputSchema(schema: InputSchema): InputSchema
  export function validateInput(schema: InputSchema, value: unknown): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail?: string }
  export const validate: typeof validateInput
  export function migrateState<T = Record<string, unknown>>(state: unknown, migrations: Readonly<Record<number, (prev: unknown) => unknown>>): T
  export default validate
}

declare module 'chronolog/groups' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const DEFAULT_GROUP: 'default'
  export function isPublicGroupId(id: unknown): boolean
  export function isPrivateGroupId(id: unknown): boolean
  export function normalizePolicy(policy: unknown): Record<string, unknown>
  export function normalizeDistribution(dist: unknown): 'flat' | 'tree'
  export function emptyGroup(policy?: unknown, distribution?: unknown): Record<string, unknown>
  export function groupView(group: unknown): Record<string, unknown>
  export function rotateGroup(group: unknown, input: Record<string, unknown>, options: Record<string, unknown>): { ok: boolean; code?: string; detail?: unknown; group?: Record<string, unknown>; epoch?: number; suite?: string }
  export function grantGroup(group: unknown, input: Record<string, unknown>, options: Record<string, unknown>): { ok: boolean; code?: string; detail?: unknown; group?: Record<string, unknown>; skipped?: unknown[] }
  export function epochHolders(entry: unknown): readonly string[]
  export function latestEpoch(group: unknown): number | null
  export function memberEpochs(group: unknown, member: string): readonly number[]
  export const keyGroups: BuiltReducer
  export const privateGroups: BuiltReducer
  export function normalizeMemberPolicy(policy: unknown): Record<string, unknown>
  export const memberPolicy: BuiltReducer
  export const groupRequests: BuiltReducer
}

declare module 'chronolog/keybox' {
  export const HEX32: RegExp
  export const HEX_PUBLIC_KEY: RegExp
  export const CAS_REF: RegExp
  export const SUITE_MLKEM: string
  export const TREE_SUITE_MLKEM: string
  export const FLAT_SUITES: readonly string[]
  export const TREE_SUITES: readonly string[]
  export const SUITE_RANK: Readonly<Record<string, number>>
  export function isTreeSuite(suite: unknown): boolean
  /** `fallback` when `suite` is absent, null when it is unknown. */
  export function normalizeSuite<F = undefined>(suite: unknown, fallback?: F): string | F | null
  export function suiteAtLeast(suite: string, minSuite?: string): boolean
  export interface Lockbox {
    readonly suite: string
    readonly encapsulatedKey: string
    readonly ciphertext: string
  }
  export function validateBox(box: unknown, minSuite?: string):
    | { ok: true; suite: string; box: Lockbox; code?: undefined; detail?: undefined }
    | { ok: false; code: string; detail?: undefined; suite?: undefined; box?: undefined }
  export function recipientHoldsSuiteKey(recipient: unknown, suite: string | undefined): boolean
  /** `detail` names a refused recipient. */
  export function validateBoxesMap(
    boxes: unknown,
    options?: { readonly minSuite?: string; readonly recipient?: (publicKey: string) => unknown },
  ):
    | { ok: true; boxes: Record<string, Lockbox>; code?: undefined; detail?: undefined }
    | { ok: false; code: string; detail?: string; boxes?: undefined }
  /** The JSON value of hex-encoded printable ASCII, or null. */
  export function parseHexJson(bytesHex: unknown): ReturnType<typeof JSON.parse>
}

declare module 'chronolog/publications' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const signedReleases: BuiltReducer
}

declare module 'chronolog/retention' {
  import type { ReducerContext, ReducerOutcome, ReducerTx } from 'chronolog/reducer'
  export function reduce(state: unknown, tx: ReducerTx, ctx: ReducerContext): ReducerOutcome
  const retentionModule: { readonly reduce: typeof reduce }
  export default retentionModule
}

declare module 'chronolog/rls' {
  import type { SqliteDb } from 'chronolog:sqlite'
  export function applyRls(db: SqliteDb, policies: object): void
  export function ensureTableOwners(db: SqliteDb): void
  export function getOwnedTables(db: SqliteDb, owner: string): string[]
  export function recordTableOwners(db: SqliteDb, createdTables: readonly string[], droppedTables: readonly string[], owner: string): void
  export function stampRowOp(db: SqliteDb, tables: string | readonly string[], options?: { readonly updatedAt?: boolean }): void
  export function ensureConflictsTable(db: SqliteDb): void
  export function recordConflict(db: SqliteDb, tx: object, failure?: { readonly code?: string; readonly detail?: unknown }): void
  export function ensureAuditTable(db: SqliteDb): void
  export function enableAuditLog(db: SqliteDb, tables: string | readonly string[]): void
  export function queryAuditHistory(db: SqliteDb, options?: { readonly limit?: number; readonly table?: string; readonly [filter: string]: unknown }): unknown
  export function sealRecipientsPolicy(column: string, allowedSubquerySql: string, options?: { readonly allowNull?: boolean }): string
  export function groupBoxPolicy(column: string, groupIdColumn: string, groupsTopic?: string, options?: { readonly allowNull?: boolean }): string
}

declare module 'chronolog/sql' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const sqlDatabaseComponent: BuiltReducer
  export const sqlDatabase: BuiltReducer
  export default sqlDatabase
}

declare module 'chronolog/sqlite-helpers' {
  import type { SqliteDb, SqliteQueryResult } from 'chronolog:sqlite'
  import type { BuiltReducer, InputSchema, ReducerContext, ReducerTx } from 'chronolog/reducer'
  export interface SqlCommandSpec {
    readonly description?: string
    readonly input?: InputSchema
    readonly adminOnly?: boolean
    run(db: SqliteDb, args: Record<string, unknown>, tx: ReducerTx, ctx: ReducerContext): unknown
  }
  export interface SqlQuerySpec {
    readonly description?: string
    readonly input?: InputSchema
    run(db: SqliteDb, args: Record<string, unknown>, ctx: ReducerContext): unknown
  }
  export function rowsToObjects<T extends Record<string, unknown> = Record<string, unknown>>(res: SqliteQueryResult): T[]
  export function withDb<T>(dbRoot: string | null | undefined, fn: (db: SqliteDb) => T): T
  export function withDb<T>(dbRoot: string | null | undefined, fn: (db: SqliteDb) => T, options: { readonly commit: true }): { readonly value: T; readonly dbRoot: string }
  export function defineSqlComponent(spec: {
    readonly setup?: (db: SqliteDb) => void
    readonly policies?: Readonly<Record<string, { readonly insert?: string; readonly update?: string; readonly delete?: string }>>
    readonly allowPublicWrite?: boolean
    readonly commands?: Readonly<Record<string, SqlCommandSpec | ((db: SqliteDb, args: Record<string, unknown>, tx: ReducerTx, ctx: ReducerContext) => unknown)>>
    readonly queries?: Readonly<Record<string, SqlQuerySpec | ((db: SqliteDb, args: Record<string, unknown>, ctx: ReducerContext) => unknown)>>
  }): BuiltReducer
  export function defineSqlReducer(spec: Parameters<typeof defineSqlComponent>[0]): BuiltReducer
}

declare module 'chronolog/crdt' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const lwwMapComponent: BuiltReducer
  export const orSetComponent: BuiltReducer
  export const pnCounterComponent: BuiltReducer
  export const orderedListComponent: BuiltReducer
  export const lwwMap: BuiltReducer
  export const orSet: BuiltReducer
  export const pnCounter: BuiltReducer
  export const orderedList: BuiltReducer
}

declare module 'chronolog/text' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const collaborativeTextComponent: BuiltReducer
  export const collaborativeText: BuiltReducer
}

declare module 'chronolog/accounts' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const doubleEntryAccountsComponent: BuiltReducer
  export const doubleEntryAccounts: BuiltReducer
}

declare module 'chronolog/workflow' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const stateMachineComponent: BuiltReducer
  export const stateMachine: BuiltReducer
}

declare module 'chronolog/source' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const sourceRepo: BuiltReducer
}

declare module 'chronolog/observations' {
  import type { BuiltReducer } from 'chronolog/reducer'
  const observationsModule: BuiltReducer
  export default observationsModule
}

declare module 'chronolog/exports' {
  import type { BuiltReducer } from 'chronolog/reducer'
  const exportsModule: BuiltReducer
  export default exportsModule
}

declare module 'chronolog/builders' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const attestedBuilders: BuiltReducer
}

declare module 'chronolog/registry' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const packageRegistryComponent: BuiltReducer
  export const packageRegistry: BuiltReducer
}

declare module 'chronolog/release-channel' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const releaseChannel: BuiltReducer
  export default releaseChannel
}

declare module 'chronolog/private-track' {
  import type { BuiltReducer } from 'chronolog/reducer'
  const privateTrack: BuiltReducer
  export default privateTrack
}

declare module 'chronolog/upgrade-planner' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export function planUpgrade(input: Record<string, unknown>): Record<string, unknown>
  export const upgradePlanner: BuiltReducer
  export default upgradePlanner
}

declare module 'chronolog/quotas' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export function consumeTokenBucket(buckets: unknown, actor: string, nowMs: number, options?: { readonly capacity?: number; readonly refillPerSec?: number; readonly cost?: number; readonly maxBuckets?: number }): ReturnType<typeof JSON.parse>
  export function enforcePublicQuota(buckets: unknown, tx: unknown, ctx: unknown, config?: Record<string, unknown> & { readonly moderator?: string | null }): unknown
  export function moderateItem(hidden: unknown, itemId: string, hide: boolean, tx: unknown, ctx: unknown, reason?: string, options?: { readonly moderator?: string | null }): unknown
  export const tokenBucketQuotas: BuiltReducer
  export default tokenBucketQuotas
}

declare module 'chronolog/effects' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const effects: BuiltReducer
  export default effects
}

declare module 'chronolog/vfs' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const vfsComponent: BuiltReducer
  export default vfsComponent
}

declare module 'chronolog/proc' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const procComponent: BuiltReducer
  export default procComponent
}

declare module 'chronolog/proc-tree' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const PROC_TREE_FORMAT: string
  export const PROC_SPEC_FORMAT: string
  /** `chronolog-http-response/v2`: the owner's recorded decision and response for an HTTP wait. */
  export const HTTP_RECEIPT_FORMAT: string
  /** The lower-cased `https://host[:port]` prefix of a request URL, or null. */
  export function httpRequestOrigin(url: unknown): string | null
  export const procTreeComponent: BuiltReducer
  /**
   * The topics that take what processes wrote in this part, the drive among them: the `applies` of a
   * program that runs processes with `procTreeComponent`.
   */
  export function appliesOf(state: unknown, tx: unknown): string[]
  export default procTreeComponent
}
