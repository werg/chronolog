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
  export function hmacSha256(keyHex: string, message: string): string
  export function verifyMLDSA65(pubKeyHex: string, message: string, sigHex: string): boolean
  export function verifyP256(pubKeyHex: string, message: string, sigHex: string, format?: 'der' | 'compact'): boolean
  export function canonicalJson(value: unknown, limits?: { readonly maxDepth?: number; readonly maxBytes?: number }): string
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
  export function get(hash: string): { readonly bytes: readonly number[]; readonly links: readonly string[] } | null
}

declare module 'chronolog:blob' {
  /** Logical bytes of a raw CAS leaf or canonical blob-DAG root; null for other linked nodes. */
  export function size(ref: string): number | null
}

declare module 'chronolog:wasm' {
  export function invoke(wasmHashOrRef: string, exportName: string, args?: readonly unknown[]): unknown
  export function invokeJson(wasmHashOrRef: string, exportName: string, input?: unknown): unknown
}

declare module 'chronolog:sqlite' {
  export interface SqliteExecOptions {
    readonly mode?: 'admin' | 'user' | 'readonly'
  }
  export interface SqliteExecResult {
    readonly changes: number
    readonly lastInsertRowid?: number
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
  export function createEmpty(options?: ProllyCreateOptions): string
  export function get(root: string, key: string): string | null
  export function set(root: string, key: string, value: string): string
  export function del(root: string, key: string): string
  export function mutate(root: string, ops: readonly ProllyStringMutation[]): string
  export function range(root: string, options?: ProllyRangeQueryOptions): readonly ProllyStringEntry[]
  export function count(root: string): number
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
     * `chronolog_tx.fact_id` answers it. Absent on `TopicKernel`, which names writes by operation
     * id: there `chronolog_tx.fact_id` is the operation id (`opId`).
     */
    readonly factId?: string
    readonly author: string
    readonly authorTimestampMs: number
    readonly operationId: string
    readonly payload: TPayload
    readonly logId?: string
    readonly visibility?: 'public' | 'encrypted'
    readonly updateIndex?: number
  }
  export interface ReducerContext<TConfig = unknown> {
    readonly logId: string | null
    readonly config: TConfig
    readonly views: unknown
    topic<T = unknown>(name: string): T | undefined
    query<T = unknown>(topic: string, input?: unknown): T
    can(capability: string, actor?: string): boolean
    reject(code: string, detail?: string): never
    mount(name: string): unknown
    mountQuery<T = unknown>(name: string, topic: string, input?: unknown): T
    /** A page log keeps no outcome per fact: there it throws `op_outcome:unavailable`. */
    opOutcome(opId: string): 'accepted' | 'rejected' | null
    /** Inside a write, as before it. Page log: a fact id (compare with `tx.factId`). */
    topicLastOpId(topic: string): string | null
    authorLastOpId(author: string): string | null
    authorLastOpTime(author: string): number | null
    effectId(slot: string, generation?: number): string
    /** A view this device registered locally. Ephemeral topics only: a durable reduce that calls it is rejected. */
    importLocalView<T = unknown>(domain: string, viewName: string, key: string): T | undefined
    observe(key: string): unknown
    keyExposures(): unknown
  }
  export type ReducerOutcome<TState = unknown> =
    | { readonly ok: true; readonly state: TState; readonly events?: readonly ReducerEvent[] }
    | { readonly ok: false; readonly code: string; readonly detail?: string }
  export interface CommandSpec<TState = unknown, TArgs = Record<string, unknown>> {
    readonly description?: string
    readonly input?: InputSchema
    readonly requiredCapability?: string
    readonly requiredScope?: string
    readonly pre?: unknown
    readonly post?: unknown
    run(state: TState, args: TArgs, tx: ReducerTx, ctx: ReducerContext): TState | ReducerOutcome<TState> | { readonly state: TState; readonly events?: readonly ReducerEvent[] }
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
    describe(): { readonly commands: readonly { readonly name: string; readonly description?: string; readonly input?: InputSchema }[]; readonly queries: readonly { readonly name: string; readonly description?: string; readonly input?: InputSchema }[] }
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

declare module 'chronolog/admission' {
  import type { BuiltReducer, ReducerContext, ReducerTx } from 'chronolog/reducer'
  export interface StandardAdmissionModule extends BuiltReducer {
    authorize(state: unknown, tx: ReducerTx, ctx: ReducerContext): { readonly ok: boolean; readonly code?: string; readonly detail?: string }
    authorizeLogTarget?(state: unknown, tx: ReducerTx, ctx: ReducerContext): { readonly ok: boolean; readonly code?: string; readonly detail?: string }
    verify?(before: Readonly<Record<string, unknown>>, after: Readonly<Record<string, unknown>>, tx: ReducerTx, ctx: ReducerContext): { readonly ok: boolean; readonly code?: string; readonly detail?: string }
    admit?(state: unknown, input: Record<string, unknown>, ctx: ReducerContext): unknown
  }
  export function authorizeLogTarget(state: unknown, tx: ReducerTx, ctx: ReducerContext): { readonly ok: boolean; readonly code?: string; readonly detail?: string }
  export function parseCapability(capability: string): { readonly kind: 'role' | 'scope'; readonly value: string } | null
  export function defineAdmission(options?: Record<string, unknown>): StandardAdmissionModule
  export const attestedAdmission: StandardAdmissionModule
  export const openAdmission: StandardAdmissionModule
  export const multisigAdmission: StandardAdmissionModule
  export const createAdmission: typeof defineAdmission
  export const adminOnlyReducers: BuiltReducer
  export const privateReducers: BuiltReducer
  export default attestedAdmission
}

declare module 'chronolog/forks' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const registeredForksComponent: BuiltReducer
  export const registeredForks: BuiltReducer
  export default registeredForks
}

declare module 'chronolog/groups' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const DEFAULT_GROUP: 'default'
  export function isPublicGroupId(id: unknown): boolean
  export function isPrivateGroupId(id: unknown): boolean
  export function normalizePolicy(policy: unknown): Record<string, unknown>
  export function normalizeDistribution(dist: unknown): 'flat' | 'tree'
  export function emptyGroup(options?: Record<string, unknown>): Record<string, unknown>
  export function groupView(group: unknown): Record<string, unknown>
  export function rotateGroup(group: unknown, input: Record<string, unknown>, tx: unknown, ctx: unknown): unknown
  export function grantGroup(group: unknown, input: Record<string, unknown>, tx: unknown, ctx: unknown): unknown
  export function epochHolders(group: unknown, epoch?: number): readonly string[]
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
  export function normalizeSuite(suite: unknown): string | null
  export function suiteAtLeast(actual: string, minimum: string): boolean
  export function validateBox(box: unknown, minSuite?: string): { readonly ok: boolean; readonly code?: string }
  export function recipientHoldsSuiteKey(recipient: unknown, suite: string): boolean
  export function validateBoxesMap(boxes: unknown, options?: Record<string, unknown>): { readonly ok: boolean; readonly code?: string }
  export function parseHexJson(hex: string): unknown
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

declare module 'chronolog/seals' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const monotonicSeals: BuiltReducer
  export const privateSeals: BuiltReducer
  export default monotonicSeals
}

declare module 'chronolog/rls' {
  import type { SqliteDb } from 'chronolog:sqlite'
  export function applyRls(db: SqliteDb, policies: Readonly<Record<string, unknown>>): void
  export function ensureTableOwners(db: SqliteDb): void
  export function getOwnedTables(db: SqliteDb): readonly string[]
  export function recordTableOwners(db: SqliteDb, tables: readonly string[], owner: string): void
  export function stampRowOp(db: SqliteDb, table: string, opId: string): void
  export function ensureConflictsTable(db: SqliteDb): void
  export function recordConflict(db: SqliteDb, entry: Record<string, unknown>): void
  export function ensureAuditTable(db: SqliteDb): void
  export function enableAuditLog(db: SqliteDb, table: string): void
  export function queryAuditHistory(db: SqliteDb, table: string, options?: Record<string, unknown>): unknown
  export function sealRecipientsPolicy(options?: Record<string, unknown>): Record<string, unknown>
  export function groupBoxPolicy(options?: Record<string, unknown>): Record<string, unknown>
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

declare module 'chronolog/ledger' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const doubleEntryLedgerComponent: BuiltReducer
  export const doubleEntryLedger: BuiltReducer
}

declare module 'chronolog/workflow' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const stateMachineComponent: BuiltReducer
  export const stateMachine: BuiltReducer
}

declare module 'chronolog/fs' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const virtualFsComponent: BuiltReducer
  export const virtualFs: BuiltReducer
}

declare module 'chronolog/source' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const sourceRepo: BuiltReducer
}

declare module 'chronolog/mounts' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const verifiedMounts: BuiltReducer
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
  export const attestedReducers: BuiltReducer
}

declare module 'chronolog/registry' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const packageRegistryComponent: BuiltReducer
  export const packageRegistry: BuiltReducer
}

declare module 'chronolog/guards' {
  import type { BuiltReducer, ReducerContext, ReducerTx } from 'chronolog/reducer'
  export function requireAuthorChain(tx: ReducerTx, ctx: ReducerContext, expectedLastOpId: string | null): void
  export function requireOpsAccepted(ctx: ReducerContext, opIds: readonly string[]): void
  export function requireTopicVersion(ctx: ReducerContext, topic: string, expectedLastOpId: string | null): void
  export function checkPostInvariant(condition: boolean, code?: string, detail?: string): void
  export function guardReducer(reducer: BuiltReducer, options?: Record<string, unknown>): BuiltReducer
  export function sqlBasedOnRow(table: string, where: Record<string, unknown>, lastOpId: string | null, code?: string): Record<string, unknown>
  export function sqlRowMatches(table: string, where: Record<string, unknown>, expect: Record<string, unknown>, code?: string): Record<string, unknown>
  export function sqlRequireAuthorLastOp(expectedOpId: string | null, code?: string): Record<string, unknown>
  export function sqlPostInvariant(sql: string, params?: readonly unknown[], code?: string): Record<string, unknown>
  const guardsDefault: {
    readonly requireAuthorChain: typeof requireAuthorChain
    readonly requireOpsAccepted: typeof requireOpsAccepted
    readonly requireTopicVersion: typeof requireTopicVersion
    readonly checkPostInvariant: typeof checkPostInvariant
    readonly guardReducer: typeof guardReducer
    readonly sqlBasedOnRow: typeof sqlBasedOnRow
    readonly sqlRowMatches: typeof sqlRowMatches
    readonly sqlRequireAuthorLastOp: typeof sqlRequireAuthorLastOp
    readonly sqlPostInvariant: typeof sqlPostInvariant
  }
  export default guardsDefault
}

declare module 'chronolog/quotas' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export function consumeTokenBucket(bucket: Record<string, unknown>, nowMs: number, cost?: number, config?: Record<string, unknown>): { readonly ok: boolean; readonly bucket: Record<string, unknown>; readonly code?: string }
  export function enforcePublicQuota(buckets: unknown, tx: unknown, ctx: unknown, config?: Record<string, unknown> & { readonly moderator?: string | null }): unknown
  export function moderateItem(hidden: unknown, itemId: string, hide: boolean, tx: unknown, ctx: unknown, reason?: string, options?: { readonly moderator?: string | null }): unknown
  export const tokenBucketQuotas: BuiltReducer
  export default tokenBucketQuotas
}

declare module 'chronolog/queue' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const jobQueue: BuiltReducer
  export default jobQueue
}

declare module 'chronolog/votes' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const weightedVotes: BuiltReducer
  export default weightedVotes
}

declare module 'chronolog/audit' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const auditLog: BuiltReducer
  export default auditLog
}

declare module 'chronolog/authority' {
  import type { BuiltReducer } from 'chronolog/reducer'
  import type { StandardAdmissionModule } from 'chronolog/admission'
  export const authorityComponent: BuiltReducer
  export const authority: BuiltReducer
  export function withAuthorityAdmission(base: StandardAdmissionModule, options?: Record<string, unknown>): StandardAdmissionModule
  export const admission: StandardAdmissionModule
  export default authority
}

declare module 'chronolog/interpretation' {
  export const chronological: { readonly orderKey: (fact: unknown, ctx: unknown) => readonly unknown[] | null }
  export const settlementOrder: { readonly orderBatch: (facts: readonly unknown[], ctx: unknown) => readonly string[] }
  export const authorityChronological: { readonly orderKey: (fact: unknown, ctx: unknown) => readonly unknown[] | null }
  export const proposalOrder: { readonly derive: (input: unknown, ctx: unknown) => { readonly order: readonly string[]; readonly context?: unknown } }
  export default chronological
}

declare module 'chronolog/outbox' {
  import type { BuiltReducer } from 'chronolog/reducer'
  import type { StandardAdmissionModule } from 'chronolog/admission'
  export const sender: BuiltReducer
  export function withOutboxAdmission(base: StandardAdmissionModule, options?: Record<string, unknown>): StandardAdmissionModule
  export const admission: StandardAdmissionModule
  export function verifyMessage(message: unknown, ctx: unknown): { readonly ok: boolean; readonly code?: string }
  export const inboxComponent: BuiltReducer
  export const inbox: BuiltReducer
  export default sender
}

declare module 'chronolog/effects' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const effects: BuiltReducer
  export default effects
}

declare module 'chronolog/sequence-records' {
  import type { BuiltReducer } from 'chronolog/reducer'
  export const governance: BuiltReducer
  export const records: BuiltReducer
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
  export default procTreeComponent
}
