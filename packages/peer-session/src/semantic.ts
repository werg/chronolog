/**
 * Zero-AI outer-edge semantic integration primitives for connecting Chronolog with NatLang
 * while preserving 100% deterministic reducers and Tier-1 zero-native-code portability
 * (Node, browsers, Cloudflare Workers).
 *
 * Three composable primitives live here:
 * - Verifiable Semantic Receipts (`SEMANTIC_RECEIPTS_SCHEMA`, `initSemanticReceiptsSchema`,
 *   `recordSemanticReceipt`, `querySemanticReceipts`, `readSemanticReceiptTrace`) backed by
 *   `chronolog/sql` with CAS-pinned trace blobs (auto-encrypted on private domains, GC-retained).
 * - Chronolog-Backed Call Store & Experience KB (`NATLANG_STORE_SCHEMA`, `initNatlangStoreSchema`,
 *   `recordNatlangCall`, `queryNatlangCalls`, `recordNatlangExample`, `queryNatlangExamples`,
 *   `addExperienceLesson`, `updateExperienceLessonStatus`, `retrieveExperienceLessons`) backed by
 *   `chronolog/sql` with FTS5 full-text search and optional `vec0` vector search.
 * - Client-Side Branch-Level Semantic Merge (`semanticMergeSqlBranch`, `semanticMergeBranches`)
 *   running caller-supplied async merge callbacks outside reducers, simulating with `app.simulate`,
 *   and submitting with optimistic `expects` and `based_on_row` / `row_matches` guards.
 */
import { setOwn, utf8 } from '@chronolog/canonical'
import type { EntryExpectation } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { isPrivateContentReference, isPublicBlobReference, type BlobReference } from './content-bytes.js'
import type { LogContentGetOptions } from './log-application-content.js'
import type { LogReadView } from './log-application-view-types.js'
import type { LogOperation, LogTopicUpdate, LogTrial } from './log-application-write-types.js'
import type { LogApplicationSession } from './log-application.js'
import type { LogBranchOutcome } from './log-branch.js'
import { sqlExecUpdate, type LogSqlBranch, type LogSqlMergeGuard, type SqlStatement } from './log-sql-branch.js'
import type { SqlBranchDiff, TableRowDiff } from './sql-diff.js'

const SQL_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/u
const CAS_REF_PREFIX = 'cas:sha256-'
const SHA256_HEX = /^[0-9a-f]{64}$/u

function quoteIdent(name: string): string {
  if (!SQL_IDENTIFIER.test(name)) {
    throw new Error(`SQL_INVALID_IDENTIFIER:${name}`)
  }
  return `"${name}"`
}

interface SqlQueryRowsResult {
  readonly columns: readonly string[]
  readonly rows: readonly (readonly JsonValue[])[]
}

async function querySql(
  target: Pick<LogApplicationSession | LogReadView, 'query'>,
  topic: string,
  sql: string,
  params: readonly JsonValue[] = [],
): Promise<SqlQueryRowsResult> {
  return target.query<SqlQueryRowsResult>(topic, {
    query: 'sql',
    arguments: { sql, params },
  })
}

function sqlMigrateUpdate(
  topic: string,
  statements: readonly string[],
  content?: Readonly<Record<string, readonly string[]>>,
): LogTopicUpdate {
  return {
    topic,
    command: 'migrate',
    input: {
      command: 'migrate',
      arguments: {
        statements,
        ...(content !== undefined ? { content } : {}),
      },
    },
  }
}

function tryParseBlobReferenceJson(value: string): BlobReference | null {
  if (!value.startsWith('{') || !value.includes('"profile"')) return null
  try {
    const parsed: unknown = JSON.parse(value)
    if (isPrivateContentReference(parsed) || isPublicBlobReference(parsed)) {
      return parsed
    }
    return null
  } catch {
    return null
  }
}

interface StagedTrace {
  readonly traceCasRef: string | null
  readonly declaredContent: readonly string[]
}

function encodeBlobReferenceForSql(ref: BlobReference): StagedTrace {
  if (isPrivateContentReference(ref)) {
    return { traceCasRef: JSON.stringify(ref), declaredContent: [ref.id] }
  }
  return { traceCasRef: `${CAS_REF_PREFIX}${ref.hash}`, declaredContent: [] }
}

async function stageTracePayload(
  app: LogApplicationSession,
  topic: string,
  trace: Uint8Array | JsonValue | undefined,
  traceMediaType: string | undefined,
  traceCasRef: string | BlobReference | null | undefined,
): Promise<StagedTrace> {
  if (trace !== undefined) {
    const isBytes = trace instanceof Uint8Array
    const bytes = isBytes ? trace : utf8(JSON.stringify(trace))
    const mediaType = traceMediaType ?? (isBytes ? 'application/octet-stream' : 'application/json')
    const ref = await app.content.put(bytes, { topic, mediaType })
    return encodeBlobReferenceForSql(ref)
  }
  if (traceCasRef === undefined || traceCasRef === null) {
    return { traceCasRef: null, declaredContent: [] }
  }
  if (typeof traceCasRef === 'string') {
    const parsed = tryParseBlobReferenceJson(traceCasRef)
    if (parsed !== null && isPrivateContentReference(parsed)) {
      return { traceCasRef, declaredContent: [parsed.id] }
    }
    if (parsed !== null && isPublicBlobReference(parsed)) {
      return { traceCasRef, declaredContent: [parsed.hash] }
    }
    return { traceCasRef, declaredContent: [] }
  }
  return encodeBlobReferenceForSql(traceCasRef)
}

function serializeJsonField(value: JsonValue | undefined, preSerialized: string | undefined): string {
  if (preSerialized !== undefined) return preSerialized
  return JSON.stringify(value === undefined ? null : value)
}

function serializeNullableJsonField(
  value: JsonValue | null | undefined,
  preSerialized: string | null | undefined,
): string | null {
  if (preSerialized !== undefined) return preSerialized
  if (value === undefined || value === null) return null
  return JSON.stringify(value)
}

function asString(value: JsonValue | undefined): string {
  if (typeof value === 'string') return value
  if (value === null || value === undefined) return ''
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return JSON.stringify(value)
}

function asNullableString(value: JsonValue | undefined): string | null {
  if (value === null || value === undefined) return null
  return asString(value)
}

function asNumber(value: JsonValue | undefined): number {
  return typeof value === 'number' ? value : Number(value ?? 0)
}

function asNullableNumber(value: JsonValue | undefined): number | null {
  if (value === null || value === undefined) return null
  const num = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(num) ? num : null
}

function asBool(value: JsonValue | undefined): boolean {
  return value === 1 || value === true || value === '1'
}

function parseTagsJson(raw: JsonValue | undefined): readonly string[] {
  if (typeof raw !== 'string' || raw.length === 0) return []
  try {
    const parsed: unknown = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === 'string') : []
  } catch {
    return []
  }
}

function encodeVectorJson(embedding: readonly number[]): string {
  if (embedding.length === 0 || !embedding.every(v => typeof v === 'number' && Number.isFinite(v))) {
    throw new Error('SEMANTIC_VECTOR_INVALID')
  }
  return JSON.stringify(embedding)
}

function normalizeLimit(limit: number | undefined, fallback: number, max = 500): number {
  if (limit === undefined) return fallback
  if (!Number.isSafeInteger(limit) || limit < 1) throw new Error('SEMANTIC_LIMIT_INVALID')
  return Math.min(limit, max)
}

function normalizeOffset(offset: number | undefined): number {
  if (offset === undefined) return 0
  if (!Number.isSafeInteger(offset) || offset < 0) throw new Error('SEMANTIC_OFFSET_INVALID')
  return offset
}

function buildSubmitOptions(options: {
  readonly expects?: readonly EntryExpectation[]
  readonly operationId?: string
  readonly content?: readonly string[]
}): {
  readonly expects?: readonly EntryExpectation[]
  readonly operationId?: string
  readonly content?: readonly string[]
} {
  return {
    ...(options.expects !== undefined && options.expects.length > 0 ? { expects: options.expects } : {}),
    ...(options.operationId !== undefined ? { operationId: options.operationId } : {}),
    ...(options.content !== undefined && options.content.length > 0 ? { content: options.content } : {}),
  }
}

// =============================================================================
// A. Verifiable Semantic Receipts
// =============================================================================

/** Schema descriptor for a `chronolog/sql` semantic table bundle. */
export interface SemanticSqlSchema {
  readonly tables: readonly string[]
  readonly statements: readonly string[]
  readonly ftsStatements: readonly string[]
  readonly contentColumns: Readonly<Record<string, readonly string[]>>
}

/** One verifiable semantic execution receipt stored in `semantic_receipts`. */
export interface SemanticReceipt {
  readonly receiptId: string
  /** SHA-256 hex digest of the `.nl` source program. */
  readonly programHash: string
  /** Optional SHA-256 hex digest of the skill/prompt bundle. */
  readonly skillHash: string | null
  /** Snapshot revision or state digest read when producing the semantic result. */
  readonly snapshotRevision: string
  readonly modelId: string
  readonly functionName: string
  readonly scored: boolean
  readonly confidence: number | null
  readonly inputsJson: string
  readonly outputJson: string
  /** Pinned CAS reference (`cas:sha256-...` or JSON `BlobReference`), GC-retained by `chronolog/sql`. */
  readonly traceCasRef: string | null
  readonly humanEdited: boolean
  /** Final human-reviewed JSON value when edited (null otherwise). */
  readonly committedJson: string | null
  readonly createdAtMs: number
}

export interface InitSemanticReceiptsOptions {
  /** Create `semantic_receipts_fts` virtual table and synchronization triggers (default `true`). */
  readonly fts?: boolean
  readonly expects?: readonly EntryExpectation[]
  readonly operationId?: string
}

export interface RecordSemanticReceiptInput {
  readonly receiptId: string
  readonly programHash: string
  readonly skillHash?: string | null
  readonly snapshotRevision: string
  readonly modelId: string
  readonly functionName: string
  readonly scored?: boolean
  readonly confidence?: number | null
  /** Input payload serialized to `inputs_json` (or pass pre-serialized `inputsJson`). */
  readonly inputs?: JsonValue
  readonly inputsJson?: string
  /** Output payload serialized to `output_json` (or pass pre-serialized `outputJson`). */
  readonly output?: JsonValue
  readonly outputJson?: string
  /** Large trace payload staged via `app.content.put(..., { topic })` and pinned in `trace_cas_ref`. */
  readonly trace?: Uint8Array | JsonValue
  /** Media type for staged `trace` (defaults to `'application/json'` for JSON, `'application/octet-stream'` for bytes). */
  readonly traceMediaType?: string
  /** Pre-staged CAS reference (`cas:sha256-...` or `BlobReference`), ignored when `trace` is set. */
  readonly traceCasRef?: string | BlobReference | null
  readonly humanEdited?: boolean
  /** Final human-reviewed payload serialized to `committed_json` (or pass pre-serialized `committedJson`). */
  readonly committed?: JsonValue | null
  readonly committedJson?: string | null
  readonly createdAtMs?: number
}

export interface RecordSemanticReceiptOptions {
  readonly expects?: readonly EntryExpectation[]
  readonly operationId?: string
}

export interface RecordSemanticReceiptResult {
  readonly operation: LogOperation
  readonly receipt: SemanticReceipt
}

export interface SemanticReceiptQuery {
  readonly receiptId?: string
  readonly programHash?: string
  readonly skillHash?: string
  readonly snapshotRevision?: string
  readonly modelId?: string
  readonly functionName?: string
  readonly scored?: boolean
  readonly humanEdited?: boolean
  readonly minConfidence?: number
  readonly sinceMs?: number
  readonly untilMs?: number
  /** Full-text FTS5 query against `semantic_receipts_fts`. */
  readonly search?: string
  readonly limit?: number
  readonly offset?: number
}

/**
 * Deterministic `chronolog/sql` schema for verifiable semantic receipts (`semantic_receipts` +
 * optional `semantic_receipts_fts`). Registers `trace_cas_ref` as a `chronolog/sql` `content`
 * column so GC retains trace blobs and private domains encrypt them automatically.
 */
export const SEMANTIC_RECEIPTS_SCHEMA: SemanticSqlSchema = {
  tables: ['semantic_receipts'],
  statements: [
    `CREATE TABLE IF NOT EXISTS semantic_receipts (
      receipt_id TEXT PRIMARY KEY,
      program_hash TEXT NOT NULL,
      skill_hash TEXT,
      snapshot_revision TEXT NOT NULL,
      model_id TEXT NOT NULL,
      function_name TEXT NOT NULL,
      scored INTEGER NOT NULL DEFAULT 0 CHECK (scored IN (0, 1)),
      confidence REAL,
      inputs_json TEXT NOT NULL,
      output_json TEXT NOT NULL,
      trace_cas_ref TEXT,
      human_edited INTEGER NOT NULL DEFAULT 0 CHECK (human_edited IN (0, 1)),
      committed_json TEXT,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_semantic_receipts_fn ON semantic_receipts (function_name, created_at_ms DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_semantic_receipts_program ON semantic_receipts (program_hash, created_at_ms DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_semantic_receipts_snapshot ON semantic_receipts (snapshot_revision)`,
  ],
  ftsStatements: [
    `CREATE VIRTUAL TABLE IF NOT EXISTS semantic_receipts_fts USING fts5(
      receipt_id,
      function_name,
      model_id,
      inputs_json,
      output_json,
      committed_json
    )`,
    `CREATE TRIGGER IF NOT EXISTS trg_semantic_receipts_fts_ins AFTER INSERT ON semantic_receipts BEGIN
      INSERT INTO semantic_receipts_fts (rowid, receipt_id, function_name, model_id, inputs_json, output_json, committed_json)
      VALUES (NEW.rowid, NEW.receipt_id, NEW.function_name, NEW.model_id, NEW.inputs_json, NEW.output_json, COALESCE(NEW.committed_json, ''));
    END`,
    `CREATE TRIGGER IF NOT EXISTS trg_semantic_receipts_fts_del AFTER DELETE ON semantic_receipts BEGIN
      DELETE FROM semantic_receipts_fts WHERE rowid = OLD.rowid;
    END`,
    `CREATE TRIGGER IF NOT EXISTS trg_semantic_receipts_fts_upd AFTER UPDATE ON semantic_receipts BEGIN
      DELETE FROM semantic_receipts_fts WHERE rowid = OLD.rowid;
      INSERT INTO semantic_receipts_fts (rowid, receipt_id, function_name, model_id, inputs_json, output_json, committed_json)
      VALUES (NEW.rowid, NEW.receipt_id, NEW.function_name, NEW.model_id, NEW.inputs_json, NEW.output_json, COALESCE(NEW.committed_json, ''));
    END`,
  ],
  contentColumns: {
    semantic_receipts: ['trace_cas_ref'],
  },
}

/** Initialize the `semantic_receipts` schema (and optional FTS5 index) on a `chronolog/sql` topic. */
export async function initSemanticReceiptsSchema(
  app: LogApplicationSession,
  topic: string,
  options: InitSemanticReceiptsOptions = {},
): Promise<LogOperation> {
  const statements = options.fts === false
    ? [...SEMANTIC_RECEIPTS_SCHEMA.statements]
    : [...SEMANTIC_RECEIPTS_SCHEMA.statements, ...SEMANTIC_RECEIPTS_SCHEMA.ftsStatements]
  return app.submit({
    updates: [sqlMigrateUpdate(topic, statements, SEMANTIC_RECEIPTS_SCHEMA.contentColumns)],
    ...buildSubmitOptions(options),
  })
}

/**
 * Record a verifiable semantic receipt on a `chronolog/sql` topic.
 * When `input.trace` is provided, stages it via `app.content.put(..., { topic })` and pins the
 * resulting reference in `trace_cas_ref`.
 */
export async function recordSemanticReceipt(
  app: LogApplicationSession,
  topic: string,
  input: RecordSemanticReceiptInput,
  options: RecordSemanticReceiptOptions = {},
): Promise<RecordSemanticReceiptResult> {
  const staged = await stageTracePayload(app, topic, input.trace, input.traceMediaType, input.traceCasRef)
  const createdAtMs = input.createdAtMs ?? Date.now()
  const scored = Boolean(input.scored)
  const humanEdited = Boolean(input.humanEdited)
  const inputsJson = serializeJsonField(input.inputs, input.inputsJson)
  const outputJson = serializeJsonField(input.output, input.outputJson)
  const committedJson = serializeNullableJsonField(input.committed, input.committedJson)
  const receipt: SemanticReceipt = {
    receiptId: input.receiptId,
    programHash: input.programHash,
    skillHash: input.skillHash ?? null,
    snapshotRevision: input.snapshotRevision,
    modelId: input.modelId,
    functionName: input.functionName,
    scored,
    confidence: input.confidence ?? null,
    inputsJson,
    outputJson,
    traceCasRef: staged.traceCasRef,
    humanEdited,
    committedJson,
    createdAtMs,
  }
  const statement: SqlStatement = {
    sql: `INSERT OR REPLACE INTO semantic_receipts (
      receipt_id, program_hash, skill_hash, snapshot_revision, model_id, function_name,
      scored, confidence, inputs_json, output_json, trace_cas_ref, human_edited, committed_json, created_at_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    params: [
      receipt.receiptId,
      receipt.programHash,
      receipt.skillHash,
      receipt.snapshotRevision,
      receipt.modelId,
      receipt.functionName,
      receipt.scored ? 1 : 0,
      receipt.confidence,
      receipt.inputsJson,
      receipt.outputJson,
      receipt.traceCasRef,
      receipt.humanEdited ? 1 : 0,
      receipt.committedJson,
      receipt.createdAtMs,
    ],
  }
  const operation = await app.submit({
    updates: [sqlExecUpdate(topic, [statement])],
    ...buildSubmitOptions({
      ...(options.expects !== undefined ? { expects: options.expects } : {}),
      ...(options.operationId !== undefined ? { operationId: options.operationId } : {}),
      ...(staged.declaredContent.length > 0 ? { content: staged.declaredContent } : {}),
    }),
  })
  return { operation, receipt }
}

function mapReceiptRow(row: readonly JsonValue[]): SemanticReceipt {
  return {
    receiptId: asString(row[0]),
    programHash: asString(row[1]),
    skillHash: asNullableString(row[2]),
    snapshotRevision: asString(row[3]),
    modelId: asString(row[4]),
    functionName: asString(row[5]),
    scored: asBool(row[6]),
    confidence: asNullableNumber(row[7]),
    inputsJson: asString(row[8]),
    outputJson: asString(row[9]),
    traceCasRef: asNullableString(row[10]),
    humanEdited: asBool(row[11]),
    committedJson: asNullableString(row[12]),
    createdAtMs: asNumber(row[13]),
  }
}

/** Query verifiable semantic receipts from a `chronolog/sql` topic, with optional FTS5 search. */
export async function querySemanticReceipts(
  app: Pick<LogApplicationSession | LogReadView, 'query'>,
  topic: string,
  filter: SemanticReceiptQuery = {},
): Promise<readonly SemanticReceipt[]> {
  const clauses: string[] = []
  const params: JsonValue[] = []
  const searchTerm = typeof filter.search === 'string' ? filter.search.trim() : ''
  const useFts = searchTerm.length > 0

  if (useFts) {
    clauses.push('semantic_receipts_fts MATCH ?')
    params.push(searchTerm)
  }
  if (filter.receiptId !== undefined) {
    clauses.push('r.receipt_id = ?')
    params.push(filter.receiptId)
  }
  if (filter.programHash !== undefined) {
    clauses.push('r.program_hash = ?')
    params.push(filter.programHash)
  }
  if (filter.skillHash !== undefined) {
    clauses.push('r.skill_hash = ?')
    params.push(filter.skillHash)
  }
  if (filter.snapshotRevision !== undefined) {
    clauses.push('r.snapshot_revision = ?')
    params.push(filter.snapshotRevision)
  }
  if (filter.modelId !== undefined) {
    clauses.push('r.model_id = ?')
    params.push(filter.modelId)
  }
  if (filter.functionName !== undefined) {
    clauses.push('r.function_name = ?')
    params.push(filter.functionName)
  }
  if (filter.scored !== undefined) {
    clauses.push('r.scored = ?')
    params.push(filter.scored ? 1 : 0)
  }
  if (filter.humanEdited !== undefined) {
    clauses.push('r.human_edited = ?')
    params.push(filter.humanEdited ? 1 : 0)
  }
  if (filter.minConfidence !== undefined) {
    clauses.push('r.confidence >= ?')
    params.push(filter.minConfidence)
  }
  if (filter.sinceMs !== undefined) {
    clauses.push('r.created_at_ms >= ?')
    params.push(filter.sinceMs)
  }
  if (filter.untilMs !== undefined) {
    clauses.push('r.created_at_ms <= ?')
    params.push(filter.untilMs)
  }

  const limit = normalizeLimit(filter.limit, 100)
  const offset = normalizeOffset(filter.offset)
  const from = useFts
    ? 'FROM semantic_receipts_fts JOIN semantic_receipts r ON r.rowid = semantic_receipts_fts.rowid'
    : 'FROM semantic_receipts r'
  const where = clauses.length > 0 ? ` WHERE ${clauses.join(' AND ')}` : ''
  const orderBy = useFts ? 'ORDER BY bm25(semantic_receipts_fts), r.created_at_ms DESC' : 'ORDER BY r.created_at_ms DESC, r.receipt_id ASC'
  const sql = `SELECT r.receipt_id, r.program_hash, r.skill_hash, r.snapshot_revision, r.model_id, r.function_name, r.scored, r.confidence, r.inputs_json, r.output_json, r.trace_cas_ref, r.human_edited, r.committed_json, r.created_at_ms ${from}${where} ${orderBy} LIMIT ? OFFSET ?`
  params.push(limit, offset)
  const result = await querySql(app, topic, sql, params)
  return result.rows.map(mapReceiptRow)
}

/**
 * Read a trace blob referenced by a `SemanticReceipt` or `traceCasRef` string via `app.content.get(...)`.
 * Handles both public `cas:sha256-...` references and private encrypted `authored-content-v1` JSON references.
 */
export async function readSemanticReceiptTrace(
  app: Pick<LogApplicationSession, 'content'>,
  receiptOrRef: Pick<SemanticReceipt, 'traceCasRef'> | string | null,
  options?: LogContentGetOptions,
): Promise<Uint8Array | null> {
  const raw = typeof receiptOrRef === 'string' || receiptOrRef === null ? receiptOrRef : receiptOrRef.traceCasRef
  if (raw === null || raw.length === 0) return null
  const parsed = tryParseBlobReferenceJson(raw)
  if (parsed !== null) {
    return app.content.get(parsed, options)
  }
  if (raw.startsWith(CAS_REF_PREFIX)) {
    const hash = raw.slice(CAS_REF_PREFIX.length)
    if (SHA256_HEX.test(hash)) return app.content.get(hash, options)
  }
  if (SHA256_HEX.test(raw)) {
    return app.content.get(raw, options)
  }
  throw new Error('SEMANTIC_TRACE_REF_INVALID')
}

// =============================================================================
// B. Chronolog-Backed Call Store & Experience KB Schema
// =============================================================================

export interface NatlangStoreSchema extends SemanticSqlSchema {
  /** Build `vec0` DDL statements for `examples_vec` and `experience_kb_vec` with the given embedding dimension. */
  readonly vecStatements: (dimensions: number) => readonly string[]
}

export interface NatlangCallRecord {
  readonly callId: string
  readonly siteKey: string
  readonly programHash: string
  readonly functionName: string
  readonly modelId: string
  readonly inputsJson: string
  readonly outputJson: string
  readonly traceCasRef: string | null
  readonly latencyMs: number | null
  readonly tokenCount: number | null
  readonly succeeded: boolean
  readonly errorText: string | null
  readonly createdAtMs: number
}

export interface RecordNatlangCallInput {
  readonly callId: string
  readonly siteKey: string
  readonly programHash: string
  readonly functionName: string
  readonly modelId: string
  readonly inputs?: JsonValue
  readonly inputsJson?: string
  readonly output?: JsonValue
  readonly outputJson?: string
  readonly trace?: Uint8Array | JsonValue
  readonly traceMediaType?: string
  readonly traceCasRef?: string | BlobReference | null
  readonly latencyMs?: number | null
  readonly tokenCount?: number | null
  readonly succeeded?: boolean
  readonly errorText?: string | null
  readonly createdAtMs?: number
}

export interface RecordNatlangCallOptions {
  readonly expects?: readonly EntryExpectation[]
  readonly operationId?: string
}

export interface RecordNatlangCallResult {
  readonly operation: LogOperation
  readonly call: NatlangCallRecord
}

export interface NatlangCallQuery {
  readonly callId?: string
  readonly siteKey?: string
  readonly programHash?: string
  readonly functionName?: string
  readonly modelId?: string
  readonly succeeded?: boolean
  readonly sinceMs?: number
  readonly untilMs?: number
  readonly search?: string
  readonly limit?: number
  readonly offset?: number
}

export type NatlangExampleStatus = 'active' | 'archived'

export interface NatlangExample {
  readonly exampleId: string
  readonly siteKey: string
  readonly programHash: string | null
  readonly functionName: string
  readonly inputsJson: string
  readonly expectedOutputJson: string
  readonly originalOutputJson: string | null
  readonly receiptId: string | null
  readonly tags: readonly string[]
  readonly notes: string | null
  readonly status: NatlangExampleStatus
  readonly createdAtMs: number
  readonly updatedAtMs: number
}

export interface NatlangExampleMatch extends NatlangExample {
  readonly distance?: number
  readonly rank?: number
}

export interface RecordNatlangExampleInput {
  readonly exampleId: string
  readonly siteKey: string
  readonly programHash?: string | null
  readonly functionName: string
  readonly inputs?: JsonValue
  readonly inputsJson?: string
  readonly expectedOutput?: JsonValue
  readonly expectedOutputJson?: string
  readonly originalOutput?: JsonValue | null
  readonly originalOutputJson?: string | null
  readonly receiptId?: string | null
  readonly tags?: readonly string[]
  readonly notes?: string | null
  readonly status?: NatlangExampleStatus
  /** Optional embedding vector written to `examples_vec` (requires `vectorDimensions` on schema init). */
  readonly embedding?: readonly number[]
  readonly createdAtMs?: number
  readonly updatedAtMs?: number
}

export interface RecordNatlangExampleOptions {
  readonly expects?: readonly EntryExpectation[]
  readonly operationId?: string
}

export interface RecordNatlangExampleResult {
  readonly operation: LogOperation
  readonly example: NatlangExample
}

export interface NatlangExampleQuery {
  readonly exampleId?: string
  readonly siteKey?: string
  readonly programHash?: string
  readonly functionName?: string
  readonly receiptId?: string
  /** Filter by example status (defaults to `'active'`; pass `'all'` to include archived). */
  readonly status?: NatlangExampleStatus | 'all'
  /** Full-text FTS5 query against `examples_fts`. */
  readonly search?: string
  /** Optional KNN vector search against `examples_vec`. */
  readonly embedding?: readonly number[]
  readonly limit?: number
  readonly offset?: number
}

export type ExperienceLessonStatus = 'active' | 'rolled_back'

export interface ExperienceLesson {
  readonly lessonId: string
  /** Hierarchical lesson scope, e.g. `'natlang:global'`, `'fn:classify'`, `'repo:chronolog'`. */
  readonly scope: string
  readonly title: string
  readonly lesson: string
  readonly tags: readonly string[]
  readonly sourceReceiptId: string | null
  readonly status: ExperienceLessonStatus
  readonly confidence: number | null
  readonly usageCount: number
  readonly createdAtMs: number
  readonly updatedAtMs: number
}

export interface ExperienceLessonMatch extends ExperienceLesson {
  readonly distance?: number
  readonly rank?: number
}

export interface AddExperienceLessonInput {
  readonly lessonId: string
  readonly scope: string
  readonly title: string
  readonly lesson: string
  readonly tags?: readonly string[]
  readonly sourceReceiptId?: string | null
  readonly status?: ExperienceLessonStatus
  readonly confidence?: number | null
  readonly usageCount?: number
  /** Optional embedding vector written to `experience_kb_vec` (requires `vectorDimensions` on schema init). */
  readonly embedding?: readonly number[]
  readonly createdAtMs?: number
  readonly updatedAtMs?: number
}

export interface AddExperienceLessonOptions {
  readonly expects?: readonly EntryExpectation[]
  readonly operationId?: string
}

export interface AddExperienceLessonResult {
  readonly operation: LogOperation
  readonly lesson: ExperienceLesson
}

export interface RetrieveExperienceLessonsQuery {
  /** Match one exact scope (e.g. `'natlang:global'`). */
  readonly scope?: string
  /** Match any of these scopes (e.g. `['natlang:global', 'fn:classify', 'repo:chronolog']`). */
  readonly scopes?: readonly string[]
  /** Match scopes starting with this prefix (e.g. `'repo:'` or `'fn:'`). */
  readonly scopePrefix?: string
  /** Filter by lesson status (defaults to `'active'`, excluding `'rolled_back'`; pass `'all'` for both). */
  readonly status?: ExperienceLessonStatus | 'all'
  /** Full-text FTS5 query against `experience_kb_fts`. */
  readonly search?: string
  /** Optional KNN vector search against `experience_kb_vec`. */
  readonly embedding?: readonly number[]
  readonly limit?: number
  readonly offset?: number
}

export interface InitNatlangStoreOptions {
  /** Create FTS5 virtual tables and triggers for `natlang_calls`, `examples`, and `experience_kb` (default `true`). */
  readonly fts?: boolean
  /** Optional vector dimension for `examples_vec` and `experience_kb_vec` (`vec0` tables). */
  readonly vectorDimensions?: number
  readonly expects?: readonly EntryExpectation[]
  readonly operationId?: string
}

function buildNatlangVecStatements(dimensions: number): readonly string[] {
  if (!Number.isSafeInteger(dimensions) || dimensions < 1 || dimensions > 65_536) {
    throw new Error(`SEMANTIC_VECTOR_DIMENSIONS_INVALID:${String(dimensions)}`)
  }
  return [
    `CREATE VIRTUAL TABLE IF NOT EXISTS examples_vec USING vec0(embedding float[${dimensions}])`,
    `CREATE VIRTUAL TABLE IF NOT EXISTS experience_kb_vec USING vec0(embedding float[${dimensions}])`,
  ]
}

/**
 * Deterministic `chronolog/sql` schema for the NatLang call store (`natlang_calls`),
 * human-corrected regression examples (`examples`), and scoped experience lessons (`experience_kb`)
 * with FTS5 full-text search, optional `vec0` vector indexes, and CAS-pinned call traces.
 */
export const NATLANG_STORE_SCHEMA: NatlangStoreSchema = {
  tables: ['natlang_calls', 'examples', 'experience_kb'],
  statements: [
    `CREATE TABLE IF NOT EXISTS natlang_calls (
      call_id TEXT PRIMARY KEY,
      site_key TEXT NOT NULL,
      program_hash TEXT NOT NULL,
      function_name TEXT NOT NULL,
      model_id TEXT NOT NULL,
      inputs_json TEXT NOT NULL,
      output_json TEXT NOT NULL,
      trace_cas_ref TEXT,
      latency_ms INTEGER,
      token_count INTEGER,
      succeeded INTEGER NOT NULL DEFAULT 1 CHECK (succeeded IN (0, 1)),
      error_text TEXT,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_natlang_calls_site ON natlang_calls (site_key, created_at_ms DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_natlang_calls_fn ON natlang_calls (function_name, created_at_ms DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_natlang_calls_program ON natlang_calls (program_hash, created_at_ms DESC)`,
    `CREATE TABLE IF NOT EXISTS examples (
      example_id TEXT PRIMARY KEY,
      site_key TEXT NOT NULL,
      program_hash TEXT,
      function_name TEXT NOT NULL,
      inputs_json TEXT NOT NULL,
      expected_output_json TEXT NOT NULL,
      original_output_json TEXT,
      receipt_id TEXT,
      tags_json TEXT NOT NULL DEFAULT '[]',
      notes TEXT,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
      created_at_ms INTEGER NOT NULL,
      updated_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_examples_site ON examples (site_key, status, updated_at_ms DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_examples_fn ON examples (function_name, status, updated_at_ms DESC)`,
    `CREATE TABLE IF NOT EXISTS experience_kb (
      lesson_id TEXT PRIMARY KEY,
      scope TEXT NOT NULL,
      title TEXT NOT NULL,
      lesson TEXT NOT NULL,
      tags_json TEXT NOT NULL DEFAULT '[]',
      source_receipt_id TEXT,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rolled_back')),
      confidence REAL,
      usage_count INTEGER NOT NULL DEFAULT 0,
      created_at_ms INTEGER NOT NULL,
      updated_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_experience_kb_scope ON experience_kb (scope, status, updated_at_ms DESC)`,
  ],
  ftsStatements: [
    `CREATE VIRTUAL TABLE IF NOT EXISTS natlang_calls_fts USING fts5(
      call_id,
      site_key,
      function_name,
      inputs_json,
      output_json,
      error_text
    )`,
    `CREATE TRIGGER IF NOT EXISTS trg_natlang_calls_fts_ins AFTER INSERT ON natlang_calls BEGIN
      INSERT INTO natlang_calls_fts (rowid, call_id, site_key, function_name, inputs_json, output_json, error_text)
      VALUES (NEW.rowid, NEW.call_id, NEW.site_key, NEW.function_name, NEW.inputs_json, NEW.output_json, COALESCE(NEW.error_text, ''));
    END`,
    `CREATE TRIGGER IF NOT EXISTS trg_natlang_calls_fts_del AFTER DELETE ON natlang_calls BEGIN
      DELETE FROM natlang_calls_fts WHERE rowid = OLD.rowid;
    END`,
    `CREATE TRIGGER IF NOT EXISTS trg_natlang_calls_fts_upd AFTER UPDATE ON natlang_calls BEGIN
      DELETE FROM natlang_calls_fts WHERE rowid = OLD.rowid;
      INSERT INTO natlang_calls_fts (rowid, call_id, site_key, function_name, inputs_json, output_json, error_text)
      VALUES (NEW.rowid, NEW.call_id, NEW.site_key, NEW.function_name, NEW.inputs_json, NEW.output_json, COALESCE(NEW.error_text, ''));
    END`,
    `CREATE VIRTUAL TABLE IF NOT EXISTS examples_fts USING fts5(
      example_id,
      site_key,
      function_name,
      inputs_json,
      expected_output_json,
      tags_json,
      notes
    )`,
    `CREATE TRIGGER IF NOT EXISTS trg_examples_fts_ins AFTER INSERT ON examples BEGIN
      INSERT INTO examples_fts (rowid, example_id, site_key, function_name, inputs_json, expected_output_json, tags_json, notes)
      VALUES (NEW.rowid, NEW.example_id, NEW.site_key, NEW.function_name, NEW.inputs_json, NEW.expected_output_json, NEW.tags_json, COALESCE(NEW.notes, ''));
    END`,
    `CREATE TRIGGER IF NOT EXISTS trg_examples_fts_del AFTER DELETE ON examples BEGIN
      DELETE FROM examples_fts WHERE rowid = OLD.rowid;
    END`,
    `CREATE TRIGGER IF NOT EXISTS trg_examples_fts_upd AFTER UPDATE ON examples BEGIN
      DELETE FROM examples_fts WHERE rowid = OLD.rowid;
      INSERT INTO examples_fts (rowid, example_id, site_key, function_name, inputs_json, expected_output_json, tags_json, notes)
      VALUES (NEW.rowid, NEW.example_id, NEW.site_key, NEW.function_name, NEW.inputs_json, NEW.expected_output_json, NEW.tags_json, COALESCE(NEW.notes, ''));
    END`,
    `CREATE VIRTUAL TABLE IF NOT EXISTS experience_kb_fts USING fts5(
      lesson_id,
      scope,
      title,
      lesson,
      tags_json
    )`,
    `CREATE TRIGGER IF NOT EXISTS trg_experience_kb_fts_ins AFTER INSERT ON experience_kb BEGIN
      INSERT INTO experience_kb_fts (rowid, lesson_id, scope, title, lesson, tags_json)
      VALUES (NEW.rowid, NEW.lesson_id, NEW.scope, NEW.title, NEW.lesson, NEW.tags_json);
    END`,
    `CREATE TRIGGER IF NOT EXISTS trg_experience_kb_fts_del AFTER DELETE ON experience_kb BEGIN
      DELETE FROM experience_kb_fts WHERE rowid = OLD.rowid;
    END`,
    `CREATE TRIGGER IF NOT EXISTS trg_experience_kb_fts_upd AFTER UPDATE ON experience_kb BEGIN
      DELETE FROM experience_kb_fts WHERE rowid = OLD.rowid;
      INSERT INTO experience_kb_fts (rowid, lesson_id, scope, title, lesson, tags_json)
      VALUES (NEW.rowid, NEW.lesson_id, NEW.scope, NEW.title, NEW.lesson, NEW.tags_json);
    END`,
  ],
  vecStatements: buildNatlangVecStatements,
  contentColumns: {
    natlang_calls: ['trace_cas_ref'],
  },
}

/** Initialize the NatLang call store, examples, and experience KB schema on a `chronolog/sql` topic. */
export async function initNatlangStoreSchema(
  app: LogApplicationSession,
  topic: string,
  options: InitNatlangStoreOptions = {},
): Promise<LogOperation> {
  const statements: string[] = [...NATLANG_STORE_SCHEMA.statements]
  if (options.fts !== false) statements.push(...NATLANG_STORE_SCHEMA.ftsStatements)
  if (options.vectorDimensions !== undefined) {
    statements.push(...NATLANG_STORE_SCHEMA.vecStatements(options.vectorDimensions))
  }
  return app.submit({
    updates: [sqlMigrateUpdate(topic, statements, NATLANG_STORE_SCHEMA.contentColumns)],
    ...buildSubmitOptions(options),
  })
}

/** Record a NatLang function call in `natlang_calls`, staging any trace payload in CAS. */
export async function recordNatlangCall(
  app: LogApplicationSession,
  topic: string,
  input: RecordNatlangCallInput,
  options: RecordNatlangCallOptions = {},
): Promise<RecordNatlangCallResult> {
  const staged = await stageTracePayload(app, topic, input.trace, input.traceMediaType, input.traceCasRef)
  const createdAtMs = input.createdAtMs ?? Date.now()
  const call: NatlangCallRecord = {
    callId: input.callId,
    siteKey: input.siteKey,
    programHash: input.programHash,
    functionName: input.functionName,
    modelId: input.modelId,
    inputsJson: serializeJsonField(input.inputs, input.inputsJson),
    outputJson: serializeJsonField(input.output, input.outputJson),
    traceCasRef: staged.traceCasRef,
    latencyMs: input.latencyMs ?? null,
    tokenCount: input.tokenCount ?? null,
    succeeded: input.succeeded ?? true,
    errorText: input.errorText ?? null,
    createdAtMs,
  }
  const statement: SqlStatement = {
    sql: `INSERT OR REPLACE INTO natlang_calls (
      call_id, site_key, program_hash, function_name, model_id,
      inputs_json, output_json, trace_cas_ref, latency_ms, token_count,
      succeeded, error_text, created_at_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    params: [
      call.callId,
      call.siteKey,
      call.programHash,
      call.functionName,
      call.modelId,
      call.inputsJson,
      call.outputJson,
      call.traceCasRef,
      call.latencyMs,
      call.tokenCount,
      call.succeeded ? 1 : 0,
      call.errorText,
      call.createdAtMs,
    ],
  }
  const operation = await app.submit({
    updates: [sqlExecUpdate(topic, [statement])],
    ...buildSubmitOptions({
      ...(options.expects !== undefined ? { expects: options.expects } : {}),
      ...(options.operationId !== undefined ? { operationId: options.operationId } : {}),
      ...(staged.declaredContent.length > 0 ? { content: staged.declaredContent } : {}),
    }),
  })
  return { operation, call }
}

function mapCallRow(row: readonly JsonValue[]): NatlangCallRecord {
  return {
    callId: asString(row[0]),
    siteKey: asString(row[1]),
    programHash: asString(row[2]),
    functionName: asString(row[3]),
    modelId: asString(row[4]),
    inputsJson: asString(row[5]),
    outputJson: asString(row[6]),
    traceCasRef: asNullableString(row[7]),
    latencyMs: asNullableNumber(row[8]),
    tokenCount: asNullableNumber(row[9]),
    succeeded: asBool(row[10]),
    errorText: asNullableString(row[11]),
    createdAtMs: asNumber(row[12]),
  }
}

/** Query recorded NatLang calls from `natlang_calls`, with optional FTS5 full-text search. */
export async function queryNatlangCalls(
  app: Pick<LogApplicationSession | LogReadView, 'query'>,
  topic: string,
  filter: NatlangCallQuery = {},
): Promise<readonly NatlangCallRecord[]> {
  const clauses: string[] = []
  const params: JsonValue[] = []
  const searchTerm = typeof filter.search === 'string' ? filter.search.trim() : ''
  const useFts = searchTerm.length > 0
  if (useFts) {
    clauses.push('natlang_calls_fts MATCH ?')
    params.push(searchTerm)
  }
  if (filter.callId !== undefined) {
    clauses.push('c.call_id = ?')
    params.push(filter.callId)
  }
  if (filter.siteKey !== undefined) {
    clauses.push('c.site_key = ?')
    params.push(filter.siteKey)
  }
  if (filter.programHash !== undefined) {
    clauses.push('c.program_hash = ?')
    params.push(filter.programHash)
  }
  if (filter.functionName !== undefined) {
    clauses.push('c.function_name = ?')
    params.push(filter.functionName)
  }
  if (filter.modelId !== undefined) {
    clauses.push('c.model_id = ?')
    params.push(filter.modelId)
  }
  if (filter.succeeded !== undefined) {
    clauses.push('c.succeeded = ?')
    params.push(filter.succeeded ? 1 : 0)
  }
  if (filter.sinceMs !== undefined) {
    clauses.push('c.created_at_ms >= ?')
    params.push(filter.sinceMs)
  }
  if (filter.untilMs !== undefined) {
    clauses.push('c.created_at_ms <= ?')
    params.push(filter.untilMs)
  }
  const limit = normalizeLimit(filter.limit, 100)
  const offset = normalizeOffset(filter.offset)
  const from = useFts
    ? 'FROM natlang_calls_fts JOIN natlang_calls c ON c.rowid = natlang_calls_fts.rowid'
    : 'FROM natlang_calls c'
  const where = clauses.length > 0 ? ` WHERE ${clauses.join(' AND ')}` : ''
  const orderBy = useFts ? 'ORDER BY bm25(natlang_calls_fts), c.created_at_ms DESC' : 'ORDER BY c.created_at_ms DESC, c.call_id ASC'
  const sql = `SELECT c.call_id, c.site_key, c.program_hash, c.function_name, c.model_id, c.inputs_json, c.output_json, c.trace_cas_ref, c.latency_ms, c.token_count, c.succeeded, c.error_text, c.created_at_ms ${from}${where} ${orderBy} LIMIT ? OFFSET ?`
  params.push(limit, offset)
  const result = await querySql(app, topic, sql, params)
  return result.rows.map(mapCallRow)
}

/** Record a human-corrected regression example in `examples` (plus optional `examples_vec` embedding). */
export async function recordNatlangExample(
  app: LogApplicationSession,
  topic: string,
  input: RecordNatlangExampleInput,
  options: RecordNatlangExampleOptions = {},
): Promise<RecordNatlangExampleResult> {
  const now = input.createdAtMs ?? Date.now()
  const updatedAtMs = input.updatedAtMs ?? now
  const tags = [...(input.tags ?? [])]
  const status: NatlangExampleStatus = input.status ?? 'active'
  const example: NatlangExample = {
    exampleId: input.exampleId,
    siteKey: input.siteKey,
    programHash: input.programHash ?? null,
    functionName: input.functionName,
    inputsJson: serializeJsonField(input.inputs, input.inputsJson),
    expectedOutputJson: serializeJsonField(input.expectedOutput, input.expectedOutputJson),
    originalOutputJson: serializeNullableJsonField(input.originalOutput, input.originalOutputJson),
    receiptId: input.receiptId ?? null,
    tags,
    notes: input.notes ?? null,
    status,
    createdAtMs: now,
    updatedAtMs,
  }
  const statements: SqlStatement[] = []
  const vectorJson = input.embedding !== undefined ? encodeVectorJson(input.embedding) : null
  if (vectorJson !== null) {
    statements.push({
      sql: 'DELETE FROM examples_vec WHERE rowid IN (SELECT rowid FROM examples WHERE example_id = ?)',
      params: [example.exampleId],
    })
  }
  statements.push({
    sql: `INSERT OR REPLACE INTO examples (
      example_id, site_key, program_hash, function_name, inputs_json,
      expected_output_json, original_output_json, receipt_id, tags_json, notes,
      status, created_at_ms, updated_at_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    params: [
      example.exampleId,
      example.siteKey,
      example.programHash,
      example.functionName,
      example.inputsJson,
      example.expectedOutputJson,
      example.originalOutputJson,
      example.receiptId,
      JSON.stringify(example.tags),
      example.notes,
      example.status,
      example.createdAtMs,
      example.updatedAtMs,
    ],
  })
  if (vectorJson !== null) {
    statements.push({
      sql: 'INSERT INTO examples_vec (rowid, embedding) SELECT rowid, ? FROM examples WHERE example_id = ?',
      params: [vectorJson, example.exampleId],
    })
  }
  const operation = await app.submit({
    updates: [sqlExecUpdate(topic, statements)],
    ...buildSubmitOptions(options),
  })
  return { operation, example }
}

function mapExampleRow(row: readonly JsonValue[], extra?: { readonly distanceIndex?: number; readonly rankIndex?: number }): NatlangExampleMatch {
  const statusRaw = asString(row[10])
  const status: NatlangExampleStatus = statusRaw === 'archived' ? 'archived' : 'active'
  const distance = extra?.distanceIndex !== undefined ? asNullableNumber(row[extra.distanceIndex]) : null
  const rank = extra?.rankIndex !== undefined ? asNullableNumber(row[extra.rankIndex]) : null
  return {
    exampleId: asString(row[0]),
    siteKey: asString(row[1]),
    programHash: asNullableString(row[2]),
    functionName: asString(row[3]),
    inputsJson: asString(row[4]),
    expectedOutputJson: asString(row[5]),
    originalOutputJson: asNullableString(row[6]),
    receiptId: asNullableString(row[7]),
    tags: parseTagsJson(row[8]),
    notes: asNullableString(row[9]),
    status,
    createdAtMs: asNumber(row[11]),
    updatedAtMs: asNumber(row[12]),
    ...(distance !== null ? { distance } : {}),
    ...(rank !== null ? { rank } : {}),
  }
}

/** Query human-corrected regression examples from `examples` (supports FTS5 search and `vec0` KNN). */
export async function queryNatlangExamples(
  app: Pick<LogApplicationSession | LogReadView, 'query'>,
  topic: string,
  filter: NatlangExampleQuery = {},
): Promise<readonly NatlangExampleMatch[]> {
  const limit = normalizeLimit(filter.limit, 50)
  const offset = normalizeOffset(filter.offset)
  const embedding = filter.embedding
  const searchTerm = typeof filter.search === 'string' ? filter.search.trim() : ''
  const useFts = searchTerm.length > 0
  const clauses: string[] = []
  const params: JsonValue[] = []

  const status = filter.status ?? 'active'
  if (status !== 'all') {
    clauses.push('e.status = ?')
    params.push(status)
  }
  if (filter.exampleId !== undefined) {
    clauses.push('e.example_id = ?')
    params.push(filter.exampleId)
  }
  if (filter.siteKey !== undefined) {
    clauses.push('e.site_key = ?')
    params.push(filter.siteKey)
  }
  if (filter.programHash !== undefined) {
    clauses.push('e.program_hash = ?')
    params.push(filter.programHash)
  }
  if (filter.functionName !== undefined) {
    clauses.push('e.function_name = ?')
    params.push(filter.functionName)
  }
  if (filter.receiptId !== undefined) {
    clauses.push('e.receipt_id = ?')
    params.push(filter.receiptId)
  }

  const cols = 'e.example_id, e.site_key, e.program_hash, e.function_name, e.inputs_json, e.expected_output_json, e.original_output_json, e.receipt_id, e.tags_json, e.notes, e.status, e.created_at_ms, e.updated_at_ms'

  if (embedding !== undefined) {
    const vecJson = encodeVectorJson(embedding)
    const knnLimit = Math.min(Math.max((limit + offset) * 4, 64), 1_000)
    const allParams: JsonValue[] = [vecJson, knnLimit]
    if (useFts) {
      clauses.unshift('examples_fts MATCH ?')
      allParams.push(searchTerm)
    }
    allParams.push(...params, limit, offset)
    const ftsJoin = useFts ? 'JOIN examples_fts ON examples_fts.rowid = e.rowid ' : ''
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')} ` : ''
    const sql = `WITH vec_hits AS (SELECT rowid, distance FROM examples_vec WHERE embedding MATCH ? ORDER BY distance LIMIT ?)
      SELECT ${cols}, vec_hits.distance
      FROM vec_hits
      JOIN examples e ON e.rowid = vec_hits.rowid
      ${ftsJoin}${where}ORDER BY vec_hits.distance ASC, e.updated_at_ms DESC LIMIT ? OFFSET ?`
    const result = await querySql(app, topic, sql, allParams)
    return result.rows.map(row => mapExampleRow(row, { distanceIndex: 13 }))
  }

  if (useFts) {
    const allParams: JsonValue[] = [searchTerm, ...params, limit, offset]
    const allClauses = ['examples_fts MATCH ?', ...clauses]
    const sql = `SELECT ${cols}, bm25(examples_fts) AS rank
      FROM examples_fts
      JOIN examples e ON e.rowid = examples_fts.rowid
      WHERE ${allClauses.join(' AND ')}
      ORDER BY rank ASC, e.updated_at_ms DESC LIMIT ? OFFSET ?`
    const result = await querySql(app, topic, sql, allParams)
    return result.rows.map(row => mapExampleRow(row, { rankIndex: 13 }))
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')} ` : ''
  const sql = `SELECT ${cols} FROM examples e ${where}ORDER BY e.updated_at_ms DESC, e.example_id ASC LIMIT ? OFFSET ?`
  const result = await querySql(app, topic, sql, [...params, limit, offset])
  return result.rows.map(row => mapExampleRow(row))
}

/** Add or update a scoped experience lesson in `experience_kb` (plus optional `experience_kb_vec` embedding). */
export async function addExperienceLesson(
  app: LogApplicationSession,
  topic: string,
  input: AddExperienceLessonInput,
  options: AddExperienceLessonOptions = {},
): Promise<AddExperienceLessonResult> {
  const now = input.createdAtMs ?? Date.now()
  const updatedAtMs = input.updatedAtMs ?? now
  const tags = [...(input.tags ?? [])]
  const status: ExperienceLessonStatus = input.status ?? 'active'
  const lesson: ExperienceLesson = {
    lessonId: input.lessonId,
    scope: input.scope,
    title: input.title,
    lesson: input.lesson,
    tags,
    sourceReceiptId: input.sourceReceiptId ?? null,
    status,
    confidence: input.confidence ?? null,
    usageCount: input.usageCount ?? 0,
    createdAtMs: now,
    updatedAtMs,
  }
  const statements: SqlStatement[] = []
  const vectorJson = input.embedding !== undefined ? encodeVectorJson(input.embedding) : null
  if (vectorJson !== null) {
    statements.push({
      sql: 'DELETE FROM experience_kb_vec WHERE rowid IN (SELECT rowid FROM experience_kb WHERE lesson_id = ?)',
      params: [lesson.lessonId],
    })
  }
  statements.push({
    sql: `INSERT OR REPLACE INTO experience_kb (
      lesson_id, scope, title, lesson, tags_json, source_receipt_id,
      status, confidence, usage_count, created_at_ms, updated_at_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    params: [
      lesson.lessonId,
      lesson.scope,
      lesson.title,
      lesson.lesson,
      JSON.stringify(lesson.tags),
      lesson.sourceReceiptId,
      lesson.status,
      lesson.confidence,
      lesson.usageCount,
      lesson.createdAtMs,
      lesson.updatedAtMs,
    ],
  })
  if (vectorJson !== null) {
    statements.push({
      sql: 'INSERT INTO experience_kb_vec (rowid, embedding) SELECT rowid, ? FROM experience_kb WHERE lesson_id = ?',
      params: [vectorJson, lesson.lessonId],
    })
  }
  const operation = await app.submit({
    updates: [sqlExecUpdate(topic, statements)],
    ...buildSubmitOptions(options),
  })
  return { operation, lesson }
}

/** Update an experience lesson's status (`'active'` or `'rolled_back'`) in `experience_kb`. */
export async function updateExperienceLessonStatus(
  app: LogApplicationSession,
  topic: string,
  lessonId: string,
  status: ExperienceLessonStatus,
  options: AddExperienceLessonOptions & { readonly updatedAtMs?: number } = {},
): Promise<LogOperation> {
  const updatedAtMs = options.updatedAtMs ?? Date.now()
  return app.submit({
    updates: [sqlExecUpdate(topic, [{
      sql: 'UPDATE experience_kb SET status = ?, updated_at_ms = ? WHERE lesson_id = ?',
      params: [status, updatedAtMs, lessonId],
    }])],
    ...buildSubmitOptions(options),
  })
}

function mapLessonRow(row: readonly JsonValue[], extra?: { readonly distanceIndex?: number; readonly rankIndex?: number }): ExperienceLessonMatch {
  const statusRaw = asString(row[6])
  const status: ExperienceLessonStatus = statusRaw === 'rolled_back' ? 'rolled_back' : 'active'
  const distance = extra?.distanceIndex !== undefined ? asNullableNumber(row[extra.distanceIndex]) : null
  const rank = extra?.rankIndex !== undefined ? asNullableNumber(row[extra.rankIndex]) : null
  return {
    lessonId: asString(row[0]),
    scope: asString(row[1]),
    title: asString(row[2]),
    lesson: asString(row[3]),
    tags: parseTagsJson(row[4]),
    sourceReceiptId: asNullableString(row[5]),
    status,
    confidence: asNullableNumber(row[7]),
    usageCount: asNumber(row[8]),
    createdAtMs: asNumber(row[9]),
    updatedAtMs: asNumber(row[10]),
    ...(distance !== null ? { distance } : {}),
    ...(rank !== null ? { rank } : {}),
  }
}

/**
 * Retrieve scoped experience lessons from `experience_kb` using exact/multi-scope/prefix filters,
 * FTS5 full-text search, and/or `vec0` vector similarity. Excludes `'rolled_back'` lessons by default.
 */
export async function retrieveExperienceLessons(
  app: Pick<LogApplicationSession | LogReadView, 'query'>,
  topic: string,
  filter: RetrieveExperienceLessonsQuery = {},
): Promise<readonly ExperienceLessonMatch[]> {
  const limit = normalizeLimit(filter.limit, 20)
  const offset = normalizeOffset(filter.offset)
  const embedding = filter.embedding
  const searchTerm = typeof filter.search === 'string' ? filter.search.trim() : ''
  const useFts = searchTerm.length > 0
  const clauses: string[] = []
  const params: JsonValue[] = []

  const status = filter.status ?? 'active'
  if (status !== 'all') {
    clauses.push('k.status = ?')
    params.push(status)
  }
  if (filter.scope !== undefined) {
    clauses.push('k.scope = ?')
    params.push(filter.scope)
  }
  if (filter.scopes !== undefined && filter.scopes.length > 0) {
    clauses.push(`k.scope IN (${filter.scopes.map(() => '?').join(', ')})`)
    params.push(...filter.scopes)
  }
  if (filter.scopePrefix !== undefined) {
    clauses.push("substr(k.scope, 1, length(?)) = ?")
    params.push(filter.scopePrefix, filter.scopePrefix)
  }

  const cols = 'k.lesson_id, k.scope, k.title, k.lesson, k.tags_json, k.source_receipt_id, k.status, k.confidence, k.usage_count, k.created_at_ms, k.updated_at_ms'

  if (embedding !== undefined) {
    const vecJson = encodeVectorJson(embedding)
    const knnLimit = Math.min(Math.max((limit + offset) * 4, 64), 1_000)
    const allParams: JsonValue[] = [vecJson, knnLimit]
    if (useFts) {
      clauses.unshift('experience_kb_fts MATCH ?')
      allParams.push(searchTerm)
    }
    allParams.push(...params, limit, offset)
    const ftsJoin = useFts ? 'JOIN experience_kb_fts ON experience_kb_fts.rowid = k.rowid ' : ''
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')} ` : ''
    const sql = `WITH vec_hits AS (SELECT rowid, distance FROM experience_kb_vec WHERE embedding MATCH ? ORDER BY distance LIMIT ?)
      SELECT ${cols}, vec_hits.distance
      FROM vec_hits
      JOIN experience_kb k ON k.rowid = vec_hits.rowid
      ${ftsJoin}${where}ORDER BY vec_hits.distance ASC, k.updated_at_ms DESC LIMIT ? OFFSET ?`
    const result = await querySql(app, topic, sql, allParams)
    return result.rows.map(row => mapLessonRow(row, { distanceIndex: 11 }))
  }

  if (useFts) {
    const allParams: JsonValue[] = [searchTerm, ...params, limit, offset]
    const allClauses = ['experience_kb_fts MATCH ?', ...clauses]
    const sql = `SELECT ${cols}, bm25(experience_kb_fts) AS rank
      FROM experience_kb_fts
      JOIN experience_kb k ON k.rowid = experience_kb_fts.rowid
      WHERE ${allClauses.join(' AND ')}
      ORDER BY rank ASC, k.updated_at_ms DESC LIMIT ? OFFSET ?`
    const result = await querySql(app, topic, sql, allParams)
    return result.rows.map(row => mapLessonRow(row, { rankIndex: 11 }))
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')} ` : ''
  const sql = `SELECT ${cols} FROM experience_kb k ${where}ORDER BY k.updated_at_ms DESC, k.lesson_id ASC LIMIT ? OFFSET ?`
  const result = await querySql(app, topic, sql, [...params, limit, offset])
  return result.rows.map(row => mapLessonRow(row))
}

// =============================================================================
// C. Client-Side Branch-Level Semantic Merge
// =============================================================================

export type SemanticMergeErrorCode =
  | 'SEMANTIC_MERGE_EMPTY'
  | 'SEMANTIC_MERGE_SIMULATION_FAILED'
  | 'SEMANTIC_MERGE_VERIFY_FAILED'

/** Error thrown when a client-side semantic merge fails validation, simulation, or verification before submission. */
export class SemanticMergeError extends Error {
  readonly code: SemanticMergeErrorCode
  readonly outcomes?: readonly LogBranchOutcome[]
  readonly reason?: string

  constructor(
    code: SemanticMergeErrorCode,
    message: string,
    details: { readonly outcomes?: readonly LogBranchOutcome[]; readonly reason?: string } = {},
  ) {
    super(message)
    this.name = 'SemanticMergeError'
    this.code = code
    if (details.outcomes !== undefined) this.outcomes = details.outcomes
    if (details.reason !== undefined) this.reason = details.reason
  }
}

export type SemanticMergeVerifyResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason?: string }

export type SqlRowConflictKind =
  | 'update-update'
  | 'update-delete'
  | 'delete-update'
  | 'insert-insert'

/** One conflicting row discovered between a `LogSqlBranch` diff and the topic's current head. */
export interface SqlRowConflict {
  readonly table: string
  readonly kind: SqlRowConflictKind
  readonly keyColumns: readonly string[]
  readonly key: Readonly<Record<string, JsonValue>>
  /** Row at the branch's base (`null` for `insert-insert`). */
  readonly base: Readonly<Record<string, JsonValue>> | null
  /** Row produced on the branch (`null` for `delete-update`). */
  readonly ours: Readonly<Record<string, JsonValue>> | null
  /** Row currently at head (`null` for `update-delete`). */
  readonly theirs: Readonly<Record<string, JsonValue>> | null
}

/** Resolution returned by the caller's async `merge(conflict, context)` callback. */
export type SqlConflictResolution =
  | {
      /** Explicit deterministic SQL statements to apply the resolved row state. */
      readonly statements: readonly SqlStatement[]
      /** Additional `chronolog/sql` preconditions appended to the automatically generated guards. */
      readonly preconditions?: readonly JsonValue[]
    }
  | {
      /** Resolved row values to write (`null` deletes the row if present at head). */
      readonly row: Readonly<Record<string, JsonValue>> | null
      /** Additional `chronolog/sql` preconditions appended to the automatically generated guards. */
      readonly preconditions?: readonly JsonValue[]
    }

export type SqlBaseQuery =
  | string
  | { readonly sql: string; readonly params?: readonly JsonValue[] }
  | ((view: LogReadView) => Promise<unknown>)

export interface SqlSemanticMergeContext {
  readonly topic: string
  readonly baseRoot: string | null
  readonly baseLastOpId: string | null
  readonly headLastOpId: string | null
  readonly diff: SqlBranchDiff
  readonly conflicts: readonly SqlRowConflict[]
  readonly branchStatements: readonly SqlStatement[]
  /** Optional context loaded by `baseQuery` against the pinned head view (and branch, for SQL queries). */
  readonly baseContext?: unknown
}

export interface SqlSemanticMergeVerifyContext {
  readonly topic: string
  readonly statements: readonly SqlStatement[]
  readonly preconditions: readonly JsonValue[]
  readonly conflicts: readonly SqlRowConflict[]
  readonly simulation: LogTrial
  readonly diff: SqlBranchDiff
  readonly headLastOpId: string | null
}

export interface SqlSemanticMergeOptions {
  readonly topic: string
  readonly branch: LogSqlBranch<LogOperation>
  /** Optional query or reader run against the pinned head view to supply context to `merge`. */
  readonly baseQuery?: SqlBaseQuery
  /** Caller-provided async conflict resolver (e.g. wrapping NatLang's `semanticMerge`). */
  readonly merge: (
    conflict: SqlRowConflict,
    context: SqlSemanticMergeContext,
  ) => Promise<SqlConflictResolution> | SqlConflictResolution
  /** Optional async post-simulation verifier (rejects before submit if `false` or `{ ok: false }`). */
  readonly verify?: (
    context: SqlSemanticMergeVerifyContext,
  ) => Promise<boolean | SemanticMergeVerifyResult> | boolean | SemanticMergeVerifyResult
  /** Concurrency guard: `'topic'` (default, `expects` + row preconditions) or `'rows'` (row preconditions only). */
  readonly guard?: LogSqlMergeGuard
  readonly operationId?: string
}

export interface SqlSemanticMergeResult {
  readonly operation: LogOperation
  readonly simulation: LogTrial
  readonly diff: SqlBranchDiff
  readonly conflicts: readonly SqlRowConflict[]
  readonly statements: readonly SqlStatement[]
  readonly preconditions: readonly JsonValue[]
  readonly headLastOpId: string | null
}

function rowToObject(columns: readonly string[], row: readonly JsonValue[]): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {}
  for (let i = 0; i < columns.length; i++) {
    const col = columns[i]
    if (col !== undefined) setOwn(out, col, row[i] ?? null)
  }
  return out
}

function keyString(row: Readonly<Record<string, JsonValue>>, keyCols: readonly string[]): string {
  return JSON.stringify(keyCols.map(c => row[c] ?? null))
}

function extractKeyObject(row: Readonly<Record<string, JsonValue>>, keyCols: readonly string[]): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {}
  for (const col of keyCols) setOwn(out, col, row[col] ?? null)
  return out
}

function rowsEqual(
  a: Readonly<Record<string, JsonValue>>,
  b: Readonly<Record<string, JsonValue>>,
  ignoreRowid: boolean,
): boolean {
  const keysA = Object.keys(a).filter(k => !ignoreRowid || k !== '_rowid_').sort()
  const keysB = Object.keys(b).filter(k => !ignoreRowid || k !== '_rowid_').sort()
  if (keysA.length !== keysB.length) return false
  for (let i = 0; i < keysA.length; i++) {
    const key = keysA[i]!
    if (key !== keysB[i]) return false
    if (JSON.stringify(a[key] ?? null) !== JSON.stringify(b[key] ?? null)) return false
  }
  return true
}

interface HeadTableInfo {
  readonly exists: boolean
  readonly hasRowid: boolean
  readonly hasLastOpId: boolean
  readonly pkColumns: readonly string[]
  readonly rows: readonly Record<string, JsonValue>[]
}

function unquoteSqlIdent(raw: string): string {
  const trimmed = raw.trim()
  if (trimmed.length >= 2) {
    const first = trimmed[0]
    const last = trimmed[trimmed.length - 1]
    if ((first === '"' && last === '"') || (first === '`' && last === '`') || (first === '[' && last === ']')) {
      return trimmed.slice(1, -1).replace(/""/gu, '"')
    }
  }
  return trimmed
}

function splitTopLevelCommas(text: string): readonly string[] {
  const parts: string[] = []
  let depth = 0
  let quote: string | null = null
  let start = 0
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!
    if (quote !== null) {
      if (quote === '[' && ch === ']') quote = null
      else if (ch === quote) {
        if (text[i + 1] === quote) i++
        else quote = null
      }
      continue
    }
    if (ch === "'" || ch === '"' || ch === '`' || ch === '[') {
      quote = ch
    } else if (ch === '(') {
      depth++
    } else if (ch === ')') {
      if (depth > 0) depth--
    } else if (ch === ',' && depth === 0) {
      parts.push(text.slice(start, i).trim())
      start = i + 1
    }
  }
  const tail = text.slice(start).trim()
  if (tail.length > 0) parts.push(tail)
  return parts
}

function parsePrimaryKeyColumns(createSql: string | null): readonly string[] {
  if (createSql === null) return []
  const openIdx = createSql.indexOf('(')
  const closeIdx = createSql.lastIndexOf(')')
  if (openIdx < 0 || closeIdx <= openIdx) return []
  const body = createSql.slice(openIdx + 1, closeIdx)
  const items = splitTopLevelCommas(body)

  for (const item of items) {
    const tablePk = /^(?:CONSTRAINT\s+(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_]*)\s+)?PRIMARY\s+KEY\s*\(([^)]+)\)/iu.exec(item)
    if (tablePk !== null) {
      const cols = splitTopLevelCommas(tablePk[1]!).map(entry => {
        const nameMatch = /^("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_]*)/u.exec(entry.trim())
        return nameMatch !== null ? unquoteSqlIdent(nameMatch[1]!) : ''
      }).filter(c => c.length > 0)
      if (cols.length > 0) return cols
    }
  }

  for (const item of items) {
    if (/^(?:CONSTRAINT|PRIMARY|UNIQUE|CHECK|FOREIGN)\b/iu.test(item)) continue
    if (/\bPRIMARY\s+KEY\b/iu.test(item)) {
      const nameMatch = /^("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_]*)/u.exec(item)
      if (nameMatch !== null) return [unquoteSqlIdent(nameMatch[1]!)]
    }
  }
  return []
}

interface SqlSchemaObjectRow {
  readonly type?: unknown
  readonly name?: unknown
  readonly sql?: unknown
}

async function readCreateTableSql(view: LogReadView, topic: string, table: string): Promise<string | null> {
  try {
    const schema = await view.query<{ readonly objects?: readonly SqlSchemaObjectRow[] }>(topic, {
      query: 'schema',
      arguments: {},
    })
    const found = schema.objects?.find(obj => obj.type === 'table' && obj.name === table)
    if (typeof found?.sql === 'string') return found.sql
  } catch {
    // Fall back to sqlite_master if a composed program does not expose `schema`.
  }
  const res = await querySql(view, topic, "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", [table])
  return res.rows.length > 0 && typeof res.rows[0]?.[0] === 'string' ? res.rows[0][0] : null
}

async function readHeadTable(view: LogReadView, topic: string, table: string): Promise<HeadTableInfo> {
  const createSql = await readCreateTableSql(view, topic, table)
  if (createSql === null) {
    return { exists: false, hasRowid: false, hasLastOpId: false, pkColumns: [], rows: [] }
  }
  const pkColumns = parsePrimaryKeyColumns(createSql)
  try {
    const res = await querySql(view, topic, `SELECT _rowid_ AS "_rowid_", * FROM ${quoteIdent(table)}`)
    return {
      exists: true,
      hasRowid: true,
      hasLastOpId: res.columns.includes('_last_op_id'),
      pkColumns,
      rows: res.rows.map(r => rowToObject(res.columns, r)),
    }
  } catch {
    const res = await querySql(view, topic, `SELECT * FROM ${quoteIdent(table)}`)
    return {
      exists: true,
      hasRowid: false,
      hasLastOpId: res.columns.includes('_last_op_id'),
      pkColumns,
      rows: res.rows.map(r => rowToObject(res.columns, r)),
    }
  }
}

function buildRowPrecondition(
  table: string,
  where: Readonly<Record<string, JsonValue>>,
  expectedRow: Readonly<Record<string, JsonValue>> | null,
  hasLastOpId: boolean,
): JsonValue | null {
  if (expectedRow === null) {
    if (hasLastOpId) {
      return { kind: 'based_on_row', table, where: { ...where }, lastOpId: null }
    }
    const keys = Object.keys(where).sort()
    if (keys.length === 0) return null
    const clauses: string[] = []
    const params: JsonValue[] = []
    for (const k of keys) {
      const val = where[k] ?? null
      if (val === null) clauses.push(`${quoteIdent(k)} IS NULL`)
      else {
        clauses.push(`${quoteIdent(k)} = ?`)
        params.push(val)
      }
    }
    return {
      sql: `SELECT 1 FROM ${quoteIdent(table)} WHERE ${clauses.join(' AND ')}`,
      params,
      expect: { exists: false },
    }
  }
  if (typeof expectedRow._last_op_id === 'string') {
    return { kind: 'based_on_row', table, where: { ...where }, lastOpId: expectedRow._last_op_id }
  }
  const expectObj: Record<string, JsonValue> = {}
  for (const [k, v] of Object.entries(expectedRow)) {
    if (k === '_rowid_') continue
    setOwn(expectObj, k, v ?? null)
  }
  if (Object.keys(expectObj).length === 0) return null
  return { kind: 'row_matches', table, where: { ...where }, expect: expectObj }
}

function buildWhereSql(where: Readonly<Record<string, JsonValue>>): { readonly clause: string; readonly params: readonly JsonValue[] } {
  const keys = Object.keys(where).sort()
  if (keys.length === 0) throw new Error('SEMANTIC_MERGE_EMPTY_KEY')
  const clauses: string[] = []
  const params: JsonValue[] = []
  for (const k of keys) {
    const val = where[k] ?? null
    if (val === null) clauses.push(`${quoteIdent(k)} IS NULL`)
    else {
      clauses.push(`${quoteIdent(k)} = ?`)
      params.push(val)
    }
  }
  return { clause: clauses.join(' AND '), params }
}

function buildInsertStatement(table: string, row: Readonly<Record<string, JsonValue>>): SqlStatement {
  const cols = Object.keys(row).filter(c => c !== '_rowid_' && c !== '_last_op_id').sort()
  if (cols.length === 0) throw new Error(`SEMANTIC_MERGE_EMPTY_ROW:${table}`)
  const colSql = cols.map(quoteIdent).join(', ')
  const placeholders = cols.map(() => '?').join(', ')
  const params = cols.map(c => row[c] ?? null)
  return {
    sql: `INSERT INTO ${quoteIdent(table)} (${colSql}) VALUES (${placeholders})`,
    params,
  }
}

function buildUpdateStatement(
  table: string,
  row: Readonly<Record<string, JsonValue>>,
  where: Readonly<Record<string, JsonValue>>,
): SqlStatement | null {
  const whereKeys = new Set(Object.keys(where))
  const cols = Object.keys(row)
    .filter(c => c !== '_rowid_' && c !== '_last_op_id' && !whereKeys.has(c))
    .sort()
  if (cols.length === 0) return null
  const setSql = cols.map(c => `${quoteIdent(c)} = ?`).join(', ')
  const setParams = cols.map(c => row[c] ?? null)
  const { clause, params: whereParams } = buildWhereSql(where)
  return {
    sql: `UPDATE ${quoteIdent(table)} SET ${setSql} WHERE ${clause}`,
    params: [...setParams, ...whereParams],
  }
}

function buildDeleteStatement(table: string, where: Readonly<Record<string, JsonValue>>): SqlStatement {
  const { clause, params } = buildWhereSql(where)
  return {
    sql: `DELETE FROM ${quoteIdent(table)} WHERE ${clause}`,
    params,
  }
}

interface NonConflictingChange {
  readonly statement: SqlStatement
  readonly precondition: JsonValue | null
}

function inspectTableConflicts(
  tbl: TableRowDiff,
  head: HeadTableInfo,
): {
  readonly conflicts: readonly SqlRowConflict[]
  readonly cleanChanges: readonly NonConflictingChange[]
} {
  const usePk = head.pkColumns.length > 0
  const keyCols = usePk ? head.pkColumns : tbl.keyColumns
  const headByKey = new Map<string, Record<string, JsonValue>>()
  for (const r of head.rows) headByKey.set(keyString(r, keyCols), r)

  const conflicts: SqlRowConflict[] = []
  const cleanChanges: NonConflictingChange[] = []

  for (const upd of tbl.updated) {
    const kObj = extractKeyObject(upd.before, keyCols)
    const headRow = headByKey.get(keyString(upd.before, keyCols))
    if (headRow === undefined) {
      conflicts.push({
        table: tbl.table,
        kind: 'update-delete',
        keyColumns: keyCols,
        key: kObj,
        base: upd.before,
        ours: upd.after,
        theirs: null,
      })
    } else if (!rowsEqual(headRow, upd.before, usePk)) {
      conflicts.push({
        table: tbl.table,
        kind: 'update-update',
        keyColumns: keyCols,
        key: kObj,
        base: upd.before,
        ours: upd.after,
        theirs: headRow,
      })
    } else {
      const stmt = buildUpdateStatement(tbl.table, upd.after, kObj)
      if (stmt !== null) {
        cleanChanges.push({
          statement: stmt,
          precondition: buildRowPrecondition(tbl.table, kObj, headRow, head.hasLastOpId),
        })
      }
    }
  }

  for (const del of tbl.deleted) {
    const kObj = extractKeyObject(del, keyCols)
    const headRow = headByKey.get(keyString(del, keyCols))
    if (headRow !== undefined && !rowsEqual(headRow, del, usePk)) {
      conflicts.push({
        table: tbl.table,
        kind: 'delete-update',
        keyColumns: keyCols,
        key: kObj,
        base: del,
        ours: null,
        theirs: headRow,
      })
    } else if (headRow !== undefined) {
      cleanChanges.push({
        statement: buildDeleteStatement(tbl.table, kObj),
        precondition: buildRowPrecondition(tbl.table, kObj, headRow, head.hasLastOpId),
      })
    }
  }

  for (const ins of tbl.inserted) {
    if (usePk) {
      const kObj = extractKeyObject(ins, keyCols)
      const headRow = headByKey.get(keyString(ins, keyCols))
      if (headRow !== undefined) {
        conflicts.push({
          table: tbl.table,
          kind: 'insert-insert',
          keyColumns: keyCols,
          key: kObj,
          base: null,
          ours: ins,
          theirs: headRow,
        })
        continue
      }
      cleanChanges.push({
        statement: buildInsertStatement(tbl.table, ins),
        precondition: buildRowPrecondition(tbl.table, kObj, null, head.hasLastOpId),
      })
    } else {
      cleanChanges.push({
        statement: buildInsertStatement(tbl.table, ins),
        precondition: null,
      })
    }
  }

  return { conflicts, cleanChanges }
}

function checkVerificationResult(result: boolean | SemanticMergeVerifyResult): void {
  if (result === false) {
    throw new SemanticMergeError('SEMANTIC_MERGE_VERIFY_FAILED', 'SEMANTIC_MERGE_VERIFY_FAILED')
  }
  if (typeof result === 'object' && result !== null && result.ok === false) {
    const suffix = result.reason !== undefined ? `:${result.reason}` : ''
    throw new SemanticMergeError(
      'SEMANTIC_MERGE_VERIFY_FAILED',
      `SEMANTIC_MERGE_VERIFY_FAILED${suffix}`,
      result.reason !== undefined ? { reason: result.reason } : {},
    )
  }
}

function assertSimulationAccepted(simulation: LogTrial): void {
  const rejected = simulation.outcomes.find(o => o.outcome !== 'accepted')
  if (rejected !== undefined) {
    const reason = rejected.reason ?? 'rejected'
    throw new SemanticMergeError(
      'SEMANTIC_MERGE_SIMULATION_FAILED',
      `SEMANTIC_MERGE_SIMULATION_FAILED:${reason}`,
      { outcomes: simulation.outcomes, reason },
    )
  }
}

/**
 * Client-side branch-level semantic merge for a `LogSqlBranch`:
 * 1. Computes `branch.diff()` and reads current head rows from a pinned `app.readView()`.
 * 2. Detects row-level conflicts (`update-update`, `update-delete`, `delete-update`, `insert-insert`).
 * 3. Invokes the caller's async `merge(conflict, context)` callback for each conflict (zero AI inside Chronolog).
 * 4. Simulates the resulting SQL transaction via `app.simulate(...)` and runs optional `verify(...)`.
 * 5. Submits the transaction with optimistic `expects` and `based_on_row` / `row_matches` guards.
 */
export async function semanticMergeSqlBranch(
  app: LogApplicationSession,
  options: SqlSemanticMergeOptions,
): Promise<SqlSemanticMergeResult> {
  const { topic, branch, baseQuery, merge, verify, operationId } = options
  const guard: LogSqlMergeGuard = options.guard ?? 'topic'
  const branchStatements = branch.statements
  if (branchStatements.length === 0) {
    throw new SemanticMergeError('SEMANTIC_MERGE_EMPTY', 'SEMANTIC_MERGE_EMPTY')
  }

  const diff = await branch.diff()
  const view = await app.readView({ topics: [topic] })
  let headLastOpId: string | null
  let baseContext: unknown = undefined
  const conflicts: SqlRowConflict[] = []
  const cleanChanges: NonConflictingChange[] = []
  const headInfoByTable = new Map<string, HeadTableInfo>()

  try {
    headLastOpId = view.topicLastOpId(topic)
    if (baseQuery !== undefined) {
      if (typeof baseQuery === 'function') {
        baseContext = await baseQuery(view)
      } else {
        const sqlText = typeof baseQuery === 'string' ? baseQuery : baseQuery.sql
        const sqlParams = typeof baseQuery === 'string' ? [] : (baseQuery.params ?? [])
        const [headRes, branchRes] = await Promise.all([
          querySql(view, topic, sqlText, sqlParams),
          branch.query(sqlText, sqlParams),
        ])
        baseContext = { head: headRes, branch: branchRes }
      }
    }

    for (const tbl of diff.tables) {
      const head = await readHeadTable(view, topic, tbl.table)
      headInfoByTable.set(tbl.table, head)
      const inspected = inspectTableConflicts(tbl, head)
      conflicts.push(...inspected.conflicts)
      cleanChanges.push(...inspected.cleanChanges)
    }
  } finally {
    view.release()
  }

  const statements: SqlStatement[] = []
  const preconditions: JsonValue[] = []

  if (conflicts.length === 0) {
    statements.push(...branchStatements)
    for (const clean of cleanChanges) {
      if (clean.precondition !== null) preconditions.push(clean.precondition)
    }
  } else {
    for (const clean of cleanChanges) {
      statements.push(clean.statement)
      if (clean.precondition !== null) preconditions.push(clean.precondition)
    }

    const mergeContext: SqlSemanticMergeContext = {
      topic,
      baseRoot: branch.baseRoot,
      baseLastOpId: branch.baseLastOpId,
      headLastOpId,
      diff,
      conflicts,
      branchStatements,
      ...(baseContext !== undefined ? { baseContext } : {}),
    }

    for (const conflict of conflicts) {
      const resolution = await merge(conflict, mergeContext)
      const headInfo = headInfoByTable.get(conflict.table)
      const headGuard = buildRowPrecondition(
        conflict.table,
        conflict.key,
        conflict.theirs,
        headInfo?.hasLastOpId ?? false,
      )
      if (headGuard !== null) preconditions.push(headGuard)
      if (resolution.preconditions !== undefined) preconditions.push(...resolution.preconditions)

      if ('statements' in resolution) {
        statements.push(...resolution.statements)
      } else if (resolution.row === null) {
        if (conflict.theirs !== null) {
          statements.push(buildDeleteStatement(conflict.table, conflict.key))
        }
      } else if (conflict.theirs === null) {
        statements.push(buildInsertStatement(conflict.table, resolution.row))
      } else {
        const stmt = buildUpdateStatement(conflict.table, resolution.row, conflict.key)
        if (stmt !== null) statements.push(stmt)
      }
    }
  }

  if (statements.length === 0 && preconditions.length === 0) {
    throw new SemanticMergeError('SEMANTIC_MERGE_EMPTY', 'SEMANTIC_MERGE_EMPTY')
  }

  const update = sqlExecUpdate(topic, statements, preconditions)
  const expects: readonly EntryExpectation[] | undefined = guard === 'topic'
    ? [{ topic, entry: headLastOpId }]
    : undefined

  const simulation = await app.simulate({
    updates: [update],
    ...(expects !== undefined ? { expects } : {}),
    ...(operationId !== undefined ? { operationId } : {}),
    states: [topic],
  })
  assertSimulationAccepted(simulation)

  if (verify !== undefined) {
    checkVerificationResult(await verify({
      topic,
      statements,
      preconditions,
      conflicts,
      simulation,
      diff,
      headLastOpId,
    }))
  }

  const operation = await app.submit({
    updates: [update],
    ...(expects !== undefined ? { expects } : {}),
    operationId: operationId ?? simulation.operationId,
  })

  return {
    operation,
    simulation,
    diff,
    conflicts,
    statements,
    preconditions,
    headLastOpId,
  }
}

export interface SemanticBranchMergeOptions<TState, TMerged = TState> {
  readonly topic: string
  readonly base: TState
  readonly ours: TState
  readonly theirs: TState
  /** Caller-provided async 3-way merge function (e.g. wrapping NatLang's `semanticMerge`). */
  readonly merge: (inputs: {
    readonly base: TState
    readonly ours: TState
    readonly theirs: TState
  }) => Promise<TMerged> | TMerged
  /** Build one or more deterministic topic updates from the merged result. */
  readonly buildUpdate: (merged: TMerged) => LogTopicUpdate | readonly LogTopicUpdate[]
  /** Optional async post-simulation verifier (rejects before submit if `false` or `{ ok: false }`). */
  readonly verify?: (context: {
    readonly topic: string
    readonly merged: TMerged
    readonly updates: readonly LogTopicUpdate[]
    readonly simulation: LogTrial
    readonly headLastOpId: string | null
  }) => Promise<boolean | SemanticMergeVerifyResult> | boolean | SemanticMergeVerifyResult
  /** Explicit expected last op id for `topic` (defaults to `app.topicLastOpId(topic)` captured before `merge`). */
  readonly expectedLastOpId?: string | null
  /** Additional optimistic expectations beyond `topic`. */
  readonly extraExpects?: readonly EntryExpectation[]
  readonly content?: readonly string[]
  readonly operationId?: string
}

export interface SemanticBranchMergeResult<TMerged> {
  readonly operation: LogOperation
  readonly simulation: LogTrial
  readonly merged: TMerged
  readonly updates: readonly LogTopicUpdate[]
  readonly headLastOpId: string | null
}

/**
 * Generic 3-way client-side semantic merge helper for any topic reducer (JSON, VFS, SQL, domain):
 * captures `headLastOpId` up front, invokes the caller's async `merge({ base, ours, theirs })`,
 * builds deterministic command updates via `buildUpdate(merged)`, verifies reducer acceptance via
 * `app.simulate(...)` (and optional `verify`), and submits with optimistic `expects`.
 */
export async function semanticMergeBranches<TState, TMerged = TState>(
  app: LogApplicationSession,
  options: SemanticBranchMergeOptions<TState, TMerged>,
): Promise<SemanticBranchMergeResult<TMerged>> {
  const headLastOpId = options.expectedLastOpId !== undefined
    ? options.expectedLastOpId
    : app.topicLastOpId(options.topic)

  const merged = await options.merge({
    base: options.base,
    ours: options.ours,
    theirs: options.theirs,
  })
  const built = options.buildUpdate(merged)
  const updates: readonly LogTopicUpdate[] = Array.isArray(built) ? built : [built]
  if (updates.length === 0) {
    throw new SemanticMergeError('SEMANTIC_MERGE_EMPTY', 'SEMANTIC_MERGE_EMPTY')
  }

  const expects: readonly EntryExpectation[] = [
    { topic: options.topic, entry: headLastOpId },
    ...(options.extraExpects ?? []),
  ]

  const simulation = await app.simulate({
    updates,
    expects,
    ...(options.content !== undefined && options.content.length > 0 ? { content: options.content } : {}),
    ...(options.operationId !== undefined ? { operationId: options.operationId } : {}),
    states: [options.topic],
  })
  assertSimulationAccepted(simulation)

  if (options.verify !== undefined) {
    checkVerificationResult(await options.verify({
      topic: options.topic,
      merged,
      updates,
      simulation,
      headLastOpId,
    }))
  }

  const operation = await app.submit({
    updates,
    expects,
    ...(options.content !== undefined && options.content.length > 0 ? { content: options.content } : {}),
    operationId: options.operationId ?? simulation.operationId,
  })

  return {
    operation,
    simulation,
    merged,
    updates,
    headLastOpId,
  }
}
