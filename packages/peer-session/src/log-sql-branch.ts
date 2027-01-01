/**
 * SQL branches of a page log (`LogApplicationSession.forkSql`): a local, isolated candidate over one
 * SQL topic's database. A branch is its base (the topic as this device holds it when the branch
 * opens) and the statements run on it so far; its state is always the topic's own program folding
 * those statements as one `exec` write onto that base, in an isolated candidate of the domain
 * (`LogSession.openCandidate`): the same engine, program, authority and row-level security as the
 * log, nothing stored or sent. Merging submits that very write, assuming the topic did not move
 * since the base: where it applies, it folds the same command onto the same state, so the topic
 * ends exactly where the branch is (merge equivalence by construction).
 */
import type { EntryExpectation } from '@chronolog/kernel'
import { parseCasRef, diffMerklePageRoots, type ContentAddressedStore } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import type { LogApplicationSession, LogOperation } from './log-application.js'
import type { CandidateState, DomainCandidate } from './log-session.js'
import { EMPTY_TABLE, diffTableRows, sqlRowGuards, type SqlBranchDiff, type SqlTableSnapshot, type TableRowDiff } from './sql-diff.js'

/** One statement of a branch: SQL and its bound parameters. */
export interface SqlStatement {
  readonly sql: string
  readonly params: readonly JsonValue[]
}

/** What a branch proposes (`LogSqlBranch.toProposal`): its statements, their row guards and diff. */
export interface LogSqlProposal {
  readonly topic: string
  /** The topic's database root and last write the branch started from. */
  readonly baseRoot: string | null
  readonly baseLastOpId: string | null
  /** The branch's database root: the base with every statement applied. */
  readonly branchRoot: string | null
  readonly statements: readonly SqlStatement[]
  /** Row guards (`chronolog/sql` preconditions) that keep the change to rows still as the branch saw them. */
  readonly preconditions: readonly JsonValue[]
  readonly diff: SqlBranchDiff
}

/** How a merge guards against the topic having changed since the branch's base. */
export type LogSqlMergeGuard =
  /** The topic's last write is still the base's: the merged state is exactly the branch's. */
  | 'topic'
  /** Every row the branch updated or deleted is still as it was (`preconditions`); other writes may have come between. */
  | 'rows'

/** A submitted merge, as the session's `submit` returns it. */
export interface LogSqlMergeSubmission<Operation> {
  submit(submission: {
    readonly updates: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
    readonly expects?: readonly EntryExpectation[]
    readonly operationId?: string
  }): Promise<Operation>
}

/** A SQL branch (`LogApplicationSession.forkSql`). */
export interface LogSqlBranch<Operation = unknown> {
  readonly topic: string
  readonly baseRoot: string | null
  readonly baseLastOpId: string | null
  /** The branch's database root now. */
  readonly root: string | null
  /** The statements run so far, in order. */
  readonly statements: readonly SqlStatement[]
  /**
   * Run a statement on the branch (in order with the others, awaited or not). A statement the
   * topic's program refuses (bad SQL, row-level security, a constraint) leaves the branch as it
   * was and rejects with its code (`SQL_BRANCH_REFUSED`, `reason`).
   */
  exec(sql: string, params?: readonly JsonValue[]): Promise<void>
  /** A read-only query on the branch's database. */
  query(sql: string, params?: readonly JsonValue[]): Promise<{ readonly columns: readonly string[]; readonly rows: readonly (readonly JsonValue[])[] }>
  /** Rows inserted, updated and deleted from the base, by table, and the changed pages. */
  diff(): Promise<SqlBranchDiff>
  toProposal(options?: { readonly withRowGuards?: boolean }): Promise<LogSqlProposal>
  /** Submit the branch as one write to its topic (`guard` default `topic`). */
  merge(options?: { readonly guard?: LogSqlMergeGuard; readonly operationId?: string }): Promise<Operation>
  close(): void
}

const isUserTable = (name: string) => !name.startsWith('sqlite_') && !name.startsWith('_rls_') && !name.startsWith('_chronolog_')
const quoteIdent = (name: string) => `"${name.replace(/"/g, '""')}"`
const dbRootOf = (state: unknown): string | null => {
  const root = (state as { dbRoot?: unknown } | null)?.dbRoot
  return typeof root === 'string' ? root : null
}

/** The `exec` write of `statements` (with `preconditions`) to a `chronolog/sql` topic. */
export function sqlExecUpdate(topic: string, statements: readonly SqlStatement[], preconditions: readonly JsonValue[] = []) {
  return {
    topic,
    command: 'exec',
    input: { command: 'exec', arguments: { statements, ...(preconditions.length > 0 ? { preconditions } : {}) } },
  } as const
}

/** Open a branch of `topic` on `candidate` (its domain's isolated candidate). */
function openLogSqlBranch<Operation>(params: {
  readonly topic: string
  readonly candidate: DomainCandidate
  readonly cas: Pick<ContentAddressedStore, 'getSync'>
  readonly session: LogSqlMergeSubmission<Operation>
}): LogSqlBranch<Operation> {
  const { topic, candidate } = params
  const baseRoot = dbRootOf(candidate.topicState(topic))
  const baseLastOpId = candidate.topicLastOp(topic)
  const statements: SqlStatement[] = []
  let current: CandidateState = candidate
  let closed = false
  // Statements run one after another, in the order they were given
  let queue: Promise<unknown> = Promise.resolve()
  const serial = <T>(fn: () => Promise<T>): Promise<T> => {
    const run = queue.then(() => {
      if (closed) throw Object.assign(new Error('SQL_BRANCH_CLOSED'), { code: 'SQL_BRANCH_CLOSED' })
      return fn()
    })
    queue = run.catch(() => undefined)
    return run
  }
  const sql = async (state: CandidateState, text: string, sqlParams: readonly JsonValue[] = []) =>
    (await state.query(topic, { query: 'sql', arguments: { sql: text, params: sqlParams } })) as { columns: string[]; rows: JsonValue[][] }
  // Rows are keyed by their rowid, SQLite's own row identity (an update keeps it); a table
  // without one is keyed by all its columns (a change shows as a deletion and an insertion)
  const snapshot = async (state: CandidateState, table: string): Promise<SqlTableSnapshot> => {
    const objects = (res: { columns: string[]; rows: JsonValue[][] }) =>
      res.rows.map(row => Object.fromEntries(res.columns.map((c, i) => [c, row[i] ?? null])) as Record<string, JsonValue>)
    try {
      const res = await sql(state, `SELECT _rowid_ AS "_rowid_", * FROM ${quoteIdent(table)}`)
      return { columns: res.columns, pkColumns: ['_rowid_'], rows: objects(res) }
    } catch {
      const res = await sql(state, `SELECT * FROM ${quoteIdent(table)}`)
      return { columns: res.columns, pkColumns: res.columns, rows: objects(res) }
    }
  }
  const tablesOf = async (state: CandidateState): Promise<Set<string>> => {
    if (dbRootOf(state.topicState(topic)) === null) return new Set()
    const res = (await state.query(topic, { query: 'tables', arguments: {} })) as { tables: { name: string; type: string }[] }
    return new Set(res.tables.filter(t => t.type === 'table' && isUserTable(t.name)).map(t => t.name))
  }
  const diff = async (): Promise<SqlBranchDiff> => {
    const state = current
    const branchRoot = dbRootOf(state.topicState(topic))
    const merkle = diffMerklePageRoots(params.cas, baseRoot === null ? null : parseCasRef(baseRoot), branchRoot === null ? null : parseCasRef(branchRoot), 'any')
    if (merkle.totalChangedPages === 0) return { baseRoot, branchRoot, merkle, tables: [] }
    const [before, after] = await Promise.all([tablesOf(candidate), tablesOf(state)])
    const tables: TableRowDiff[] = []
    for (const table of [...new Set([...before, ...after])].sort()) {
      const d = diffTableRows(table,
        before.has(table) ? await snapshot(candidate, table) : EMPTY_TABLE,
        after.has(table) ? await snapshot(state, table) : EMPTY_TABLE)
      if (d !== null) tables.push(d)
    }
    return { baseRoot, branchRoot, merkle, tables }
  }
  const toProposal = async (options: { readonly withRowGuards?: boolean } = {}): Promise<LogSqlProposal> => {
    const d = await diff()
    return {
      topic, baseRoot, baseLastOpId, branchRoot: d.branchRoot, statements: statements.slice(),
      preconditions: options.withRowGuards === false ? [] : sqlRowGuards(d.tables), diff: d,
    }
  }
  return {
    topic,
    baseRoot,
    baseLastOpId,
    get root() {
      return dbRootOf(current.topicState(topic))
    },
    get statements() {
      return statements.slice()
    },
    exec: (text, sqlParams = []) => serial(async () => {
      const next = [...statements, { sql: text, params: [...sqlParams] }]
      const run = await candidate.simulate([sqlExecUpdate(topic, next)])
      const refused = run.outcomes.find(o => o.status !== 'accepted')
      if (refused !== undefined) {
        const reason = refused.reason ?? refused.status
        throw Object.assign(new Error(`SQL_BRANCH_REFUSED:${reason}`), { code: 'SQL_BRANCH_REFUSED', reason, ...(refused.lacks === undefined ? {} : { lacks: refused.lacks }) })
      }
      statements.push(next[next.length - 1]!)
      current = run
    }),
    query: (text, sqlParams = []) => serial(() => sql(current, text, sqlParams)),
    diff: () => serial(diff),
    toProposal: options => serial(() => toProposal(options)),
    merge: (options = {}) => serial(async () => {
      if (statements.length === 0) throw Object.assign(new Error('SQL_BRANCH_EMPTY'), { code: 'SQL_BRANCH_EMPTY' })
      const guard = options.guard ?? 'topic'
      const preconditions = guard === 'rows' ? sqlRowGuards((await diff()).tables) : []
      return params.session.submit({
        updates: [sqlExecUpdate(topic, statements, preconditions)],
        ...(guard === 'topic' ? { expects: [{ topic, entry: baseLastOpId }] } : {}),
        ...(options.operationId !== undefined ? { operationId: options.operationId } : {}),
      })
    }),
    close() {
      closed = true
    },
  }
}

/** `LogApplicationSession.forkSql`. */
export async function sqlBranchOf(app: LogApplicationSession, topic: string): Promise<LogSqlBranch<LogOperation>> {
  // Statements run as `chronolog/sql`'s `exec` on the topic's database: through the topic's own
  // program when it is that module, else through the version of it the topic's binding imports
  // (a program composed over it, such as a reviewed-SQL wrapper), with the binding's config
  const binding = app.session.authority?.latest().registers.bindingOf(topic)
  const sql = binding?.imports['chronolog/sql']
  if (binding === undefined || sql === undefined) {
    throw Object.assign(new Error(`SQL_BRANCH_UNSUPPORTED:${topic}`), { code: 'SQL_BRANCH_UNSUPPORTED' })
  }
  const own = binding.module === sql && binding.exportName === 'default'
  const candidate = await app.session.openCandidate(topic, own ? {} : {
    programs: { [topic]: { module: sql, exportName: 'default', imports: binding.imports, builtins: binding.builtins, config: binding.config } },
  })
  return openLogSqlBranch({ topic, candidate, cas: app.cas, session: { submit: submission => app.submit(submission) } })
}
