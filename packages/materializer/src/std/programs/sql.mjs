import { componentProgram } from 'chronolog/reducer';
import { openDb } from 'chronolog:sqlite';
import { rowsToObjects } from './shared/sqlite-db.mjs';
import { applyRls, enableAuditLog, ensureConflictsTable, getOwnedTables, queryAuditHistory, recordConflict, recordTableOwners, stampRowOp } from 'chronolog/rls';
import { getOwn } from '../../../../canonical/src/own-key.ts';

function extractTouchedTables(sql) {
  const out = [];
  const re = /(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE\s+(?:OR\s+\w+\s+)?|DELETE\s+FROM|CREATE\s+(?:VIRTUAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?|ALTER\s+TABLE|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?)\s+["']?([A-Za-z_][A-Za-z0-9_]*)["']?/gi;
  let m;
  while ((m = re.exec(String(sql))) !== null) {
    if (m[1] && !out.includes(m[1])) out.push(m[1]);
  }
  return out;
}

function hasCapability(ctx, capability, actor) {
  return ctx.can(capability, actor);
}

function normalizeSqlState(state, config) {
  const cfg = config && typeof config === 'object' ? config : {};
  const s = state && typeof state === 'object' ? state : {};
  return {
    dbRoot: typeof s.dbRoot === 'string' ? s.dbRoot : null,
    schemaVersion: Number.isSafeInteger(s.schemaVersion) ? s.schemaVersion : 0,
    policies: s.policies && typeof s.policies === 'object' && !Array.isArray(s.policies) ? { ...s.policies } : {},
    allowUserDdl: s.allowUserDdl !== undefined ? Boolean(s.allowUserDdl) : cfg.allowUserDdl !== false,
  };
}

function normalizeStatement(stmt) {
  if (typeof stmt === 'string') return { sql: stmt, params: [] };
  if (stmt && typeof stmt === 'object' && typeof stmt.sql === 'string') {
    return { sql: stmt.sql, params: Array.isArray(stmt.params) ? stmt.params : [] };
  }
  return null;
}

function quoteSqlIdent(name) {
  if (typeof name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error('SQL_INVALID_IDENTIFIER:' + String(name));
  }
  return '"' + name + '"';
}

function buildWhereClause(whereObj) {
  if (!whereObj || typeof whereObj !== 'object' || Array.isArray(whereObj)) {
    throw new Error('PRECONDITION_WHERE_INVALID');
  }
  const keys = Object.keys(whereObj).sort();
  if (keys.length === 0) throw new Error('PRECONDITION_WHERE_EMPTY');
  const clauses = [];
  const params = [];
  for (const k of keys) {
    const val = whereObj[k];
    if (val === null) {
      clauses.push(quoteSqlIdent(k) + ' IS NULL');
    } else {
      clauses.push(quoteSqlIdent(k) + ' = ?');
      params.push(val);
    }
  }
  return { clause: clauses.join(' AND '), params };
}

function checkPreconditions(db, preconditions) {
  if (!Array.isArray(preconditions)) return { ok: true };
  for (let i = 0; i < preconditions.length; i++) {
    const pre = preconditions[i];
    if (!pre || typeof pre !== 'object') {
      return { ok: false, code: 'sql:invalid_precondition', detail: 'Precondition ' + i + ' invalid' };
    }
    const failCode = typeof pre.code === 'string' && pre.code.length > 0 ? pre.code : 'sql:precondition_failed';

    if (pre.kind === 'based_on_row') {
      try {
        const qTable = quoteSqlIdent(pre.table);
        const { clause, params } = buildWhereClause(pre.where);
        const res = db.query('SELECT _last_op_id FROM ' + qTable + ' WHERE ' + clause, params);
        if (pre.lastOpId === null) {
          if (res.rows.length > 0) {
            return { ok: false, code: failCode === 'sql:precondition_failed' ? 'sql:row_already_exists' : failCode, detail: 'Expected row to not exist in ' + pre.table };
          }
          continue;
        }
        if (res.rows.length !== 1) {
          return { ok: false, code: failCode === 'sql:precondition_failed' ? 'sql:row_missing' : failCode, detail: 'Expected 1 row in ' + pre.table + ', got ' + res.rows.length };
        }
        if (res.rows[0][0] !== pre.lastOpId) {
          return { ok: false, code: failCode === 'sql:precondition_failed' ? 'sql:row_modified' : failCode, detail: 'Row in ' + pre.table + ' modified (expected op ' + pre.lastOpId + ', got ' + String(res.rows[0][0]) + ')' };
        }
        continue;
      } catch (err) {
        return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
      }
    }

    if (pre.kind === 'row_matches') {
      try {
        const qTable = quoteSqlIdent(pre.table);
        const { clause, params } = buildWhereClause(pre.where);
        const expectObj = pre.expect && typeof pre.expect === 'object' && !Array.isArray(pre.expect) ? pre.expect : null;
        if (!expectObj) return { ok: false, code: 'sql:invalid_precondition', detail: 'row_matches requires expect object' };
        const cols = Object.keys(expectObj).sort();
        if (cols.length === 0) return { ok: false, code: 'sql:invalid_precondition', detail: 'row_matches expect empty' };
        const sel = cols.map(quoteSqlIdent).join(', ');
        const res = db.query('SELECT ' + sel + ' FROM ' + qTable + ' WHERE ' + clause, params);
        if (res.rows.length !== 1) {
          return { ok: false, code: failCode, detail: 'Expected 1 matching row in ' + pre.table + ', got ' + res.rows.length };
        }
        for (let c = 0; c < cols.length; c++) {
          const actual = res.rows[0][c];
          const expected = expectObj[cols[c]];
          if (JSON.stringify(actual) !== JSON.stringify(expected)) {
            return { ok: false, code: failCode, detail: 'Column ' + cols[c] + ' expected ' + JSON.stringify(expected) + ', got ' + JSON.stringify(actual) };
          }
        }
        continue;
      } catch (err) {
        return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
      }
    }

    if (typeof pre.sql !== 'string') {
      return { ok: false, code: 'sql:invalid_precondition', detail: 'Precondition ' + i + ' missing sql' };
    }
    let res;
    try {
      res = db.query(pre.sql, Array.isArray(pre.params) ? pre.params : []);
    } catch (err) {
      return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
    }
    const exp = pre.expect;
    if (exp === undefined || exp === null) {
      const ok = res.rows.length > 0 && Boolean(res.rows[0][0]);
      if (!ok) return { ok: false, code: failCode, detail: 'Precondition ' + i + ' evaluated falsy' };
      continue;
    }
    if (typeof exp !== 'object') {
      return { ok: false, code: 'sql:invalid_precondition', detail: 'Precondition ' + i + ' expect must be an object' };
    }
    if (exp.exists !== undefined) {
      const hasRows = res.rows.length > 0;
      if (hasRows !== Boolean(exp.exists)) {
        return { ok: false, code: failCode, detail: 'Expected exists=' + Boolean(exp.exists) + ', got ' + hasRows };
      }
    }
    if (exp.rowCount !== undefined && res.rows.length !== exp.rowCount) {
      return { ok: false, code: failCode, detail: 'Expected rowCount ' + exp.rowCount + ', got ' + res.rows.length };
    }
    if (exp.minRows !== undefined && res.rows.length < exp.minRows) {
      return { ok: false, code: failCode, detail: 'Expected minRows ' + exp.minRows + ', got ' + res.rows.length };
    }
    if (exp.maxRows !== undefined && res.rows.length > exp.maxRows) {
      return { ok: false, code: failCode, detail: 'Expected maxRows ' + exp.maxRows + ', got ' + res.rows.length };
    }
    if (exp.firstValue !== undefined) {
      const actual = res.rows.length > 0 ? res.rows[0][0] : undefined;
      if (JSON.stringify(actual) !== JSON.stringify(exp.firstValue)) {
        return { ok: false, code: failCode, detail: 'Expected firstValue ' + JSON.stringify(exp.firstValue) + ', got ' + JSON.stringify(actual) };
      }
    }
    if (exp.equals !== undefined) {
      if (JSON.stringify(res.rows) !== JSON.stringify(exp.equals)) {
        return { ok: false, code: failCode, detail: 'Precondition ' + i + ' rows mismatch' };
      }
    }
  }
  return { ok: true };
}

function extractSqlErrorCode(err) {
  const msg = String(err && err.message ? err.message : err);
  const rls = /rls_denied:[A-Za-z0-9_]+:(?:insert|update|delete)/.exec(msg);
  if (rls) return rls[0];
  if (/not authorized|AUTHORIZER/i.test(msg)) return 'sql:not_authorized';
  if (/UNIQUE constraint|PRIMARY KEY/i.test(msg)) return 'sql:constraint_unique';
  if (/FOREIGN KEY constraint/i.test(msg)) return 'sql:constraint_fk';
  if (/CHECK constraint/i.test(msg)) return 'sql:constraint_check';
  if (/NOT NULL constraint/i.test(msg)) return 'sql:constraint_not_null';
  return 'sql:error';
}

function normalizeEvents(events) {
  if (!Array.isArray(events)) return [];
  const out = [];
  for (const ev of events) {
    if (ev && typeof ev === 'object' && typeof ev.topic === 'string' && ev.topic.length > 0) {
      out.push({ topic: ev.topic, payload: ev.payload === undefined ? null : ev.payload });
    }
  }
  return out;
}


function mergeRlsPolicies(existing, incoming) {
  const next = { ...existing };
  const toApply = {};
  for (const [table, rule] of Object.entries(incoming)) {
    if (rule === null) {
      delete next[table];
      toApply[table] = { insert: null, update: null, delete: null };
      continue;
    }
    if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
      throw new Error('RLS_POLICIES_INVALID');
    }
    const merged = { ...getOwn(existing, table), ...rule };
    const clean = {};
    for (const op of ['insert', 'update', 'delete']) {
      if (merged[op] !== undefined && merged[op] !== null) clean[op] = merged[op];
    }
    if (Object.keys(clean).length === 0) delete next[table];
    else next[table] = clean;
    toApply[table] = {
      insert: merged.insert ?? null,
      update: merged.update ?? null,
      delete: merged.delete ?? null,
    };
  }
  return { nextPolicies: next, toApply };
}

/**
 * First-class deterministic Merkle-paged SQLite topic reducer.
 * - Declarative SQL transactions with atomic preconditions, postconditions, and automatic rollback on failure
 * - Postgres-style write RLS policies (chronolog/rls) + host-bound actor()/op_id()/op_time()
 * - Admin DDL (mode:'admin') and non-admin user-owned dynamic table & view DDL (mode:'user')
 * - Multiple topics in one chain can each bind chronolog/sql for independent hash-addressed databases
 */
export const sqlDatabaseComponent = {
  reduce(state, tx, ctx) {
    const cur = normalizeSqlState(state, ctx.config);
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return { ok: false, code: 'invalid_input' };
    }

    const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
    const allowPublicWrite = cfg.allowPublicWrite === true;
    const isAdmin = hasCapability(ctx, 'administrator', tx.author);
    const isWriter = tx.guest !== undefined || allowPublicWrite || isAdmin || hasCapability(ctx, 'writer', tx.author);
    const action = typeof input.action === 'string' ? input.action : 'exec';

    if (action === 'setConfig') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const next = {
        ...cur,
        ...(input.allowUserDdl === undefined ? {} : { allowUserDdl: Boolean(input.allowUserDdl) }),
      };
      return { ok: true, state: next, events: normalizeEvents(input.events) };
    }

    if (action === 'setRls' || action === 'setPolicies') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      if (!input.policies || typeof input.policies !== 'object' || Array.isArray(input.policies)) {
        return { ok: false, code: 'rls:invalid_policies' };
      }
      const db = openDb(cur.dbRoot);
      try {
        const { nextPolicies, toApply } = mergeRlsPolicies(cur.policies, input.policies);
        applyRls(db, toApply);
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { ...cur, dbRoot, policies: nextPolicies },
          events: normalizeEvents(input.events).concat([{ topic: 'sql.rls_updated', payload: { tables: Object.keys(input.policies) } }]),
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }

    if (action === 'migrate') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const statements = Array.isArray(input.statements) ? input.statements : [];
      const db = openDb(cur.dbRoot);
      try {
        const preCheck = checkPreconditions(db, input.preconditions);
        if (!preCheck.ok) {
          if (input.onPreconditionFailed === 'record_conflict') {
            recordConflict(db, tx, preCheck);
            const dbRoot = db.commit();
            return {
              ok: true,
              state: { ...cur, dbRoot },
              events: [{ topic: 'sql.conflict_recorded', payload: { opId: tx.opId, code: preCheck.code, detail: preCheck.detail || null } }],
            };
          }
          return preCheck;
        }
        for (const rawStmt of statements) {
          const stmt = normalizeStatement(rawStmt);
          if (!stmt) return { ok: false, code: 'sql:invalid_statement' };
          db.exec(stmt.sql, stmt.params, { mode: 'admin' });
        }
        let nextPolicies = cur.policies;
        if (input.policies && typeof input.policies === 'object' && !Array.isArray(input.policies)) {
          const merged = mergeRlsPolicies(cur.policies, input.policies);
          applyRls(db, merged.toApply);
          nextPolicies = merged.nextPolicies;
        }
        if (Array.isArray(input.stampTables) && input.stampTables.length > 0) {
          stampRowOp(db, input.stampTables, { updatedAt: input.stampUpdatedAt === true });
        }
        if (Array.isArray(input.auditTables) && input.auditTables.length > 0) {
          enableAuditLog(db, input.auditTables);
        }
        const postCheck = checkPreconditions(db, input.postconditions);
        if (!postCheck.ok) return postCheck;
        const dbRoot = db.commit();
        const schemaVersion = Number.isSafeInteger(input.schemaVersion) ? input.schemaVersion : cur.schemaVersion + 1;
        const allowUserDdl = input.allowUserDdl === undefined ? cur.allowUserDdl : Boolean(input.allowUserDdl);
        return {
          ok: true,
          state: { ...cur, dbRoot, schemaVersion, policies: nextPolicies, allowUserDdl },
          events: normalizeEvents(input.events).concat([{ topic: 'sql.migrated', payload: { schemaVersion } }]),
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }

    if (action === 'applyFrom') {
      // The writes another topic of this domain staged for this same operation (a machine
      // command's: `{ staged: { opId, topics: { [topic]: [{ command, arguments }] } } }`), this
      // topic's applied in order as this operation's own writes, all or none.
      const self = Array.isArray(tx.updates) && Number.isSafeInteger(tx.updateIndex) ? tx.updates[tx.updateIndex] : null;
      const source = typeof input.topic === 'string' && typeof ctx.topic === 'function' ? ctx.topic(input.topic) : null;
      const staged = source && typeof source === 'object' ? source.staged : null;
      if (!self || typeof self.topic !== 'string' || !staged || staged.opId !== tx.opId || !staged.topics || typeof staged.topics !== 'object') {
        return { ok: false, code: 'sql:nothing_to_apply' };
      }
      const commands = staged.topics[self.topic] ?? [];
      if (!Array.isArray(commands)) return { ok: false, code: 'invalid_input' };
      let next = state;
      const events = [];
      for (const c of commands) {
        if (!c || typeof c.command !== 'string' || c.command === 'applyFrom') return { ok: false, code: 'invalid_input' };
        const out = sqlDatabaseComponent.reduce(next, { ...tx, payload: { ...(c.arguments || {}), action: c.command } }, ctx);
        if (!out || out.ok !== true) return out || { ok: false, code: 'sql:rejected' };
        next = out.state;
        if (Array.isArray(out.events)) for (const e of out.events) events.push(e);
      }
      return { ok: true, state: next === null || next === undefined ? cur : next, events };
    }

    if (action === 'exec') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      if (!isAdmin && typeof input.requiredScope === 'string' && input.requiredScope.length > 0) {
        if (!hasCapability(ctx, 'scope:' + input.requiredScope, tx.author)) {
          return { ok: false, code: 'scope_required', detail: input.requiredScope };
        }
      }
      const mode = input.mode === 'admin' ? 'admin' : 'user';
      if (mode === 'admin' && !isAdmin) return { ok: false, code: 'admin_required' };
      const statements = Array.isArray(input.statements)
        ? input.statements
        : typeof input.sql === 'string'
          ? [{ sql: input.sql, params: Array.isArray(input.params) ? input.params : [] }]
          : null;
      if (!statements || (statements.length === 0 && !Array.isArray(input.preconditions))) {
        return { ok: false, code: 'sql:statements_required' };
      }

      const db = openDb(cur.dbRoot);
      try {
        const preCheck = checkPreconditions(db, input.preconditions);
        if (!preCheck.ok) {
          if (input.onPreconditionFailed === 'record_conflict') {
            recordConflict(db, tx, preCheck);
            const dbRoot = db.commit();
            return {
              ok: true,
              state: { ...cur, dbRoot },
              events: [{ topic: 'sql.conflict_recorded', payload: { opId: tx.opId, code: preCheck.code, detail: preCheck.detail || null } }],
            };
          }
          return preCheck;
        }

        let owned = mode === 'user' && cur.allowUserDdl ? getOwnedTables(db, tx.author) : null;
        const touchedSet = new Set();
        for (const rawStmt of statements) {
          const stmt = normalizeStatement(rawStmt);
          if (!stmt) return { ok: false, code: 'sql:invalid_statement' };
          for (const tbl of extractTouchedTables(stmt.sql)) touchedSet.add(tbl);
          /** @type {import('chronolog:sqlite').SqliteExecOptions} */
          const execOpts = mode === 'admin'
            ? { mode: 'admin' }
            : cur.allowUserDdl
              ? {
                  mode: 'user',
                  ddl: {
                    createTable: true,
                    alterTable: owned,
                    dropTable: owned,
                    indexOn: owned,
                    createView: true,
                    dropView: owned,
                  },
                }
              : { mode: 'user' };
          const res = db.exec(stmt.sql, stmt.params, execOpts);
          const created = (res.createdTables || []).concat(res.createdViews || []);
          const dropped = (res.droppedTables || []).concat(res.droppedViews || []);
          for (const tbl of created) touchedSet.add(tbl);
          for (const tbl of dropped) touchedSet.add(tbl);
          if (mode === 'user' && cur.allowUserDdl && (created.length > 0 || dropped.length > 0)) {
            recordTableOwners(db, created, dropped, tx.author);
            owned = getOwnedTables(db, tx.author);
          }
        }

        const postCheck = checkPreconditions(db, input.postconditions);
        if (!postCheck.ok) return postCheck;

        const dbRoot = db.commit();
        const touchedTables = Array.from(touchedSet).sort();
        const baseEvents = normalizeEvents(input.events);
        const events = touchedTables.length > 0
          ? baseEvents.concat([{ topic: 'sql.tables_changed', payload: { tables: touchedTables, dbRoot } }])
          : baseEvents;
        return {
          ok: true,
          state: { ...cur, dbRoot },
          events,
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }

    if (action === 'resolveConflict') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      if (typeof input.opId !== 'string' || input.opId.length === 0) return { ok: false, code: 'sql:invalid_conflict_id' };
      const db = openDb(cur.dbRoot);
      try {
        ensureConflictsTable(db);
        const existing = db.query('SELECT author FROM _chronolog_conflicts WHERE op_id = ?', [input.opId]);
        if (existing.rows.length === 0) return { ok: false, code: 'sql:conflict_not_found' };
        if (!isAdmin && existing.rows[0][0] !== tx.author) return { ok: false, code: 'conflict_owner_or_admin_required' };
        db.exec(
          'UPDATE _chronolog_conflicts SET resolved = 1, resolution = ? WHERE op_id = ?',
          [typeof input.resolution === 'string' ? input.resolution : 'resolved', input.opId],
          { mode: 'admin' },
        );
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { ...cur, dbRoot },
          events: normalizeEvents(input.events).concat([{ topic: 'sql.conflict_resolved', payload: { opId: input.opId } }]),
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }

    return { ok: false, code: 'unknown_action' };
  },

  onConflict(state, tx, ctx, failure) {
    const cur = normalizeSqlState(state, ctx.config);
    const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
    const allowPublicWrite = cfg.allowPublicWrite === true;
    const isAdmin = hasCapability(ctx, 'administrator', tx.author);
    const isWriter = tx.guest !== undefined || allowPublicWrite || isAdmin || hasCapability(ctx, 'writer', tx.author);
    if (!isWriter) return { ok: false, code: 'writer_required' };
    const db = openDb(cur.dbRoot);
    try {
      recordConflict(db, tx, failure);
      const dbRoot = db.commit();
      return {
        ok: true,
        state: { ...cur, dbRoot },
        events: [{ topic: 'sql.conflict_recorded', payload: { opId: tx.opId, code: (failure && failure.code) || 'assumption:failed', detail: (failure && failure.detail) || null } }],
      };
    } catch (err) {
      return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
    } finally {
      db.close();
    }
  },

  query(state, input, ctx) {
    const cur = normalizeSqlState(state, ctx.config);
    if (input === null || input === undefined) {
      return {
        dbRoot: cur.dbRoot,
        schemaVersion: cur.schemaVersion,
        policies: cur.policies,
        allowUserDdl: cur.allowUserDdl,
      };
    }
    const kind = typeof input === 'object' ? (typeof input.query === 'string' ? input.query : typeof input.sql === 'string' ? 'sql' : null) : null;
    if (kind === 'sql' && typeof input.sql === 'string') {
      const db = openDb(cur.dbRoot);
      try {
        const res = db.query(input.sql, Array.isArray(input.params) ? input.params : []);
        return input.format === 'objects'
          ? { columns: res.columns, rows: rowsToObjects(res) }
          : res;
      } finally {
        db.close();
      }
    }
    if (kind === 'audit') {
      const db = openDb(cur.dbRoot);
      try {
        return { dbRoot: cur.dbRoot, audit: queryAuditHistory(db, input || {}) };
      } finally {
        db.close();
      }
    }
    if (kind === 'conflicts') {
      const db = openDb(cur.dbRoot);
      try {
        const hasTable = db.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_chronolog_conflicts'", []);
        if (hasTable.rows.length === 0) return { dbRoot: cur.dbRoot, conflicts: [] };
        const unresolvedOnly = input && input.unresolvedOnly !== false;
        if (input.opId !== undefined && (typeof input.opId !== 'string' || !/^[0-9a-f]{64}$/.test(input.opId))) ctx.reject('sql:invalid_conflict_id');
        const clauses = [];
        const params = [];
        if (unresolvedOnly) clauses.push('resolved = 0');
        if (input.opId !== undefined) { clauses.push('op_id = ?'); params.push(input.opId); }
        const sql = 'SELECT op_id, author, author_time, code, detail, payload_json, resolved, resolution FROM _chronolog_conflicts'
          + (clauses.length ? ' WHERE ' + clauses.join(' AND ') : '') + ' ORDER BY author_time DESC';
        const res = db.query(sql, params);
        return {
          dbRoot: cur.dbRoot,
          conflicts: res.rows.map(r => ({
            opId: r[0],
            author: r[1],
            authorTimeMs: r[2],
            code: r[3],
            detail: r[4],
            payload: JSON.parse(String(r[5] || 'null')),
            resolved: Boolean(r[6]),
            resolution: r[7],
          })),
        };
      } finally {
        db.close();
      }
    }
    if (kind === 'tables') {
      const db = openDb(cur.dbRoot);
      try {
        const res = db.query("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rls_%' ORDER BY name", []);
        return { dbRoot: cur.dbRoot, tables: res.rows.map(r => ({ name: r[0], type: r[1] })) };
      } finally {
        db.close();
      }
    }
    if (kind === 'schema') {
      const db = openDb(cur.dbRoot);
      try {
        const res = db.query("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name", []);
        /** @type {Record<string, any>[]} */
        const objects = res.rows.map(r => ({ type: r[0], name: r[1], table: r[2], sql: r[3] }));
        const owners = {};
        const hasOwners = objects.some(o => o.type === 'table' && o.name === '_rls_table_owners');
        if (hasOwners) {
          const ownRes = db.query('SELECT name, owner FROM _rls_table_owners ORDER BY name', []);
          for (const row of ownRes.rows) owners[String(row[0])] = String(row[1]);
        }
        const tables = [];
        for (const obj of objects) {
          if ((obj.type !== 'table' && obj.type !== 'view') || String(obj.name).startsWith('_rls_')) continue;
          const quoted = '"' + String(obj.name).replace(/"/g, '""') + '"';
          let columns = [];
          try {
            const info = db.query('SELECT * FROM ' + quoted + ' LIMIT 0', []);
            columns = Array.isArray(info.columns) ? info.columns.slice() : [];
          } catch { /* a table whose columns cannot be listed keeps none */ }
          tables.push({
            name: obj.name,
            type: obj.type,
            owner: Object.prototype.hasOwnProperty.call(owners, obj.name) ? owners[obj.name] : null,
            columns,
            rls: Object.prototype.hasOwnProperty.call(cur.policies, obj.name) ? cur.policies[obj.name] : null,
          });
        }
        return {
          dbRoot: cur.dbRoot,
          schemaVersion: cur.schemaVersion,
          policies: cur.policies,
          allowUserDdl: cur.allowUserDdl,
          userOwnedObjects: owners,
          tables,
          objects,
        };
      } finally {
        db.close();
      }
    }
    return {
      dbRoot: cur.dbRoot,
      schemaVersion: cur.schemaVersion,
      policies: cur.policies,
      allowUserDdl: cur.allowUserDdl,
    };
  },

  describe() {
    const text = { type: 'string' };
    const boolean = { type: 'boolean' };
    const integer = { type: 'integer', minimum: 0 };
    const scalar = { anyOf: [text, { type: 'number' }, boolean, { type: 'null' }] };
    const nullableText = { anyOf: [text, { type: 'null' }] };
    const hash = { type: 'string', pattern: '^[0-9a-f]{64}$' };
    const object = (properties, required = []) => ({ type: 'object', properties, required });
    const array = items => ({ type: 'array', items });
    const row = { ...object({}), additionalProperties: scalar };
    const params = array(scalar);
    const statements = array({ anyOf: [text, object({ sql: text, params }, ['sql'])] });
    const events = array(object({ topic: text, payload: true }, ['topic']));
    const policies = { ...object({}), additionalProperties: { anyOf: [
      object({ insert: nullableText, update: nullableText, delete: nullableText }), { type: 'null' },
    ] } };
    const expectation = object({ exists: boolean, rowCount: integer, minRows: integer, maxRows: integer, firstValue: scalar, equals: array(array(scalar)) });
    const condition = { anyOf: [
      object({ sql: text, params, code: text, expect: expectation }, ['sql']),
      object({ kind: { type: 'string', enum: ['based_on_row'] }, table: text, where: row, lastOpId: nullableText, code: text }, ['kind', 'table', 'where', 'lastOpId']),
      object({ kind: { type: 'string', enum: ['row_matches'] }, table: text, where: row, expect: row, code: text }, ['kind', 'table', 'where', 'expect']),
    ] };
    const transaction = { statements, preconditions: array(condition), postconditions: array(condition), events,
      onPreconditionFailed: { type: 'string', enum: ['record_conflict'] } };
    return {
      commands: [
        { name: 'exec', description: 'Execute a deterministic SQL transaction with atomic guards and write RLS.',
          input: object({ ...transaction, mode: { type: 'string', enum: ['user', 'admin'] }, sql: text, params, requiredScope: text }) },
        { name: 'migrate', description: 'Run administrator DDL, RLS policy, audit and row-stamp migrations atomically.',
          input: object({ ...transaction, policies, schemaVersion: integer, allowUserDdl: boolean, stampTables: array(text), stampUpdatedAt: boolean, auditTables: array(text) }) },
        { name: 'setRls', description: 'Update table write policies as an administrator.', input: object({ policies, events }, ['policies']) },
        { name: 'setConfig', description: 'Update SQL topic configuration as an administrator.', input: object({ allowUserDdl: boolean, events }) },
        { name: 'resolveConflict', description: 'Resolve a recorded conflict as its author or an administrator.', input: object({ opId: hash, resolution: text, events }, ['opId']) },
        { name: 'applyFrom', description: 'Apply the writes another topic of this domain staged for this operation (a machine command\'s)', input: object({ topic: text }, ['topic']) },
      ],
      queries: [
        { name: 'sql', description: 'Execute a read-only SQL query.', input: object({ sql: text, params, format: { type: 'string', enum: ['rows', 'objects'] } }, ['sql']) },
        { name: 'tables', description: 'List user tables and views.', input: object({}) },
        { name: 'schema', description: 'Inspect schema objects, roots and active write policies.', input: object({}) },
        { name: 'audit', description: 'Read the persisted SQL audit trail.', input: object({ table: text, opId: hash, limit: { type: 'integer', minimum: 1, maximum: 500 } }) },
        { name: 'conflicts', description: 'Read recorded conflicts, optionally by exact operation identity.', input: object({ opId: hash, unresolvedOnly: boolean }) },
      ],
    };
  },
};

export const sqlDatabase = componentProgram(sqlDatabaseComponent);
export default sqlDatabase;
