import { componentProgram } from 'chronolog/reducer';
import { openDb } from 'chronolog:sqlite';
import { applyRls } from 'chronolog/rls';

import { contentColumns, withContent } from './shared/content-map.mjs';
import { rowsToObjects, withDb } from './shared/sqlite-db.mjs';
import { getOwn } from '../../../../canonical/src/own-key.ts';

export { rowsToObjects, withContent, withDb };

/**
 * Build a concise, self-describing chronolog:sqlite ES Module reducer with automatic
 * schema/tables/read-only SQL query introspection, permission checks, and write RLS.
 * A command with `needs: 'bind'` (or another word) is for whoever holds that: the log asks before the program runs.
 * `content`: by table, the columns whose values name content (`{ photos: ['image'] }`). It is kept as long as a row names it.
 */
export function defineSqlComponent(spec) {
  const commands = (spec && spec.commands) || {};
  const queries = (spec && spec.queries) || {};
  const setup = typeof (spec && spec.setup) === 'function' ? spec.setup : null;
  const policies = (spec && spec.policies) || null;
  const content = contentColumns((spec && spec.content) || {});
  if (content === null) throw new Error('SQL_CONTENT_COLUMNS_INVALID');
  for (const [name, entry] of Object.entries(commands)) {
    // A condition under a name that nobody reads would be none
    const unknown = typeof entry === 'object' && entry !== null ? Object.keys(entry).find(key => !['description', 'input', 'needs', 'reads', 'run'].includes(key)) : undefined;
    if (unknown !== undefined) throw new Error('SQL_COMMAND_INVALID: ' + name + '.' + unknown);
  }

  return {
    reduce(state, tx, ctx) {
      const cur = state && typeof state === 'object' ? state : { dbRoot: null, initialized: false };
      const input = tx.payload;
      if (!input || typeof input !== 'object' || Array.isArray(input)) {
        return { ok: false, code: 'invalid_input' };
      }
      const action = typeof input.action === 'string' ? input.action : null;
      const handler = action && Object.prototype.hasOwnProperty.call(commands, action) ? commands[action] : null;
      if (!handler) return { ok: false, code: 'unknown_action' };
      const db = openDb(cur.dbRoot ?? null);
      try {
        if (!cur.initialized) {
          if (setup) setup(db);
          if (policies) applyRls(db, policies);
        }
        const run = typeof handler === 'function' ? handler : handler.run;
        const out = run(db, input, tx, ctx);
        if (out && out.ok === false) return out;
        const next = withContent(db, cur, content, input);
        return {
          ok: true,
          state: { ...next, dbRoot: db.commit(), initialized: true },
          ...(out && Array.isArray(out.events) ? { events: out.events } : {}),
        };
      } catch (err) {
        if (err && err.__chronologReject === true) {
          return { ok: false, code: err.code || 'rejected', ...(err.detail !== undefined ? { detail: err.detail } : {}) };
        }
        const msg = String(err && err.message ? err.message : err);
        const rls = /rls_denied:[A-Za-z0-9_]+:(?:insert|update|delete)/.exec(msg);
        return { ok: false, code: rls ? rls[0] : 'sql:error', detail: msg };
      } finally {
        db.close();
      }
    },
    query(state, input, ctx) {
      const cur = state && typeof state === 'object' ? state : { dbRoot: null, initialized: false };
      const qObj = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
      const qName = typeof qObj.query === 'string' ? qObj.query : (typeof qObj.sql === 'string' ? 'sql' : null);
      if (qName && Object.prototype.hasOwnProperty.call(queries, qName)) {
        const qHandler = queries[qName];
        const run = typeof qHandler === 'function' ? qHandler : qHandler.run;
        return withDb(cur.dbRoot, db => run(db, qObj, ctx));
      }
      if (qName === 'sql' && typeof qObj.sql === 'string') {
        return withDb(cur.dbRoot, db => {
          const res = db.query(qObj.sql, Array.isArray(qObj.params) ? qObj.params : []);
          return qObj.format === 'objects' ? { columns: res.columns, rows: rowsToObjects(res) } : res;
        });
      }
      if (qName === 'tables') {
        return withDb(cur.dbRoot, db => {
          const res = db.query("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rls_%' ORDER BY name", []);
          return { dbRoot: cur.dbRoot, tables: res.rows.map(r => ({ name: r[0], type: r[1] })) };
        });
      }
      if (qName === 'schema') {
        return withDb(cur.dbRoot, db => {
          const res = db.query("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name", []);
          const objects = res.rows.map(r => ({ type: r[0], name: r[1], table: r[2], sql: r[3] }));
          const tables = [];
          for (const obj of objects) {
            if ((obj.type !== 'table' && obj.type !== 'view') || String(obj.name).startsWith('_rls_')) continue;
            let columns = [];
            try {
              const info = db.query('SELECT * FROM "' + String(obj.name).replace(/"/g, '""') + '" LIMIT 0', []);
              columns = Array.isArray(info.columns) ? info.columns.slice() : [];
            } catch { /* a table whose columns cannot be listed keeps none */ }
            tables.push({ name: obj.name, type: obj.type, owner: null, columns, rls: getOwn(policies, obj.name) ?? null });
          }
          return { dbRoot: cur.dbRoot, schemaVersion: 1, policies: policies || {}, allowUserDdl: false, userOwnedObjects: {}, tables, objects };
        });
      }
      return { dbRoot: cur.dbRoot, initialized: Boolean(cur.initialized) };
    },
    describe() {
      return {
        commands: Object.entries(commands).map(([name, entry]) => ({
          name,
          description: (entry && entry.description) || '',
          input: (entry && entry.input) || { type: 'object', properties: {} },
          ...(entry && entry.needs !== undefined ? { needs: entry.needs } : {}),
          ...(entry && entry.reads !== undefined ? { reads: entry.reads } : {}),
        })),
        queries: [
          ...Object.entries(queries).map(([name, entry]) => ({
            name,
            description: (entry && entry.description) || '',
            input: (entry && entry.input) || { type: 'object', properties: {} },
            ...(entry && entry.reads !== undefined ? { reads: entry.reads } : {}),
          })),
          // The built-in introspection queries, unless the application defines its own of that name.
          ...[
            { name: 'sql', description: 'Execute a read-only SQL query.', input: { type: 'object', properties: { sql: { type: 'string' }, params: { type: 'array', items: { anyOf: [{ type: 'string' }, { type: 'number' }, { type: 'boolean' }, { type: 'null' }] } }, format: { type: 'string', enum: ['rows', 'objects'] } }, required: ['sql'] } },
            { name: 'schema', description: 'Inspect SQLite-CAS schema tables and RLS policies.', input: { type: 'object', properties: {} } },
            { name: 'tables', description: 'List user tables and views.', input: { type: 'object', properties: {} } },
          ].filter(entry => !Object.prototype.hasOwnProperty.call(queries, entry.name)),
        ],
      };
    },
  };
}
export function defineSqlReducer(spec) {
  return componentProgram(defineSqlComponent(spec));
}
