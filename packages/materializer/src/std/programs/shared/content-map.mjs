import { count, createEmpty, get, mutate, range } from 'chronolog:prolly';

/**
 * The content that the rows of a database name, which the program's state names beside the database, as `{ map: { profile, hash }, recent }`. A state is
 * complete with what it leads to, and nobody looks into tables for that: whoever starts from a checkpoint, copies a log or drops what is no longer needed goes
 * by the state. The map (`chronolog:prolly`) says by `<hash>/<who names it>` how many times, so a device also finds one content without reading the others.
 * What writes named lately stands in `recent`, `[content, who, times]`, and gets into the map together. So most writes neither read nor write the map.
 */
const PROFILE = 'chronolog-content-map/v1';
/** So many stand beside the map at most (also in `contentToEnter`, records/src/content-refs.ts). */
const RECENT = 32;
const REF = /cas:sha256-([0-9a-f]{64})/g;

/** Calls `each` with the hash of all content that `cell` names: `cas:sha256-` references, and what descriptions of files in JSON name. */
function eachNamed(cell, each) {
  if (typeof cell !== 'string') return;
  for (const [, hash] of cell.matchAll(REF)) each(hash);
  if (!cell.includes('"profile"')) return;
  const scan = item => {
    if (item === null || typeof item !== 'object') return;
    const hash = item.profile === 'authored-content-v1' ? item.id : item.profile === 'chronolog-blob-v2' ? item.hash : null;
    if (typeof hash === 'string' && /^[0-9a-f]{64}$/.test(hash)) each(hash);
    for (const child of Object.values(item)) scan(child);
  };
  try { scan(JSON.parse(cell)); } catch { /* plain text */ }
}

/**
 * `content` after `changes`, `[who, times, cell]` each: so many times more, or less, does `who` name what is in `cell`. Null when nothing is named.
 * Content that is new there has to be declared by the write (its `input` names it, or its `content`), or it ends as `content:undeclared`.
 */
export function nameContent(content, changes, input) {
  const by = new Map(), told = new Set(), add = (hash, who, times) => { const key = hash + '/' + who; by.set(key, (by.get(key) ?? 0) + times); };
  for (const [ref, who, times] of content?.recent ?? []) { told.add(ref.slice(-64)); add(ref.slice(-64), who, times); }
  for (const [who, times, cell] of changes) eachNamed(cell, hash => { add(hash, who, times); });
  for (const [key, times] of by) if (times === 0) by.delete(key);
  eachNamed(JSON.stringify(input), hash => { told.add(hash); });
  // What is no longer named goes from the map at once. And only the map can tell whether content that the input doesn't name was named before, or nobody declared it
  if (by.size > RECENT || [...by].some(([key, times]) => times < 0 || !told.has(key.slice(0, 64)))) return named(merged(content?.map, by), []);
  return named(content?.map, [...by].sort(([a], [b]) => a < b ? -1 : 1).map(([key, times]) => ['cas:sha256-' + key.slice(0, 64), key.slice(65), times]));
}

const named = (map, recent) => map || recent.length > 0 ? { ...(map ? { map } : {}), recent } : null;

/** `map` with what `by` says of each key. */
function merged(map, by) {
  const root = map ? 'cas:sha256-' + map.hash : null, ops = [];
  for (const [key, more] of by) {
    const times = (root === null ? 0 : parseInt(get(root, key) ?? '0', 10)) + more;
    if (times > 0) ops.push({ type: 'set', key, value: times + ' cas:sha256-' + key.slice(0, 64) });
    else ops.push({ type: 'delete', key });
  }
  return changed(map, ops);
}

function changed(map, ops) {
  if (ops.length === 0) return map;
  const next = mutate(map ? 'cas:sha256-' + map.hash : createEmpty({ keyMode: 'order-keyed', domain: 'chronolog/content/v1' }), ops);
  return count(next) === 0 ? undefined : { profile: PROFILE, hash: next.slice('cas:sha256-'.length) };
}

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** @type {[string, string, [number, string][]][]} */
const OPS = [['ins', 'INSERT', [[1, 'NEW']]], ['upd', 'UPDATE', [[-1, 'OLD'], [1, 'NEW']]], ['del', 'DELETE', [[-1, 'OLD']]]];

/** `columns` as a state keeps them (`{ table: [column, …] }`), or null if they can't be. */
export function contentColumns(columns) {
  if (columns === null || typeof columns !== 'object' || Array.isArray(columns)) return null;
  const out = {};
  for (const table of Object.keys(columns).sort()) {
    const names = columns[table];
    if (!NAME.test(table) || /^(_rls_|_chronolog_|sqlite_|chronolog_)/i.test(table) || !Array.isArray(names) || names.length === 0 || !names.every(name => typeof name === 'string' && NAME.test(name))) return null;
    out[table] = [...new Set(names)].sort();
  }
  return out;
}

/**
 * `state` with its content (`content`, `contentColumns`) as the tables of `db` have it at the end of a write, before its commit. `columns`: whose values
 * name content from now on. `input`: the write's. Triggers note what a write changes in them; only a table that is new here is read. One that was dropped is let go.
 */
export function withContent(db, state, columns, input) {
  const { content = null, contentColumns: before = {}, ...rest } = state, tables = [...new Set([...Object.keys(before), ...Object.keys(columns)])];
  if (tables.length === 0) return rest;
  /** By trigger, the table it stands on now. */
  const on = new Map(db.query("SELECT name, tbl_name FROM sqlite_master WHERE type = 'trigger' AND substr(name, 1, 13) = '_rls_content_'", []).rows);
  const after = {}, changes = [], followed = new Set(), gone = [];
  for (const table of tables) {
    const wanted = columns[table], stands = on.get('_rls_content_' + table + '_ins');
    if (wanted !== undefined && stands !== undefined && stands !== table) throw new Error('CONTENT_TABLE_RENAMED:' + table + ' is ' + stands + ' now: say in `content` which table names content');
    const there = wanted !== undefined && db.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", [table]).rows.length > 0;
    if (wanted !== undefined && !there && before[table] === undefined) throw new Error('CONTENT_TABLE_UNKNOWN:' + table);
    if (there) after[table] = wanted;
    if (there && stands === table && JSON.stringify(before[table]) === JSON.stringify(wanted)) { followed.add(table); continue; }
    // Not followed until now, or dropped or made anew in this write
    if (before[table] !== undefined) gone.push('/' + table);
    for (const [op] of OPS) db.exec('DROP TRIGGER IF EXISTS "_rls_content_' + table + '_' + op + '"', [], { mode: 'admin' });
    if (!there) continue;
    db.exec('CREATE TABLE IF NOT EXISTS _rls_content (tbl TEXT NOT NULL, times INTEGER NOT NULL, cell TEXT NOT NULL)', [], { mode: 'admin' });
    for (const [op, sql, rows] of OPS) {
      const notes = rows.flatMap(([times, row]) => wanted.map(c => "INSERT INTO _rls_content SELECT '" + table + "', " + times + ', ' + row + '."' + c + '" WHERE ' + row + '."' + c + '" IS NOT NULL' +
        (rows.length === 2 ? ' AND OLD."' + c + '" IS NOT NEW."' + c + '"' : '') + '; '));
      db.exec('CREATE TRIGGER "_rls_content_' + table + '_' + op + '" AFTER ' + sql + ' ON "' + table + '" BEGIN ' + notes.join('') + 'END', [], { mode: 'admin' });
    }
    for (const row of db.query('SELECT ' + wanted.map(c => '"' + c + '"').join(', ') + ' FROM "' + table + '"', []).rows) for (const cell of row) changes.push([table, 1, cell]);
  }
  if (Object.keys(before).length > 0) {
    const noted = db.query('SELECT tbl, times, cell FROM _rls_content ORDER BY rowid', []).rows;
    if (noted.length > 0) db.exec('DELETE FROM _rls_content', [], { mode: 'admin' });
    changes.push(...noted.filter(([table]) => followed.has(table)));
  }
  let left = content;
  if (left !== null && gone.length > 0) {
    const { map, recent } = left;
    left = named(map && changed(map, range('cas:sha256-' + map.hash).flatMap(({ key }) => gone.includes(key.slice(64)) ? [{ type: 'delete', key }] : [])), recent.filter(([, who]) => !gone.includes('/' + who)));
  }
  const next = nameContent(left, changes, input);
  return { ...rest, ...(Object.keys(after).length === 0 ? {} : { contentColumns: after }), ...(next === null ? {} : { content: next }) };
}
