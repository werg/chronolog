import { openDb } from 'chronolog:sqlite';

/**
 * The one way a standard program opens its `chronolog:sqlite` database: open `dbRoot` (null or
 * empty: a new database), run `fn(db)`, always close; with `{ commit: true }` also commit and
 * return `{ value, dbRoot }`.
 */
export function withDb(dbRoot, fn, options) {
  const db = openDb(dbRoot || null);
  try {
    const value = fn(db);
    if (options && options.commit === true) return { value, dbRoot: db.commit() };
    return value;
  } finally {
    db.close();
  }
}

/** Query result rows as `{ column: value }` objects. */
export function rowsToObjects(res) {
  return (res.rows || []).map(row => {
    const obj = {};
    for (let i = 0; i < res.columns.length; i++) obj[res.columns[i]] = row[i];
    return obj;
  });
}
