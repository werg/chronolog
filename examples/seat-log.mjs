export const seatTopics = { seats: { module: 'chronolog/sql' } }

export async function initializeSeats(app, authorTimeMs, admission = 'SELECT holder IS NULL AS allowed FROM seats') {
  const operation = await app.write('seats', 'migrate', {
    command: 'migrate', arguments: { statements: [
      'CREATE TABLE seats(id INTEGER PRIMARY KEY, holder TEXT)',
      'INSERT INTO seats VALUES(1, NULL)',
      'CREATE TABLE waitlist(name TEXT PRIMARY KEY)',
      'CREATE VIEW admission AS ' + admission,
    ] },
  }, { authorTimeMs })
  const result = await operation.materialized()
  if (result.outcome !== 'accepted') throw new Error(result.rejectionCode)
  return operation
}

export async function reserveSeat(app, name, authorTimeMs) {
  const operation = await app.write('seats', 'exec', {
    command: 'exec', arguments: {
      preconditions: [{ sql: 'SELECT allowed FROM admission', code: 'already_reserved' }],
      statements: [
        { sql: 'INSERT INTO waitlist SELECT ? FROM seats WHERE holder IS NOT NULL', params: [name] },
        { sql: 'UPDATE seats SET holder = ? WHERE holder IS NULL', params: [name] },
      ],
    },
  }, { authorTimeMs })
  await operation.materialized()
  return operation
}

export async function seatHolder(view) {
  const result = await view.query('seats', { query: 'sql', arguments: { sql: 'SELECT holder FROM seats', format: 'objects' } })
  return result.rows[0].holder
}
