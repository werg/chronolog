export const seatTopics = { seats: { module: 'chronolog/sql' } }

export async function initializeSeats(session) {
  const operation = await session.submit({ authorTimestampMs: 1n, updates: [{
    topic: 'seats', input: { command: 'migrate', arguments: { statements: [
      'CREATE TABLE seats(id INTEGER PRIMARY KEY, holder TEXT, reservation TEXT)', 'INSERT INTO seats VALUES(1, NULL, NULL)',
    ] } },
  }] })
  const result = await operation.materialized()
  if (result.outcome !== 'accepted') throw new Error(result.rejectionCode)
}

export async function reserveSeat(session, name, authorTimestampMs) {
  const operation = await session.submit({ authorTimestampMs, updates: [{
    topic: 'seats', input: { command: 'exec', arguments: {
      preconditions: [{ sql: 'SELECT holder IS NULL FROM seats WHERE id = 1', code: 'already_reserved' }],
      statements: [{ sql: 'UPDATE seats SET holder = ?, reservation = op_id() WHERE id = 1', params: [name] }],
    } },
  }] })
  await operation.materialized()
  return operation
}

export async function seatHolder(session) {
  const result = await session.query('seats.sql', { sql: 'SELECT holder FROM seats WHERE id = 1', format: 'objects' })
  return result.value.rows[0].holder
}
