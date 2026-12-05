// Both experiments execute identical reservation bytes. Only this SQL view in the
// signed schema migration differs between the two independent histories.
export const admissionQuery = {
  strict: 'SELECT holder IS NULL AS allowed FROM seats',
  waitlist: 'SELECT 1 AS allowed FROM seats',
}
export async function initializePolicy(session, policy) {
  const operation = await session.submit({ authorTimestampMs: 1n, updates: [{
    topic: 'seats', input: { command: 'migrate', arguments: { statements: [
      'CREATE TABLE seats(id INTEGER PRIMARY KEY, holder TEXT)',
      'INSERT INTO seats VALUES(1, NULL)',
      'CREATE TABLE waitlist(name TEXT PRIMARY KEY)',
      'CREATE VIEW admission AS ' + admissionQuery[policy],
    ] } },
  }] })
  const result = await operation.materialized()
  if (result.outcome !== 'accepted') throw new Error(result.rejectionCode)
}

export async function requestSeat(session, name, time) {
  const operation = await session.submit({ authorTimestampMs: BigInt(time), updates: [{
    topic: 'seats', input: { command: 'exec', arguments: {
      preconditions: [{ sql: 'SELECT allowed FROM admission', code: 'already_reserved' }],
      statements: [
        { sql: 'INSERT INTO waitlist SELECT ? FROM seats WHERE holder IS NOT NULL', params: [name] },
        { sql: 'UPDATE seats SET holder = ? WHERE holder IS NULL', params: [name] },
      ],
    } },
  }] })
  await operation.materialized()
  return operation
}
