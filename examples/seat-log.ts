import type { LogApplicationSession, LogOperation } from '@chronolog/peer-session'

export const seatTopics = { seats: { module: 'chronolog/sql' } } as const

interface SeatRowResult {
  readonly rows: readonly { readonly holder: string | null }[]
}

export async function initializeSeats(
  app: LogApplicationSession,
  authorTimeMs: number,
  admission = 'SELECT holder IS NULL AS allowed FROM seats',
): Promise<LogOperation> {
  const operation = await app.write('seats', 'migrate', {
    command: 'migrate',
    arguments: {
      statements: [
        'CREATE TABLE seats(id INTEGER PRIMARY KEY, holder TEXT)',
        'INSERT INTO seats VALUES(1, NULL)',
        'CREATE TABLE waitlist(name TEXT PRIMARY KEY)',
        'CREATE VIEW admission AS ' + admission,
      ],
    },
  }, { authorTimeMs })
  const result = await operation.materialized()
  if (result.outcome !== 'accepted') throw new Error(result.rejectionCode ?? 'seat initialization rejected')
  return operation
}

export async function reserveSeat(
  app: LogApplicationSession,
  name: string,
  authorTimeMs: number,
): Promise<LogOperation> {
  const operation = await app.write('seats', 'exec', {
    command: 'exec',
    arguments: {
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

export async function seatHolder(
  view: { query<T = unknown>(topic: string, input: unknown): Promise<T> },
): Promise<string | null> {
  const result = await view.query<SeatRowResult>('seats', { query: 'sql', arguments: { sql: 'SELECT holder FROM seats', format: 'objects' } })
  return result.rows[0]?.holder ?? null
}
