import { createLiveView, type LogApplicationSession, type LogOperation } from '@chronolog/peer-session'
import { initializeSeats, seatHolder } from '../seat-log.ts'

// The UI shows milliseconds relative to the beginning of the experiment.
export const start = 10_000
export const admissionQuery = {
  strict: 'SELECT holder IS NULL AS allowed FROM seats',
  waitlist: 'SELECT 1 AS allowed FROM seats',
} as const

export type PolicyName = keyof typeof admissionQuery

export interface ReservationRequest {
  readonly id: string
  readonly name: string
  readonly time: number
  readonly outcome: string
}

export interface ReservationSnapshot {
  readonly holder: string | null
  readonly waitlist: readonly string[]
  readonly requests: readonly ReservationRequest[]
  readonly root: string
}

export function initializePolicy(app: LogApplicationSession, policy: PolicyName): Promise<LogOperation> {
  return initializeSeats(app, start + 1, admissionQuery[policy])
}

export function reservationView(app: LogApplicationSession) {
  return createLiveView<ReservationSnapshot>(app, async view => {
    const holder = await seatHolder(view)
    const { rows } = await view.query<{ rows: readonly { readonly name: string }[] }>('seats', {
      query: 'sql',
      arguments: { sql: 'SELECT name FROM waitlist ORDER BY name', format: 'objects' },
    })
    const { events } = await view.readEvents({ topics: ['seats'] })
    const requests: ReservationRequest[] = events.filter(event => event.command === 'exec').map(event => {
      const payload = event.payload as { arguments: { statements: readonly { params: readonly string[] }[] } }
      return {
        id: event.opId,
        name: payload.arguments.statements[0]?.params[0] ?? '',
        // A rejection reason reads 'code: detail'; the table shows the code.
        time: (event.authorTimeMs ?? start) - start,
        outcome: event.reason?.split(':')[0] ?? event.outcome,
      }
    })
    return { holder, waitlist: rows.map(row => row.name), requests, root: view.stateRoot }
  }, { signal: app.signal })
}
