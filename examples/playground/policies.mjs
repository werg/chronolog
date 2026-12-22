import { createLiveView } from '@chronolog/peer-session'
import { initializeSeats, seatHolder } from '../seat-log.mjs'

// The UI shows milliseconds relative to the beginning of the experiment.
export const start = 10_000
export const admissionQuery = {
  strict: 'SELECT holder IS NULL AS allowed FROM seats',
  waitlist: 'SELECT 1 AS allowed FROM seats',
}

export function initializePolicy(app, policy) {
  return initializeSeats(app, start + 1, admissionQuery[policy])
}

export function reservationView(app) {
  return createLiveView(app, async view => {
    const holder = await seatHolder(view)
    const { rows } = /** @type {{ rows: { name: string }[] }} */ (await view.query('seats', {
      query: 'sql', arguments: { sql: 'SELECT name FROM waitlist ORDER BY name', format: 'objects' },
    }))
    const { events } = await view.readEvents({ topics: ['seats'] })
    const requests = events.filter(event => event.command === 'exec').map(event => ({
      id: event.opId, name: /** @type {{ arguments: { statements: { params: string[] }[] } }} */ (event.payload).arguments.statements[0].params[0],
      // A rejection reason reads 'code: detail'; the table shows the code.
      time: /** @type {number} */ (event.authorTimeMs) - start, outcome: event.reason?.split(':')[0] ?? event.outcome,
    }))
    return { holder, waitlist: rows.map(row => row.name), requests, root: view.stateRoot }
  }, { signal: app.signal })
}
