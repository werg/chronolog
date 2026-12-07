import console from 'node:console'
import process from 'node:process'
import { pathToFileURL } from 'node:url'
import { createApplicationSession } from '@chronolog/peer-session'
import { openNativeDevice } from '@chronolog/peer-session/native'

function describe(receipt) {
  return { order: [receipt.authorTimestampMs, receipt.author, receipt.opId],
    outcome: receipt.materialized?.outcome ?? null, reason: receipt.materialized?.rejectionCode ?? null }
}

export async function inspectReservation(session, operationId, seatId = 1) {
  const receipt = await session.inspectOperation(operationId)
  if (!receipt.stored) throw Error('Reservation operation is absent from this device')
  const { value } = await session.query('seats.sql', {
    sql: 'SELECT holder, reservation FROM seats WHERE id = ?', params: [seatId], format: 'objects',
  })
  const seat = value.rows[0]
  if (!seat) throw Error('Unknown seat')
  return { operation: describe(receipt), seat,
    winningOperation: seat.reservation ? describe(await session.inspectOperation(seat.reservation)) : null }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [path, logId, operationId] = process.argv.slice(2)
  if (!operationId) throw Error('Usage: inspect-reservation.mjs device.sqlite logId operationId')
  const device = await openNativeDevice({ path })
  try {
    const session = await createApplicationSession({ device, logId })
    try { console.log(JSON.stringify(await inspectReservation(session, operationId), null, 2)) }
    finally { await session.close() }
  } finally { await device.close() }
}
