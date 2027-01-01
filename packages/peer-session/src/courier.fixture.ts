import type * as OutboxPending from './outbox-pending.js'

/** Whether a session's own courier is held, so that a test delivers and takes back messages itself. For `vi.mock('./outbox-pending.js', ...)`. */
export const courier = { held: true }
export const withHeldCourier = (real: typeof OutboxPending): typeof OutboxPending => ({
  ...real,
  hasPendingOutbox: app => ({ ...real.hasPendingOutbox(app), ...courier.held ? { ownDue: false, otherDelayMs: null, ackDue: false } : {} }),
})
