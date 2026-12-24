/** A row of one log counts in another (docs/SHOWN.md §2). */
import assert from 'node:assert/strict'
import console from 'node:console'
import { createLogIdentity } from '@chronolog/peer-session'
import { bind, closeAll, newLog, openLog, soon } from './logs.mjs'

const bank = createLogIdentity(), shop = createLogIdentity()
try {
  // A log that keeps payments, each under a key of its own
  const payments = await openLog(await newLog(bank, ['payments']), bank)
  await bind(payments, 'payments', `export default {
    reduce(state, tx) { return { ok: true, state: { ...state, [tx.payload.id]: tx.payload } } },
  }`)
  await payments.write('payments', 'pay', { id: 'p-7f3a', order: 41, amount: 20 })

  // A shop. Its owner says once whose word counts, and calls that log "bank"
  const orders = await openLog(await newLog(shop, ['orders']), shop)
  await bind(orders, 'orders', `export default {
    reduce(state, tx) {
      const same = (a, b) => JSON.stringify(a) === JSON.stringify(b), { rows } = (tx.shown || []).find(s => s.of === 'bank') || { rows: [] }
      // Whoever wrote this chose the rows. So look which ones they are, and that the payment is taken here: then it counts once
      const paid = rows.find(({ path, taken }) => path.length === 3 && path[1] === 'payments' && same(taken, ['topic', 'orders']))
      if (!paid) return { ok: false, code: 'no_payment' }
      const says = name => rows.find(({ path }) => same(path, [...paid.path, name]))?.value
      return { ok: true, state: { ...state, [says('order')]: { paid: says('amount') } } }
    },
    query(state) { return state },
  }`)
  await orders.setSource('bank', { logId: payments.logId, domain: 'app', topics: ['payments'] }, { for: 'app' })

  // Anybody who may read the payment shows it: these rows, one short proof, and the signatures under it
  const payment = ['topic', 'payments', 'p-7f3a']
  const rows = [{ path: payment, taker: ['topic', 'orders'] }, { path: [...payment, 'order'], taker: null }, { path: [...payment, 'amount'], taker: null }]
  const shown = await soon(() => payments.show('app', rows, { as: 'bank' }), 'the payment is final and signed')
  const paid = async () => (await (await orders.submit({ updates: [{ topic: 'orders', command: 'paid', input: null }], shown })).materialized())
  assert.equal((await paid()).outcome, 'accepted')
  assert.deepEqual(await orders.query('orders', null), { 41: { paid: 20 } })
  console.log('Order 41 is paid')

  // The same payment again
  assert.equal((await paid()).rejectionCode, 'shown:taken')
  console.log('and no other with the same payment')
} finally {
  await closeAll()
}
