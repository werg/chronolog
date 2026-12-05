import assert from 'node:assert/strict'
import { cpus } from 'node:os'
import process from 'node:process'
import { createApplicationSession, MemoryBytesStore, openApplicationDevice } from '@chronolog/peer-session'
import { openLocalLog } from '../examples/local-log.mjs'

const length = Number(process.argv[2] ?? 32), repeats = Number(process.argv[3] ?? 5)
if (![length, repeats].every(n => Number.isSafeInteger(n) && n > 0)) throw new Error('Use positive integer counts')
const samples = { append: [], halfway: [] }
for (let run = 0; run < repeats; run++) {
  const [base, tail, late] = await openLocalLog({ topics: { journal: { module: 'chronolog/sql' } } }, 3)
  try {
    async function write(peer, time, input) {
      const op = await peer.submit({ authorTimestampMs: BigInt(time), updates: [{ topic: 'journal', input }] })
      assert.equal((await op.materialized()).outcome, 'accepted')
      return op
    }
    await write(base, 1, { command: 'migrate', arguments: { statements: ['CREATE TABLE journal(value INTEGER)'] } })
    const schema = await base.exportFacts()
    for (const peer of [tail, late]) await peer.mergeFacts(schema)
    const insert = { command: 'exec', arguments: { statements: ['INSERT INTO journal VALUES(1)'] } }
    const last = await write(tail, length * 2 + 3, insert)
    const middle = await write(late, Math.floor(length / 2) * 2 + 3, insert)
    for (let i = 1; i <= length; ++i) await write(base, i * 2 + 2, insert)
    const history = await base.exportFacts({ includeGenesis: true })
    // Both destinations start from the same materialized history, including identical warm pages.
    // Use independent destination sessions so one measured merge cannot change the other's input.
    for (const [label, author, id] of (run % 2 ? [
      ['halfway', late, middle.id], ['append', tail, last.id],
    ] : [['append', tail, last.id], ['halfway', late, middle.id]])) {
      const fact = await author.exportFactsById('public', [id])
      assert.equal(fact.publicOps.length, 1)
      // Use a fresh clone of the base for each measured insertion.
      const observer = await createApplicationSession({
        genesis: history.genesisBytes, casNodes: history.casNodes,
        device: await openApplicationDevice({ create: true, store: new MemoryBytesStore() }),
      })
      try {
        await observer.mergeFacts(history)
        const start = performance.now()
        await observer.mergeFacts(fact)
        await observer.waitOperation(id, 'materialized')
        samples[label].push(performance.now() - start)
        const rows = await observer.query('journal.sql', { sql: 'SELECT count(*) FROM journal' })
        assert.equal(rows.value.rows[0][0], length + 1)
      } finally { await observer.close() }
    }
  } finally { await Promise.all([base.close(), tail.close(), late.close()]) }
}
console.log(JSON.stringify({ node: process.version, cpu: cpus()[0].model, priorInserts: length,
  laterExistingInserts: { append: 0, halfway: length - Math.floor(length / 2) }, milliseconds: samples }, null, 2))
