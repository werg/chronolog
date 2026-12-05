// One identical, untimed setup and correctness assertion for every storage backend.
import { createApplicationSession, createLogGenesis, openApplicationDevice, MemoryBytesStore } from '@chronolog/peer-session'

function countWrites(store) {
  const size = value => value?.byteLength ?? 0
  let bytes = 0
  const wrapper = new Proxy(store, { get(target, key) {
    const method = target[key]
    if (typeof method !== 'function') return method
    if (!['put', 'putMany', 'putAllIfEmpty', 'compareAndSwap', 'conditionalBatch', 'putStreamIfEmpty'].includes(key))
      return method.bind(target)
    if (key === 'putStreamIfEmpty') return async (entries, ...rest) => {
      let staged = 0
      async function* count() {
        for await (const entry of entries) { staged += size(entry.value); yield entry }
      }
      const result = await method.call(target, count(), ...rest)
      if (result) bytes += staged
      return result
    }
    return async (...args) => {
      const result = await method.apply(target, args)
      if (key === 'put') bytes += size(args[1])
      if (key === 'putMany' || (key === 'putAllIfEmpty' && result))
        for (const entry of args[0]) bytes += size(entry.value)
      if (key === 'conditionalBatch' && result)
        for (const entry of args[1]) bytes += size(entry.value)
      if (key === 'compareAndSwap' && result) bytes += size(args[2])
      return result
    }
  } })
  return { wrapper, written: () => bytes }
}

export async function replayWorkload({ length, repeats, runtime = {}, makeStore, begin, end }) {
  const results = []
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const log = await createLogGenesis({ privateLog: false, creator: { publicKey: device.identity.publicKey,
    wrapKey: device.wrapKey.publicKey, administrator: true, reader: true, writer: true }, topics: { journal: { module: 'chronolog/sql' } } })
  const options = { ...runtime, genesis: log.genesisBytes, casNodes: log.casNodes }
  const base = await createApplicationSession({ ...options, device })
  const sql = { command: 'exec', arguments: { statements: ['INSERT INTO journal VALUES(1)'] } }
  async function write(session, time, input) {
    const op = await session.submit({ authorTimestampMs: BigInt(time), updates: [{ topic: 'journal', input }] })
    if ((await op.materialized()).outcome !== 'accepted') throw Error('SQL fixture rejected')
    return op.id
  }
  try {
    await write(base, 1, { command: 'migrate', arguments: { statements: ['CREATE TABLE journal(value INTEGER)'] } })
    const schema = await base.exportFacts()
    for (let i = 0; i < length; i++) await write(base, 4 + 2 * i, sql)
    const history = await base.exportFacts()
    const distances = [0, Math.ceil(length / 2), length]
    const incoming = new Map()
    for (const distance of distances) {
      const signer = await openApplicationDevice({ create: true, store: new MemoryBytesStore(),
        managedSigner: device.identity, managedWrapKey: device.wrapKey })
      const author = await createApplicationSession({ ...options, device: signer })
      try {
        await author.mergeFacts(schema)
        const id = await write(author, 3 + 2 * (length - distance), sql)
        incoming.set(distance, { id, facts: await author.exportFactsById('public', [id]) })
      } finally { await author.close(); await signer.close() }
    }
    for (let run = 0; run < repeats; run++) {
      for (let slot = 0; slot < distances.length; slot++) {
        const distance = distances[(slot + run) % distances.length]
        const { store, close } = await makeStore()
        const meter = countWrites(store)
        const observer = await openApplicationDevice({ create: true, store: meter.wrapper })
        const session = await createApplicationSession({ ...options, device: observer })
        try {
          await session.mergeFacts(history)
          const { id, facts } = incoming.get(distance)
          const before = meter.written()
          await begin()
          let elapsed, memory
          try {
            const start = performance.now()
            await session.mergeFacts(facts)
            await session.waitOperation(id, 'materialized')
            const { value } = await session.query('journal.sql', { sql: 'SELECT count(*) FROM journal' })
            elapsed = performance.now() - start
            if (value.rows[0][0] !== length + 1) throw Error('Wrong query result')
          } finally { memory = await end() }
          results.push({ run, length, replayDistance: distance, queryReadyMs: elapsed,
            logicalBytesWritten: meter.written() - before, ...memory })
        } finally { await session.close(); await observer.close(); await close() }
      }
    }
    return results
  } finally { await base.close(); await device.close() }
}
