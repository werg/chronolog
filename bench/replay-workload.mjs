// One identical, untimed setup and correctness assertion for every storage backend.
// A page log's domain folds in authored order: a fact authored before facts this device already
// folded makes it refold from that place. The workload measures how long an observer takes, from
// receiving one such fact, to answer a query that includes it, and what it writes to its store.
import { admitAs, createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore } from '@chronolog/peer-session'
import { seedStandardModules } from '@chronolog/peer-session/kernel'

function countWrites(store) {
  const size = value => value?.byteLength ?? 0
  let bytes = 0
  const wrapper = new Proxy(store, { get(target, key) {
    const method = target[key]
    if (typeof method !== 'function') return method
    if (!['put', 'putMany', 'putAllIfEmpty', 'compareAndSwap', 'conditionalBatch', 'putStreamIfEmpty'].includes(/** @type {string} */ (key)))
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

const COUNT = { query: 'sql', arguments: { sql: 'SELECT count(*) AS n FROM journal', format: 'objects' } }
const INSERT = { command: 'exec', arguments: { statements: ['INSERT INTO journal VALUES(1)'] } }

/** `makeRuntime`: fresh `LogApplicationSession.open` options per device (a browser passes its sandbox and builtins). */
export async function replayWorkload({ length, repeats, makeRuntime = () => ({}), makeStore, begin, end }) {
  const results = []
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const distances = [0, Math.ceil(length / 2), length]
  const owner = createLogIdentity(), authors = distances.map(() => createLogIdentity())
  // Nothing is ever final ('none'), so a fact authored in the past is never refused as late
  const genesis = await createLog(host, {
    creator: owner, finality: 'none',
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['journal'] }],
    initialAuthority: authors.flatMap(a => admitAs(a.publicKeyHex, 'writer')),
  })
  const open = (identity, store) => LogApplicationSession.open({ ...makeRuntime(), host, genesis, identity, store, syncIntervalMs: 0 })
  // Author times count from just after the binding: an insert at slot i is authored at t0 + i
  let t0 = 0
  async function write(app, time, command, input) {
    const op = await app.write('journal', command, input, { authorTimeMs: t0 + time })
    if ((await op.materialized()).outcome !== 'accepted') throw Error('SQL fixture rejected')
    return op.id
  }
  const base = await open(owner, new MemoryBytesStore())
  try {
    await base.sync()
    const imports = await seedStandardModules(base.cas)
    const bound = await base.session.bindTopic({ domain: 'app', topic: 'journal', module: imports['chronolog/sql'], imports })
    if (!bound.ok) throw Error('bind failed: ' + bound.code)
    t0 = Date.now() + 1
    await write(base, 1, 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE journal(value INTEGER)'] } })
    await base.sync()
    // Each late fact is written by an offline author: the service never sees it
    const incoming = new Map()
    for (const [index, distance] of distances.entries()) {
      const author = await open(authors[index], new MemoryBytesStore())
      try {
        await author.sync()
        // Fold the table once while online, so the program and its content are on the device
        if (/** @type {{ rows: { n: number }[] }} */ (await author.query('journal', COUNT)).rows[0].n !== 0) throw Error('Wrong author state')
        author.setOnline(false)
        const id = await write(author, 3 + 2 * (length - distance), 'exec', INSERT)
        incoming.set(distance, { id, given: await author.session.peerEntries('app', [id]) })
      } finally { await author.close() }
    }
    for (let i = 0; i < length; i++) await write(base, 4 + 2 * i, 'exec', INSERT)
    await base.sync()
    for (let run = 0; run < repeats; run++) {
      for (let slot = 0; slot < distances.length; slot++) {
        const distance = distances[(slot + run) % distances.length]
        const { store, close } = await makeStore()
        const meter = countWrites(store)
        const observer = await open(createLogIdentity(), meter.wrapper)
        try {
          await observer.sync()
          observer.setOnline(false)
          const { id, given } = incoming.get(distance)
          const before = meter.written()
          await begin()
          let elapsed, memory
          try {
            const start = performance.now()
            const { accepted } = await observer.session.ingestPeerEntries('app', given.entries.map((/** @type {{ entry: Uint8Array }} */ e) => e.entry), { keys: given.keys })
            if (!accepted.includes(id)) throw Error('Late fact not accepted')
            const rows = /** @type {{ rows: any[] }} */ (await observer.query('journal', COUNT)).rows
            elapsed = performance.now() - start
            if (rows[0].n !== length + 1) throw Error('Wrong query result')
          } finally { memory = await end() }
          results.push({ run, length, replayDistance: distance, queryReadyMs: elapsed,
            logicalBytesWritten: meter.written() - before, ...memory })
        } finally { await observer.close(); await close() }
      }
    }
    return results
  } finally { await base.close() }
}
