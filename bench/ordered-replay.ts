// How long a device takes to fold one fact that arrives late in authored order: appended after
// everything it holds ("append"), or authored halfway through ("halfway", so half the domain refolds).
//   node bench/ordered-replay.ts [priorInserts=32] [repeats=5]
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.ts'
import assert from 'node:assert/strict'
import { cpus } from 'node:os'
import process from 'node:process'
import {
  admitAs,
  createLog,
  createLogIdentity,
  LogApplicationSession,
  LogService,
  MemoryBytesStore,
  type LogPrincipalIdentity,
} from '@chronolog/peer-session'
import { seedStandardModules } from '@chronolog/peer-session/kernel'

interface CountResult {
  readonly rows: readonly { readonly n: number }[]
}

const length = Number(process.argv[2] ?? 32)
const repeats = Number(process.argv[3] ?? 5)
if (![length, repeats].every(n => Number.isSafeInteger(n) && n > 0)) throw new Error('Use positive integer counts')
const COUNT = { query: 'sql', arguments: { sql: 'SELECT count(*) AS n FROM journal', format: 'objects' } }
const INSERT = { command: 'exec', arguments: { statements: ['INSERT INTO journal VALUES(1)'] } }
const samples: Record<'append' | 'halfway', number[]> = { append: [], halfway: [] }

for (let run = 0; run < repeats; run++) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const tailAuthor = createLogIdentity()
  const lateAuthor = createLogIdentity()
  // Nothing is ever final ('none'), so a fact authored in the past is never refused as late
  const genesis = await createLog(host, {
    creator: owner,
    finality: 'none',
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['journal'] }],
    initialAuthority: [tailAuthor, lateAuthor].flatMap(a => admitAs(a.publicKeyHex, 'writer')),
  })
  const open = (identity: LogPrincipalIdentity) => LogApplicationSession.open({ host, genesis, identity, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const base = await open(owner)
  const peers: LogApplicationSession[] = [base]
  try {
    await base.sync()
    const imports = await seedStandardModules(base.cas)
    const sqlModule = imports['chronolog/sql']
    assert.ok(sqlModule, 'chronolog/sql module missing')
    assert.ok((await base.session.bindTopic({ domain: 'app', topic: 'journal', module: sqlModule, imports })).ok)
    const t0 = Date.now() + 1
    async function write(peer: LogApplicationSession, time: number, command: string, input: unknown) {
      const op = await peer.write('journal', command, input, { authorTimeMs: t0 + time })
      assert.equal((await op.materialized()).outcome, 'accepted')
      return op
    }
    await write(base, 1, 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE journal(value INTEGER)'] } })
    await base.sync()
    // Two writers fold the schema, then go offline: the service never sees their inserts
    const [tail, late] = [await open(tailAuthor), await open(lateAuthor)]
    peers.push(tail, late)
    for (const peer of [tail, late]) {
      await peer.sync()
      assert.equal((await peer.query('journal', COUNT) as CountResult).rows[0]?.n, 0)
      peer.setOnline(false)
    }
    const last = await write(tail, length * 2 + 3, 'exec', INSERT)
    const middle = await write(late, Math.floor(length / 2) * 2 + 3, 'exec', INSERT)
    for (let i = 1; i <= length; ++i) await write(base, i * 2 + 2, 'exec', INSERT)
    await base.sync()
    // Both destinations start from the same folded history. Use independent destination sessions
    // so one measured fold cannot change the other's input.
    const order: readonly (readonly ['append' | 'halfway', LogApplicationSession, string])[] = run % 2
      ? [['halfway', late, middle.id], ['append', tail, last.id]]
      : [['append', tail, last.id], ['halfway', late, middle.id]]
    for (const [label, author, id] of order) {
      const { entries, keys } = await author.session.peerEntries('app', [id])
      assert.equal(entries.length, 1)
      const observer = await open(createLogIdentity())
      try {
        await observer.sync()
        observer.setOnline(false)
        const start = performance.now()
        const { accepted } = await observer.session.ingestPeerEntries('app', entries.map(e => e.entry), { keys })
        assert.ok(accepted.includes(id))
        const rows = (await observer.query('journal', COUNT) as CountResult).rows
        samples[label].push(performance.now() - start)
        assert.equal(rows[0]?.n, length + 1)
      } finally {
        await observer.close()
      }
    }
  } finally {
    await Promise.all(peers.map(peer => peer.close()))
  }
}
console.log(JSON.stringify({
  node: process.version,
  cpu: cpus()[0]?.model ?? 'unknown',
  priorInserts: length,
  laterExistingInserts: { append: 0, halfway: length - Math.floor(length / 2) },
  milliseconds: samples,
}, null, 2))
