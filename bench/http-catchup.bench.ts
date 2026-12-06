/**
 * Catch-up over sync-v3 HTTP: a fresh device of a private page's member pulls N notes from a
 * blind host with `connectHttpSync` and materializes them.
 *
 *   pnpm tsx bench/http-catchup.bench.ts
 *   pnpm tsx bench/http-catchup.bench.ts --sizes 1000,3000 --authors 3 --json bench/results/http-catchup.json
 *   pnpm tsx bench/http-catchup.bench.ts --tombstones 0.5   # half the envelopes are held but unservable
 *
 * The host is an in-process `createHttpSyncHandler` over memory maps that serves facts in digest
 * order (the order range reconciliation discovers them), not author-time order, so a client that
 * materializes each reply page on arrival rolls back and redoes earlier pages. Reports wall time,
 * ms per op, requests, and the session's rematerialize passes and reducer calls.
 *
 * `--tombstones f`: the host lists a fraction f of the envelopes as held but cannot serve them
 * (evicted, or covered by a checkpoint), like Tendriller's mailbox tombstones. The catch-up must
 * still converge, reporting them `unavailable`.
 */
import { performance } from 'node:perf_hooks'
import { writeFile } from 'node:fs/promises'
import { loadavg } from 'node:os'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from '../packages/peer-session/src/genesis.js'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createApplicationSession } from '../packages/peer-session/src/runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from '../packages/peer-session/src/wrap-keys.js'
import { createHttpSyncHandler, type BlindSyncStore, type HttpSyncEndpoint } from '../packages/peer-session/src/http-sync.js'
import { connectHttpSync, httpSyncFactId } from '../packages/peer-session/src/http-sync-link.js'
import { perfCounters, resetPerfCounters } from '../packages/canonical/src/perf.js'

const NOTES = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    db.exec('CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, subject TEXT NOT NULL, body TEXT NOT NULL)', [], { mode: 'admin' });
    const p = (tx.payload && tx.payload.arguments) || tx.payload || {};
    db.exec('INSERT INTO notes (id, subject, body) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body', [p.id, p.subject, p.body], { mode: 'admin' });
    return { ok: true, state: db.commit() };
  },
  query(state) {
    const db = openDb(state);
    if (db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='notes'").rows.length === 0) return 0;
    return db.query('SELECT count(*) FROM notes').rows[0][0];
  },
  describe() {
    return {
      commands: [{ name: 'set', description: 'set', input: { type: 'object', properties: { id: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' } }, required: ['id', 'subject', 'body'] } }],
      queries: [{ name: 'count', description: 'count', input: { type: 'object', properties: {} } }],
    };
  },
};
`

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const sizes = arg('sizes', '3000').split(',').map(Number)
const authorsCount = Number(arg('authors', '3'))
const tombstones = Number(arg('tombstones', '0'))
const jsonOut = process.argv.includes('--json') ? arg('json', 'http-catchup-results.json') : undefined

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

const results: unknown[] = []
console.log(`load average ${loadavg().map(x => x.toFixed(1)).join(' ')}`)
for (const n of sizes) {
  const people = await Promise.all(Array.from({ length: authorsCount + 1 }, () => member()))
  const [creator, ...rest] = people
  const created = await createLogGenesis({
    creator: { publicKey: creator!.identity.publicKey, wrapKey: creator!.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: rest.map(m => ({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, reader: true, writer: true })),
    privateLog: true,
    imports: { 'app/notes': NOTES },
    topics: { notes: { module: 'app/notes', initialState: null } },
  })
  const epochKeys = new Map([[0, created.epoch0Key!]])
  const open = async (who: Awaited<ReturnType<typeof member>>) => createApplicationSession({
    device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: who.identity, managedWrapKey: who.wrap }),
    genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
  })

  // The host: memory maps, served in digest order.
  const facts: Record<HttpSyncEndpoint, Map<string, Uint8Array>> = { control: new Map(), mailbox: new Map() }
  const unservable = new Set<string>()
  const cas = new Map<string, Uint8Array>()
  let requests = 0
  const store: BlindSyncStore = {
    listIds: scope => Promise.resolve([...facts[scope].keys()]),
    getFacts: (scope, ids) => Promise.resolve(ids.flatMap(id => facts[scope].has(id) && !unservable.has(id) ? [{ id, bytes: facts[scope].get(id)! }] : [])),
    async putFacts(scope, items, casPush) {
      let accepted = 0
      for (const item of items) {
        if (await httpSyncFactId(scope, item.bytes) !== item.id) continue
        if (!facts[scope].has(item.id)) { facts[scope].set(item.id, item.bytes); accepted++ }
      }
      for (const node of casPush) cas.set(node.hash, node.bytes)
      return { accepted }
    },
    getCasNodes: (_scope, hashes) => Promise.resolve(hashes.flatMap(hash => cas.has(hash) ? [{ hash, bytes: cas.get(hash)! }] : [])),
  }
  const handler = createHttpSyncHandler({ store })
  const fetchHost = ((input: string, init?: RequestInit) => { requests++; return handler(new Request(input, init)) }) as typeof fetch

  // N notes by `authorsCount` writers, interleaved in time.
  const writers = await Promise.all(rest.map(m => open(m)))
  const authorStart = performance.now()
  for (let i = 0; i < n; i++) {
    const op = await writers[i % writers.length]!.command('set', { id: `m${i}`, subject: `Subject ${i}`, body: `Body of message ${i} `.repeat(8) }, { authorTimestampMs: BigInt(1_000 + i) })
    if ((await op.materialized()).outcome !== 'accepted') throw new Error('bench op rejected')
  }
  for (const w of writers) {
    const link = connectHttpSync(w, { baseUrl: 'http://host', fetch: fetchHost, intervalMs: 0, mode: 'always' })
    const r = await link.synchronize()
    if (!r.control.converged || r.mailbox?.converged !== true) throw new Error('writer did not converge')
    link.close()
    await w.close()
  }
  const authorMs = performance.now() - authorStart
  const envelopeIds = [...facts.mailbox.keys()]
  for (let i = 0; i < envelopeIds.length; i++) if (i < Math.round(envelopeIds.length * tombstones)) unservable.add(envelopeIds[i]!)

  // The fresh device catches up.
  const visitor = await open(creator!)
  const link = connectHttpSync(visitor, { baseUrl: 'http://host', fetch: fetchHost, intervalMs: 0, mode: 'always' })
  requests = 0
  resetPerfCounters()
  const start = performance.now()
  const res = await link.synchronize()
  const ms = performance.now() - start
  const counters = perfCounters()
  const held = visitor.factIds('private').size
  link.close()
  await visitor.close()
  const row = {
    n, authors: authorsCount, tombstones, authorMs: Math.round(authorMs),
    catchupMs: Math.round(ms), msPerOp: Math.round(ms / n * 100) / 100, requests,
    converged: { control: res.control.converged, mailbox: res.mailbox?.converged ?? null },
    heldEnvelopes: held, unavailable: res.mailbox?.unavailable?.length ?? 0,
    rematerialize: counters['session.rematerialize'] ?? 0,
    kernelMaterialize: counters['kernel.materialize'] ?? 0,
    counters: Object.fromEntries(Object.entries(counters).filter(([k]) => /reduce|materialize|rollback|replay/u.test(k))),
    loadavg: loadavg()[0],
  }
  console.log(JSON.stringify(row))
  results.push(row)
}
if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify(results, null, 2))
