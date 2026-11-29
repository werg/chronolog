/**
 * Cold first visit: a never-opened device opens an empty store and merges a page's facts at once.
 *
 *   pnpm tsx bench/coldmerge.bench.ts
 *   pnpm tsx bench/coldmerge.bench.ts --sizes 80,200 --stores memory,native --reps 7 --json bench/results/coldmerge.json
 *
 * The page is a private log with an SQLite notes topic; its only member (the agent) carries a
 * hybrid PQ X-Wing wrap key and authored N notes. A fresh device of that member opens an empty
 * store (open), then merges every exported fact (genesis ops, envelopes, CAS nodes) in one call
 * (merge) and reads the notes (first read). A cold device must pay no warm-open cost.
 */
import { performance } from 'node:perf_hooks'
import { mkdtemp, writeFile } from 'node:fs/promises'
import { tmpdir, loadavg } from 'node:os'
import { join } from 'node:path'
import { Session as InspectorSession } from 'node:inspector/promises'
import type { BytesStore } from '@chronolog/records'
import { MemoryBytesStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { createSigningIdentity } from '@chronolog/authority'
import { bytesToHex } from '@chronolog/protocol'
import { generateXWingKeyPair } from '../packages/crypto/src/xwing.js'
import { createLogGenesis } from '../packages/peer-session/src/genesis.js'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createApplicationSession } from '../packages/peer-session/src/runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from '../packages/peer-session/src/wrap-keys.js'
import { perfCounters, resetPerfCounters } from '../packages/canonical/src/perf.js'
import * as sandboxModule from '../packages/materializer/src/quickjs-sandbox.js'

/** A never-opened device has verified nothing (the memo predates this bench's reference runs). */
const clearVerifyMemo = (sandboxModule as { clearVerifyMemo?: () => void }).clearVerifyMemo

const NOTES = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    db.exec('CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, subject TEXT NOT NULL, body TEXT NOT NULL)', [], { mode: 'admin' });
    const p = tx.payload || {};
    db.exec('INSERT INTO notes (id, subject, body) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body', [p.id, p.subject, p.body], { mode: 'admin' });
    return { ok: true, state: db.commit() };
  },
  query(state) {
    const db = openDb(state);
    if (db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='notes'").rows.length === 0) return 0;
    return db.query('SELECT count(*) FROM notes').rows[0][0];
  },
};
`

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const sizes = arg('sizes', '80,200').split(',').map(Number)
const storeKinds = arg('stores', 'memory,native').split(',')
const reps = Number(arg('reps', '5'))
const jsonOut = process.argv.includes('--json') ? arg('json', 'coldmerge-results.json') : undefined
const profileDir = process.argv.includes('--profile') ? arg('profile', '.') : undefined
/** `--public`: a public page (its notes are public ops and public SQLite pages). */
const publicLog = process.argv.includes('--public')
/**
 * `--genesis`: the Tendriller page-worker shape: the fresh session is created with the page's CAS
 * nodes (\`casNodes\`), then merges its public ops with the same nodes again.
 */
const genesisShape = process.argv.includes('--genesis')

async function profiled<T>(label: string, fn: () => Promise<T>): Promise<T> {
  if (profileDir === undefined) return fn()
  const inspector = new InspectorSession()
  inspector.connect()
  await inspector.post('Profiler.enable')
  await inspector.post('Profiler.start')
  try { return await fn() } finally {
    const { profile } = await inspector.post('Profiler.stop')
    await writeFile(join(profileDir, `${label}.cpuprofile`), JSON.stringify(profile))
    inspector.disconnect()
  }
}
const median = (values: number[]): number => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!

const dir = await mkdtemp(join(tmpdir(), 'chronolog-coldmerge-'))
const results: unknown[] = []
console.log(`load average ${loadavg().map(x => x.toFixed(1)).join(' ')}`)
for (const n of sizes) {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  const wrap = { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }
  const xwing = generateXWingKeyPair()
  const pqWrapKey = { publicKey: bytesToHex(xwing.publicKey), secretKey: xwing.secretKey }
  const created = await createLogGenesis({
    creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, pqWrapKey: pqWrapKey.publicKey, reader: true, writer: true, administrator: true },
    privateLog: !publicLog,
    imports: { 'app/notes': NOTES },
    topics: { notes: { module: 'app/notes', initialState: null } },
  })
  const epochKeys = created.epoch0Key === undefined ? undefined : new Map([[0, created.epoch0Key]])
  const open = async (store: BytesStore, casNodes = created.casNodes) => createApplicationSession({
    device: await openApplicationDevice({ store, create: true, managedSigner: identity, managedWrapKey: wrap, managedPqWrapKey: pqWrapKey }),
    genesis: created.genesisBytes, casNodes, ...(epochKeys === undefined ? {} : { epochKeys }),
  })
  const author = await open(new MemoryBytesStore())
  for (let i = 0; i < n; i++) {
    const op = await author.command('set', { id: `m${i}`, subject: `Subject ${i}`, body: `Body of message ${i} `.repeat(8) }, { authorTimestampMs: BigInt(1_000 + i) })
    if ((await op.materialized()).outcome !== 'accepted') throw new Error('bench op rejected')
  }
  const facts = await author.exportFacts({ includePrivateCas: true })
  const digest = author.revision().digest
  await author.close()

  const row: Record<string, unknown> = { n, facts: facts.publicOps.length + facts.encryptedEnvelopes.length, casNodes: facts.casNodes.length, loadavg: loadavg()[0] }
  for (const kind of storeKinds) {
    const openTimes: number[] = [], mergeTimes: number[] = [], readTimes: number[] = []
    let counters: Record<string, number> = {}
    for (let r = 0; r < reps; r++) {
      const native = kind === 'native' ? await NativeBytesStore.open(join(dir, `${n}-${r}-${Math.random().toString(36).slice(2)}.sqlite`)) : null
      const store = native ?? new MemoryBytesStore()
      resetPerfCounters()
      clearVerifyMemo?.()
      const t0 = performance.now()
      const session = await open(store, genesisShape ? [...created.casNodes, ...facts.casNodes] : created.casNodes)
      const t1 = performance.now()
      await profiled(`coldmerge-${kind}-${n}-${r}`, () => session.mergeFacts(genesisShape
        ? { publicOps: facts.publicOps, encryptedEnvelopes: facts.encryptedEnvelopes, casNodes: facts.casNodes, retentions: [], evidence: [] }
        : facts))
      const t2 = performance.now()
      const count = (await session.query('notes')).value
      const t3 = performance.now()
      counters = perfCounters()
      if (session.revision().digest !== digest || count !== n) throw new Error('cold merge mismatch')
      openTimes.push(t1 - t0); mergeTimes.push(t2 - t1); readTimes.push(t3 - t2)
      await session.close()
      await native?.close()
    }
    row[kind] = { openMs: median(openTimes), mergeMs: median(mergeTimes), firstReadMs: median(readTimes), counters }
    console.log(`N=${n} ${kind}: open ${median(openTimes).toFixed(0)} ms, merge ${median(mergeTimes).toFixed(0)} ms, first read ${median(readTimes).toFixed(0)} ms`)
  }
  results.push(row)
}
if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify(results, null, 2))
