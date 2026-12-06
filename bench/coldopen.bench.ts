/**
 * Chronolog cold-open and fresh-device bootstrap benchmark.
 *
 *   pnpm tsx bench/coldopen.bench.ts
 *   pnpm tsx bench/coldopen.bench.ts --sizes 400,2000,5000 --stores memory,native --json bench/results/coldopen.json
 *
 * Scenarios (each per log size N, SQL reducer, private log by default):
 *   reopen          close + reopen the authoring device + session from its store (median of 3),
 *                   per store kind (MemoryBytesStore, NativeBytesStore over node:sqlite)
 *   reopenNoHeads   same, without the `fact-heads` record (a store written before it: built once)
 *   reopenNoCache   same, with the persisted materialized cache deleted (full replay from history)
 *   fresh           a fresh peer connects and reaches the author's revision (full history replay)
 *   freshSnapshot   same, with sync-v3 snapshot bootstrap (frontier restore + suffix only)
 *   write           per-op latency of `--writes` (30) interactive writes after a warm open
 */
import { performance } from 'node:perf_hooks'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir, loadavg } from 'node:os'
import { join } from 'node:path'
import { Session as InspectorSession } from 'node:inspector/promises'
import type { BytesStore } from '@chronolog/records'
import { MemoryBytesStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { createSigningIdentity, exportSigningIdentity, importSigningIdentity } from '@chronolog/authority'
import { existsSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { serialize, deserialize } from 'node:v8'
import { createLogGenesis } from '../packages/peer-session/src/genesis.js'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createApplicationSession } from '../packages/peer-session/src/runtime.js'
import type { ApplicationSession } from '../packages/peer-session/src/session.js'
import { createFramedPeerConnectionPair } from '../packages/peer-session/src/network-wire.js'
import { createWrapKeyPair, importWrapPrivateKey } from '../packages/peer-session/src/wrap-keys.js'
import { perfCounters, resetPerfCounters } from '../packages/canonical/src/perf.js'

const SQL_REDUCER = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)', [], { mode: 'admin' });
    const p = (tx.payload && tx.payload.arguments) || tx.payload || {};
    db.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', [p.key, String(p.value)], { mode: 'admin' });
    return { ok: true, state: db.commit() };
  },
  query(state) {
    const db = openDb(state);
    if (db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").rows.length === 0) return null;
    return db.query('SELECT count(*) FROM kv').rows[0][0];
  },
  describe() {
    return {
      commands: [{ name: 'set', description: 'set', input: { type: 'object', properties: { key: { type: 'string' }, value: { type: 'number' } }, required: ['key', 'value'] } }],
      queries: [{ name: 'count', description: 'count', input: { type: 'object', properties: {} } }],
    };
  },
};
`

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const sizes = arg('sizes', '400,2000').split(',').map(Number)
const storeKinds = arg('stores', 'memory,native').split(',')
const scenarios = new Set(arg('scenarios', 'reopen,reopenNoCache,fresh,freshSnapshot').split(','))
// `--fuel trusted`: std control code unmetered (native jets) and the page's own code allowlisted.
if (process.argv.includes('--fuel')) process.env.CHRONOLOG_GENESIS_FUEL = arg('fuel', 'trusted')
const jsonOut = process.argv.includes('--json') ? arg('json', 'coldopen-results.json') : undefined
const privateLog = arg('private', 'true') === 'true'
const writeCount = Number(arg('writes', '30'))
/** `--settled`: a peer retains every op before the fixture closes, so no op stays `local-pending`. */
const settled = process.argv.includes('--settled')
const reps = Number(arg('reps', '3'))
const profileDir = process.argv.includes('--profile') ? arg('profile', '.') : undefined
/**
 * `--fixture-dir <dir>`: reuse a fixture built earlier with the same size and flags (a 20k fixture
 * takes the better part of an hour to build), or build and save it there.
 */
const fixtureDir = process.argv.includes('--fixture-dir') ? arg('fixture-dir', '.') : undefined

/** Optional CPU profile of one measured phase (`--profile <dir>`), written as `<label>.cpuprofile`. */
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

type Counters = Record<string, number>
interface Timed { ms: number; medianMs: number; counters: Counters }

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }, wrapPkcs8: pair.privateKey }
}
type Member = Awaited<ReturnType<typeof member>>
async function exportMember(m: Member) { return { identity: await exportSigningIdentity(m.identity), wrapPublicKey: m.wrap.publicKey, wrapPkcs8: m.wrapPkcs8 } }
async function importMember(raw: Awaited<ReturnType<typeof exportMember>>): Promise<Member> {
  return { identity: await importSigningIdentity(raw.identity), wrap: { publicKey: raw.wrapPublicKey, privateKey: await importWrapPrivateKey(raw.wrapPkcs8) }, wrapPkcs8: raw.wrapPkcs8 }
}

async function until(predicate: () => boolean, timeoutMs = 600_000): Promise<void> {
  const start = performance.now()
  while (!predicate()) {
    if (performance.now() - start > timeoutMs) throw new Error('timeout waiting for convergence')
    await new Promise(resolve => setTimeout(resolve, 1))
  }
}
const median = (values: number[]): number => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!

interface Fixture {
  readonly created: Awaited<ReturnType<typeof createLogGenesis>>
  readonly a: Member
  readonly b: Member
  readonly epochKeys: Map<number, Uint8Array> | undefined
  readonly entries: readonly { key: string; value: Uint8Array }[]
  readonly digest: string
  readonly n: number
}

async function openSession(store: BytesStore, m: Member, f: Pick<Fixture, 'created' | 'epochKeys'>, extra: Record<string, unknown> = {}): Promise<ApplicationSession> {
  return createApplicationSession({
    device: await openApplicationDevice({ store, create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
    genesis: f.created.genesisBytes, casNodes: f.created.casNodes, ...(f.epochKeys === undefined ? {} : { epochKeys: f.epochKeys }),
    ...extra,
  })
}

async function buildFixture(n: number): Promise<Fixture> {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    privateLog,
    imports: { 'app/kv': SQL_REDUCER },
    topics: { kv: { module: 'app/kv', initialState: null } },
  })
  const epochKeys = created.epoch0Key === undefined ? undefined : new Map([[0, created.epoch0Key]])
  const store = new MemoryBytesStore()
  const session = await openSession(store, a, { created, epochKeys })
  for (let i = 0; i < n; i++) {
    const op = await session.command('set', { key: `k${i % 200}`, value: i }, { authorTimestampMs: BigInt(1_000 + i) })
    if ((await op.materialized()).outcome !== 'accepted') throw new Error('bench op rejected')
  }
  if (settled && n > 0) {
    // Realistic warm profile: another member retained every op, so none is still `local-pending`.
    const peer = await openSession(new MemoryBytesStore(), b, { created, epochKeys })
    await peer.mergeFacts(await session.exportFacts())
    const held = peer.unreceiptedOpIdsByAuthor(a.identity.publicKey, true)
    for (let i = 0; i < held.length; i += 1024) {
      const receipts = await peer.retainMany(held.slice(i, i + 1024).map(opId => ({ opId })))
      await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: receipts, evidence: [] })
    }
    await peer.close()
  }
  const digest = session.revision().digest
  await session.close()
  return { created, a, b, epochKeys, entries: await store.entries(), digest, n }
}

async function cachedFixture(n: number): Promise<Fixture> {
  if (fixtureDir === undefined) return buildFixture(n)
  const path = join(fixtureDir, `coldopen-${n}-${privateLog ? 'private' : 'public'}${settled ? '-settled' : ''}.v8`)
  if (existsSync(path)) {
    const raw = deserialize(await readFile(path)) as Omit<Fixture, 'a' | 'b'> & { a: Awaited<ReturnType<typeof exportMember>>; b: Awaited<ReturnType<typeof exportMember>> }
    console.log(`N=${n} fixture loaded from ${path}`)
    return { ...raw, a: await importMember(raw.a), b: await importMember(raw.b) }
  }
  const f = await buildFixture(n)
  await writeFile(path, serialize({ ...f, a: await exportMember(f.a), b: await exportMember(f.b) }))
  return f
}

async function storeFrom(kind: string, entries: Fixture['entries'], dir: string, label: string): Promise<{ store: BytesStore; close(): Promise<void> }> {
  if (kind === 'memory') {
    const store = new MemoryBytesStore()
    await store.putAllIfEmpty(entries)
    return { store, async close() {} }
  }
  const store = await NativeBytesStore.open(join(dir, `${label}.sqlite`))
  await store.putAllIfEmpty(entries)
  return { store, close: () => store.close() }
}

/** Forward every store method, counting the values (and value bytes) a session reads. */
function counted(store: BytesStore, meter: { values: number; bytes: number }): BytesStore {
  const s = store as unknown as Record<string, unknown>
  const out: Record<string, unknown> = {}
  const count = (v: Uint8Array | null | undefined): void => { if (v) { meter.values++; meter.bytes += v.byteLength } }
  for (const name of ['get', 'put', 'compareAndSwap', 'conditionalBatch', 'delete', 'deleteMany', 'putMany', 'getMany', 'entries', 'iterateEntries', 'iteratePrefix', 'keys', 'latestChangeSeq', 'readChangesSince', 'putStreamIfEmpty', 'putAllIfEmpty']) {
    const fn = s[name]
    if (typeof fn !== 'function') continue
    const bound = (fn as (...a: unknown[]) => unknown).bind(store)
    if (name === 'get') out[name] = async (k: string) => { const v = await store.get(k); count(v); return v }
    else if (name === 'getMany') out[name] = async (k: readonly string[]) => { const v = await store.getMany!(k); v.forEach(count); return v }
    else if (name === 'entries') out[name] = async () => { const v = await store.entries!(); v.forEach(e => count(e.value)); return v }
    else if (name === 'iterateEntries' || name === 'iteratePrefix') out[name] = async function* (...a: unknown[]) { for await (const e of bound(...a) as AsyncIterable<{ key: string; value: Uint8Array }>) { count(e.value); yield e } }
    else out[name] = bound
  }
  return out as unknown as BytesStore
}

/**
 * Warm reopen: `noHeads` drops `fact-heads` (a store written before it existed: the open reads the
 * envelopes once and writes the heads). Also times the first read after open (a SQL query).
 */
async function timedReopen(f: Fixture, kind: string, dir: string, dropCache: boolean, noHeads = false): Promise<Timed & { firstReadMs: number; storeValues: number; storeBytes: number }> {
  const times: number[] = []
  let counters: Counters = {}
  let firstReadMs = 0
  const meter = { values: 0, bytes: 0 }
  const entries = f.entries.filter(e => !(dropCache && e.key.endsWith('/materialized-cache')) && !(noHeads && e.key.endsWith('/fact-heads')))
  for (let r = 0; r < reps; r++) {
    const { store: raw, close } = await storeFrom(kind, entries, dir, `reopen-${dropCache ? 'nc' : 'c'}${noHeads ? 'h' : ''}-${r}-${f.entries.length}`)
    meter.values = 0; meter.bytes = 0
    const store = counted(raw, meter)
    resetPerfCounters()
    const t = performance.now()
    const session = await profiled(`reopen-${kind}-${dropCache ? 'nocache' : 'cache'}-${f.n}-${r}`, () => openSession(store, f.a, f))
    const ms = performance.now() - t
    counters = { ...perfCounters(), 'store.values': meter.values, 'store.valueBytes': meter.bytes }
    if (session.revision().digest !== f.digest) throw new Error('reopen digest mismatch')
    const tq = performance.now()
    const count = (await session.query('kv')).value
    firstReadMs = performance.now() - tq
    if (f.n > 0 && count !== Math.min(f.n, 200)) throw new Error(`first read mismatch: ${String(count)}`)
    times.push(ms)
    await session.close()
    await close()
  }
  return { ms: times[0]!, medianMs: median(times), counters, firstReadMs, storeValues: counters['store.values']!, storeBytes: counters['store.valueBytes']! }
}

async function timedFresh(f: Fixture, snapshot: boolean): Promise<Timed & { fullSyncMs: number; fullSyncCounters: Counters; bytesAtoB: number; bytesBtoA: number }> {
  const storeA = new MemoryBytesStore()
  await storeA.putAllIfEmpty(f.entries)
  const sessA = await openSession(storeA, f.a, f)
  const sessB = await openSession(new MemoryBytesStore(), f.b, f, snapshot ? {} : { snapshotBootstrap: false })
  const meter = { a: 0, b: 0 }
  const [cA, cB] = createFramedPeerConnectionPair()
  const wrap = (conn: typeof cA, side: 'a' | 'b'): typeof cA => ({ ...conn, async send(frame, o) { meter[side] += frame.byteLength; return conn.send(frame, o) } })
  resetPerfCounters()
  const t = performance.now()
  const [linkA, linkB] = await Promise.all([
    sessA.connectPeer({ connection: wrap(cA, 'a') }),
    sessB.connectPeer({ connection: wrap(cB, 'b') }),
  ])
  await profiled(`fresh-${snapshot ? 'snapshot' : 'replay'}-${f.n}`, () => until(() => sessB.revision().digest === f.digest))
  const ms = performance.now() - t
  const counters = perfCounters()
  // Full sync: history facts (still individually verified on B) have all been received and merged.
  await Promise.all([linkA.synchronize(), linkB.synchronize()])
  const fullSyncMs = performance.now() - t
  const fullSyncCounters = perfCounters()
  await Promise.all([linkA.close(), linkB.close()])
  await Promise.all([sessA.close(), sessB.close()])
  return { ms, medianMs: ms, counters, fullSyncMs, fullSyncCounters, bytesAtoB: meter.a, bytesBtoA: meter.b }
}

const results: unknown[] = []
/**
 * Interactive write latency at log size N: after a warm open, author `--writes` ops one at a time
 * (each `command` awaited until materialized, as a page does) and report the median and p90.
 */
async function timedWrites(f: Fixture, kind: string, dir: string): Promise<{ medianMs: number; p90Ms: number; count: number }> {
  const { store, close } = await storeFrom(kind, f.entries, dir, `write-${kind}-${f.n}`)
  const session = await openSession(store, f.a, f)
  const times: number[] = []
  try {
    await profiled(`write-${kind}-${f.n}`, async () => {
      for (let i = 0; i < writeCount; i++) {
        const t0 = performance.now()
        const op = await session.command('set', { key: `w${i}`, value: i }, { authorTimestampMs: BigInt(10_000_000 + i) })
        if ((await op.materialized()).outcome !== 'accepted') throw new Error('bench write rejected')
        times.push(performance.now() - t0)
      }
    })
  } finally {
    await session.close()
    await close()
  }
  const sorted = [...times].sort((a, b) => a - b)
  return { medianMs: median(times), p90Ms: sorted[Math.floor(sorted.length * 0.9)]!, count: times.length }
}

const dir = await mkdtemp(join(tmpdir(), 'chronolog-coldopen-'))
console.log(`load average ${loadavg().map(x => x.toFixed(1)).join(' ')}`)
try {
  for (const n of sizes) {
    const tb = performance.now()
    let f = await cachedFixture(n)
    console.log(`N=${n} fixture built in ${((performance.now() - tb) / 1000).toFixed(1)}s, ${f.entries.length} store entries`)
    {
      // One open + close first: a store written by an older version migrates once (fact packs),
      // so the measured opens are of a store this version wrote.
      const tm = performance.now()
      const store = new MemoryBytesStore()
      await store.putAllIfEmpty(f.entries)
      await (await openSession(store, f.a, f)).close()
      f = { ...f, entries: await store.entries() }
      console.log(`N=${n} first open + close (migration) ${((performance.now() - tm) / 1000).toFixed(1)}s, ${f.entries.length} store entries`)
    }
    const row: Record<string, unknown> = { n, privateLog, loadavg: loadavg()[0] }
    for (const kind of storeKinds) {
      if (scenarios.has('reopen')) {
        const r = await timedReopen(f, kind, dir, false)
        row[`reopen.${kind}`] = r
        console.log(`  reopen ${kind}: median ${r.medianMs.toFixed(0)} ms (first ${r.ms.toFixed(0)}), ${r.storeValues} values / ${(r.storeBytes / 1024).toFixed(0)} KiB read, ${r.counters['session.open.listed'] ?? 0} keys listed, first read ${r.firstReadMs.toFixed(0)} ms`)
      }
      if (scenarios.has('write')) {
        const r = await timedWrites(f, kind, dir)
        row[`write.${kind}`] = r
        console.log(`  write ${kind}: median ${r.medianMs.toFixed(1)} ms per op (p90 ${r.p90Ms.toFixed(1)}), ${r.count} ops command -> materialized after a warm open`)
      }
      if (scenarios.has('reopenNoHeads')) {
        const r = await timedReopen(f, kind, dir, false, true)
        row[`reopenNoHeads.${kind}`] = r
        console.log(`  reopen without fact-heads ${kind}: median ${r.medianMs.toFixed(0)} ms, ${r.storeValues} values / ${(r.storeBytes / 1024).toFixed(0)} KiB read`)
      }
      if (scenarios.has('reopenNoCache')) {
        const r = await timedReopen(f, kind, dir, true)
        row[`reopenNoCache.${kind}`] = r
        console.log(`  reopen without cache ${kind}: median ${r.medianMs.toFixed(0)} ms`)
      }
    }
    if (scenarios.has('fresh')) {
      const r = await timedFresh(f, false)
      row.fresh = r
      console.log(`  fresh peer (replay): first state ${r.ms.toFixed(0)} ms, full sync ${r.fullSyncMs.toFixed(0)} ms, ${(r.bytesAtoB / 1024).toFixed(0)} KiB A→B`)
    }
    if (scenarios.has('freshSnapshot')) {
      const r = await timedFresh(f, true)
      row.freshSnapshot = r
      console.log(`  fresh peer (snapshot): first state ${r.ms.toFixed(0)} ms, full sync ${r.fullSyncMs.toFixed(0)} ms, ${(r.bytesAtoB / 1024).toFixed(0)} KiB A→B`)
    }
    results.push(row)
  }
} finally {
  await rm(dir, { recursive: true, force: true })
}
if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify(results, (_k, v: unknown) => typeof v === 'bigint' ? v.toString() : v, 2))
