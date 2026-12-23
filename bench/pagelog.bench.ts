/**
 * Page-log costs under the current post-quantum runtime (ML-DSA-65, ML-KEM-768), measured on the
 * stack pages run today: `LogService` over SQLite (`node:sqlite`, as a Durable Object holds it),
 * `LogApplicationSession` with a QuickJS module program bound on-log, and the HTTP wire
 * (`createLogServiceHandler` / `connectLogService`) so byte counts are real.
 *
 *   pnpm tsx bench/pagelog.bench.ts [--sizes 1000,5000,20000] [--peers 16] [--json bench/results/pagelog.json]
 *
 * Sections:
 *   1. crypto: ML-DSA-65 keygen / sign / verify, ML-KEM-768 encapsulate / decapsulate, sizes.
 *   2. notary: service time per submit call with 1 fact (live typing) and with 256 facts
 *      (a reconnecting device's outbox), and the receipts per second one service sustains.
 *   3. cold reader: a device with no state reads a public domain of N facts (it never joins, as a
 *      signed-out visitor): time to the current state, facts per second, bytes on the wire, and
 *      signature verifications and reducer calls per fact.
 *   4. --peers: time a new write through independent warm readers with one reader offline.
 *      Uses explicit sync and loopback HTTP on one event loop, with no network or push delay.
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { DatabaseSync } from 'node:sqlite'
import { performance } from 'node:perf_hooks'
import { writeFileSync } from 'node:fs'
import { Session } from 'node:inspector/promises'
import { clearMLDSA65Memo, mldsa65PublicKeyFromSeedSync, signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/protocol/primitives'
import { generateMlKemKeyPair, mlkemOpenBase, mlkemSealBase } from '@chronolog/crypto'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { seedStandardModules, QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  LOG_STORAGE_SCHEMA_SQL,
  LogApplicationSession,
  LogSession,
  connectLogService,
  createLog,
  createLogIdentity,
  createLogServiceHandler,
  createSqlLogStorage,
  notaryPolicy,
  openLogServiceHost,
} from '@chronolog/peer-session/log-service'

void seedStandardModules

const arg = (name: string): string | undefined => {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 ? process.argv[i + 1] : undefined
}
const PEERS = Number(arg('peers') ?? 0)
if (!Number.isSafeInteger(PEERS) || PEERS < 0) throw Error('Expected nonnegative --peers')
const SIZES = (arg('sizes') ?? '1000,5000,20000').split(',').map(Number)
const JSON_PATH = arg('json')
const PROFILE = arg('profile')
const round = (n: number, d = 2) => Math.round(n * 10 ** d) / 10 ** d
const median = (xs: number[]) => { const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]! }
const report: Record<string, unknown> = { at: new Date().toISOString(), node: process.version }

// ---------------------------------------------------------------------------------------------
// 1. Crypto
// ---------------------------------------------------------------------------------------------
async function benchCrypto() {
  const REPS = 200
  const seeds = Array.from({ length: REPS }, () => crypto.getRandomValues(new Uint8Array(32)))
  let t = performance.now()
  const pks = seeds.map(s => mldsa65PublicKeyFromSeedSync(s))
  const keygenMs = (performance.now() - t) / REPS
  const msgs = Array.from({ length: REPS }, (_, i) => new TextEncoder().encode(`fact ${i} ${'x'.repeat(200)}`))
  // First signature per seed expands the secret key (cached for a long-lived identity): sign twice
  for (let i = 0; i < REPS; i++) signMLDSA65Sync(seeds[i]!, msgs[i]!)
  t = performance.now()
  const sigs = msgs.map((m, i) => signMLDSA65Sync(seeds[i]!, m))
  const signMs = (performance.now() - t) / REPS
  t = performance.now()
  let ok = 0
  for (let i = 0; i < REPS; i++) if (verifyMLDSA65Sync(pks[i]!, msgs[i]!, sigs[i]!)) ok++
  const verifyMs = (performance.now() - t) / REPS
  if (ok !== REPS) throw new Error('verify failed')
  const kem = Array.from({ length: 50 }, () => generateMlKemKeyPair())
  const key = crypto.getRandomValues(new Uint8Array(32)), info = new Uint8Array(8), aad = new Uint8Array(8)
  t = performance.now()
  const boxes = []
  for (const k of kem) boxes.push(await mlkemSealBase(k.publicKey, key, info, aad))
  const sealMs = (performance.now() - t) / kem.length
  t = performance.now()
  for (let i = 0; i < kem.length; i++) await mlkemOpenBase(kem[i]!.secretKey, boxes[i]!.encapsulatedKey, boxes[i]!.ciphertext, info, aad)
  const openMs = (performance.now() - t) / kem.length
  const out = {
    mldsa65: { keygenMs: round(keygenMs, 3), signMs: round(signMs, 3), verifyMs: round(verifyMs, 3),
      publicKeyBytes: pks[0]!.length, signatureBytes: sigs[0]!.length },
    mlkem768: { sealEpochKeyMs: round(sealMs, 3), openEpochKeyMs: round(openMs, 3),
      publicKeyBytes: kem[0]!.publicKey.length, lockboxBytes: boxes[0]!.encapsulatedKey.length + boxes[0]!.ciphertext.length },
  }
  console.log('crypto', JSON.stringify(out))
  return out
}

// ---------------------------------------------------------------------------------------------
// A page-like log: SQLite-backed service, public domain, QuickJS counter module bound on-log
// ---------------------------------------------------------------------------------------------
const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state) { return state } }'

async function pageLog() {
  const db = new DatabaseSync(':memory:')
  db.exec(LOG_STORAGE_SCHEMA_SQL)
  const store = createSqlLogStorage({
    run: (sql, params) => { db.prepare(sql).run(...(params as never[])) },
    all: (sql, params) => db.prepare(sql).all(...(params as never[])) as Record<string, unknown>[],
    transaction: fn => { db.exec('BEGIN'); try { const r = fn(); db.exec('COMMIT'); return r } catch (e) { db.exec('ROLLBACK'); throw e } },
  })
  const host = openLogServiceHost({ origins: ['http://page.test'], identity: createLogIdentity(), store })
  const owner = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
    // The host notary anchors alone (Tendriller's default): checkpoints are published from the final
    // prefix, so the cold reader's checkpoint needs the writes final. The window outlasts a 256-write
    // batch under load: a fact uploaded after an anchor past its time is refused as late
    finality: notaryPolicy((await host.info()).anchorKeyHex, { slackMs: 120_000, intervalMs: 0 }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  const bound = await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })
  if (!bound.ok) throw new Error('bind failed')
  // Every call the service answers, timed on the service side
  const serviceMs: Record<string, number[]> = {}
  const timed = new Proxy(host, {
    get(target, prop, recv) {
      const v = Reflect.get(target, prop, recv)
      if (typeof v !== 'function' || prop === 'call') return v
      return async (...args: unknown[]) => {
        const t = performance.now()
        try { return await (v as (...a: unknown[]) => unknown).apply(target, args) } finally { (serviceMs[String(prop)] ??= []).push(performance.now() - t) }
      }
    },
  })
  const writer = await LogApplicationSession.open({ genesis, identity: owner, host: timed, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await writer.sync()
  return { host, genesis, writer, serviceMs, db }
}

// ---------------------------------------------------------------------------------------------
// 2. Notary
// ---------------------------------------------------------------------------------------------
async function benchNotary() {
  const { writer, serviceMs } = await pageLog()
  const SINGLE = 200
  for (const k of Object.keys(serviceMs)) delete serviceMs[k]
  const t0 = performance.now()
  for (let i = 0; i < SINGLE; i++) {
    await writer.write('counter', 'inc', { i, text: `edit ${i}` })
    await writer.sync()
  }
  const singleWallMs = (performance.now() - t0) / SINGLE
  const submitSingle = [...(serviceMs['submitEntries'] ?? []), ...(serviceMs['submitEntry'] ?? [])]
  for (const k of Object.keys(serviceMs)) delete serviceMs[k]
  const BATCH = 256, BATCHES = 8
  for (let b = 0; b < BATCHES; b++) {
    for (let i = 0; i < BATCH; i++) await writer.write('counter', 'inc', { b, i })
    await writer.sync()
  }
  const submitBatch = [...(serviceMs['submitEntries'] ?? []), ...(serviceMs['submitEntry'] ?? [])]
  const batchCallMs = median(submitBatch)
  const out = {
    oneFactPerCall: { serviceMsMedian: round(median(submitSingle)), serviceMsP90: round([...submitSingle].sort((a, b) => a - b)[Math.floor(submitSingle.length * 0.9)]!),
      callsPerSecond: round(1000 / median(submitSingle), 0), deviceWriteAndSyncMs: round(singleWallMs) },
    batch256: { serviceMsPerCall: round(batchCallMs), serviceMsPerFact: round(batchCallMs / BATCH, 3), factsPerSecond: round(1000 * BATCH / batchCallMs, 0), calls: submitBatch.length },
  }
  await writer.close()
  console.log('notary', JSON.stringify(out))
  return out
}

// ---------------------------------------------------------------------------------------------
// 3. Cold reader
// ---------------------------------------------------------------------------------------------
async function benchColdReader(n: number) {
  const { host, genesis, writer } = await pageLog()
  const tw = performance.now()
  for (let i = 0; i < n; i++) {
    await writer.write('counter', 'inc', { i, text: `note ${i} ${'lorem ipsum '.repeat(4)}` })
    if ((i + 1) % 256 === 0) await writer.sync()
  }
  await writer.sync()
  const authorMs = performance.now() - tw
  // Final, then the owner device publishes the checkpoint on its next sync
  await writer.whenFinal('app')
  await writer.sync()
  try {
    const modes: Record<string, unknown> = {}
    for (const mode of ['checkpoint', 'replay'] as const) modes[mode] = await coldRead(host, genesis, n, mode)
    if (PEERS > 0) modes['tail'] = await warmTail(host, genesis, writer, n)
    return { facts: n, authorMs: round(authorMs, 0), ...modes }
  } finally { await writer.close() }
}

async function warmTail(host: ReturnType<typeof openLogServiceHost>, genesis: Awaited<ReturnType<typeof createLog>>, writer: LogApplicationSession, n: number) {
  const handler = createLogServiceHandler(host, { prefix: '/log' })
  let calls = 0, bytes = 0
  const devices = Array.from({ length: PEERS + 1 }, () => ({
    identity: createLogIdentity(), store: new MemoryBytesStore(),
    host: connectLogService('http://page.test/log', { signals: false, fetch: async (url, init) => {
      const response = (await handler(new Request(url, init)))!
      const body = await response.arrayBuffer()
      calls++
      bytes += body.byteLength
      return new Response(body, response)
    } }),
  }))
  const open = async (index: number) => LogApplicationSession.open({ ...devices[index]!, genesis, syncIntervalMs: 0 })
  const check = async (reader: LogApplicationSession, expected: number) => {
    await reader.caughtUp()
    const value = await reader.query<{ n: number }>('counter', null)
    if (value?.n !== expected) throw Error(`expected ${expected}, saw ${value?.n}`)
  }
  const readers: LogApplicationSession[] = []
  try {
    for (let i = 0; i <= PEERS; i++) {
      const reader = await open(i)
      readers.push(reader)
      await check(reader, n)
    }
    await readers.pop()!.close()
    calls = bytes = 0
    const start = performance.now(), cpu = process.cpuUsage()
    await writer.write('counter', 'inc', { i: n })
    await writer.sync()
    const writerMs = performance.now() - start
    const times = await Promise.all(readers.map(async reader => {
      await check(reader, n + 1)
      return performance.now() - start
    }))
    const used = process.cpuUsage(cpu)
    times.sort((a, b) => a - b)
    const result = { peers: PEERS, calls, bytes, writerMs, cpuMs: (used.user + used.system) / 1000,
      firstMs: times[0], p50Ms: times[Math.ceil(PEERS / 2) - 1], p95Ms: times[Math.ceil(PEERS * 0.95) - 1], lastMs: times.at(-1) }
    const reopen = performance.now()
    const late = await open(PEERS)
    readers.push(late)
    await check(late, n + 1)
    const out = { ...result, reopenMs: performance.now() - reopen }
    console.log('warmTail', n, JSON.stringify(out))
    return out
  } finally { await Promise.all(readers.map(reader => reader.close())) }
}

async function coldRead(host: ReturnType<typeof openLogServiceHost>, genesis: Awaited<ReturnType<typeof createLog>>, n: number, mode: 'checkpoint' | 'replay') {
  const handler = createLogServiceHandler(host, { prefix: '/log' })
  let up = 0, down = 0, calls = 0
  const fetchShim = async (input: string, init: RequestInit) => {
    calls++
    const body = typeof init.body === 'string' ? init.body : init.body instanceof Uint8Array ? init.body : ''
    up += typeof body === 'string' ? body.length : body.byteLength
    const res = (await handler(new Request(input, init)))!
    const bytes = new Uint8Array(await res.arrayBuffer())
    down += bytes.byteLength
    return new Response(bytes, { status: res.status, headers: res.headers })
  }
  const wire = connectLogService('http://page.test/log', { fetch: fetchShim, signals: false })
  // A fresh browser has verified nothing: drop the signature memo the in-process service filled
  clearMLDSA65Memo()
  resetPerfCounters()
  const inspector = PROFILE ? new Session() : null
  if (inspector) { inspector.connect(); await inspector.post('Profiler.enable'); await inspector.post('Profiler.start') }
  const t0 = performance.now()
  const reader = await LogApplicationSession.open({
    genesis, identity: createLogIdentity({}), host: wire, store: new MemoryBytesStore(), syncIntervalMs: 0,
    checkpoints: { trust: mode === 'replay' ? 'none' : 'admins' },
  })
  await reader.caughtUp()
  const readMs = performance.now() - t0
  if (inspector) {
    const { profile } = await inspector.post('Profiler.stop')
    writeFileSync(`${PROFILE}/coldread-${mode}-${n}.cpuprofile`, JSON.stringify(profile))
    inspector.disconnect()
  }
  const state = await reader.query<{ n: number }>('counter', null)
  const counters = perfCounters()
  const base = reader.session.checkpointBaseOf('app')
  const notes = [...reader.checkpointNotes]
  await reader.close()
  if (state?.n !== n) throw new Error(`reader state ${state?.n} != ${n}`)
  if (mode === 'checkpoint' && base === undefined) throw new Error(`no checkpoint installed: ${JSON.stringify(notes)}`)
  const out = {
    checkpointThroughMs: base?.throughMs ?? null,
    coldReadMs: round(readMs, 0),
    wireDownBytes: down,
    wireUpBytes: up,
    httpCalls: calls,
    mldsaVerifies: counters['mldsa65.verify'] ?? 0,
    quickjsCalls: Object.entries(counters).filter(([k]) => /^vm\.(reduce|apply|newContext)$/u.test(k)).reduce((s, [, v]) => s + v, 0),
  }
  console.log('coldReader', n, mode, JSON.stringify(out))
  return out
}

async function main() {
  if (!process.argv.includes('--readers-only')) {
    report['crypto'] = await benchCrypto()
    report['notary'] = await benchNotary()
  }
  const readers = []
  for (const n of SIZES) readers.push(await benchColdReader(n))
  report['coldReader'] = readers
  if (JSON_PATH) writeFileSync(JSON_PATH, JSON.stringify(report, null, 2))
}

await main()
