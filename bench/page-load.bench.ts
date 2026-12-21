/**
 * Where a page's load time goes: cold load, warm reload and catch-up after a gap, on a page like a
 * Tendriller page, broken down by kind of work (ML-DSA verification, the authority fold, the app
 * domains' folds, hashing, decryption, checkpoint restore, waits on the service).
 *
 *   pnpm tsx bench/page-load.bench.ts [--facts 2400] [--gap 300] [--delay-ms 0] [--json out.json] [--profile dir] [--pool N] [--fine-timers]
 *
 * The page: 4 members (owner and 3 writers), a public `notes` domain (the `chronolog/sql` module, a
 * table of notes), a public `chat` domain and a private `team` domain (QuickJS modules), `--facts`
 * writes spread over members and domains, final (the host's notary anchors, slack 1 s), with the
 * checkpoints the owner's device publishes. The service runs in its own process
 * (`page-load-host.ts`) over HTTP on loopback; each measured open runs in a fresh process
 * (`page-load-device.ts`) on a device store file, as a new tab does. The measured device is a new
 * device of the fourth member: it reads the private domain too.
 *
 * Phases: cold (checkpoints trusted, as pages run), cold-replay (no checkpoints: every fact folded),
 * warm (reopen the cold device's store, twice), catchup (`--gap` writes by the other members while
 * the device was closed, then reopen).
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { spawn, type ChildProcess } from 'node:child_process'
import { rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from '../tools/lib/owned-temp.mjs'
import { join } from 'node:path'
import { serialize } from 'node:v8'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { seedStandardModules, QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession, LogSession, connectLogService, createLog, createLogIdentity } from '@chronolog/peer-session/log-service'
import { notaryPolicy } from '../packages/peer-session/src/log-anchors.js'

const arg = (name: string): string | undefined => {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 ? process.argv[i + 1] : undefined
}
const FACTS = Number(arg('facts') ?? 2400)
const GAP = Number(arg('gap') ?? 300)
const DELAY_MS = Number(arg('delay-ms') ?? 0)
const JSON_PATH = arg('json')
// Longer than any wait the service's ingress windows impose on a member's writes: none is refused as late
const SLACK_MS = Number(arg('slack-ms') ?? 20_000)
const PROFILE = arg('profile')
const TSX = join(process.cwd(), 'node_modules/.bin/tsx')
const log = (...xs: unknown[]) => console.error(`[${new Date().toISOString().slice(11, 19)}]`, ...xs)

// A chat log and a private team log: a count and the last few entries (bounded state)
const RING = `export default {
  reduce(state, tx) {
    const s = state ?? { n: 0, last: [] }
    const last = [...s.last, tx.payload].slice(-16)
    return { ok: true, state: { n: s.n + 1, last } }
  },
  query(state) { return state ?? { n: 0, last: [] } },
}`

async function startHost(): Promise<{ child: ChildProcess; base: string; control: string; anchorKeyHex: string }> {
  const child = spawn(TSX, ['bench/page-load-host.ts', '--delay-ms', String(DELAY_MS)], { stdio: ['ignore', 'pipe', 'inherit'] })
  const line = await new Promise<string>((resolve, reject) => {
    let buf = ''
    child.stdout!.on('data', (d: Buffer) => { buf += d.toString(); const m = buf.match(/READY \d+ [0-9a-f]+/u); if (m) resolve(m[0]) })
    child.on('exit', code => reject(new Error(`host exited ${code}`)))
  })
  const [, port, anchorKeyHex] = line.split(' ')
  return { child, base: `http://127.0.0.1:${port}/log`, control: `http://127.0.0.1:${port}/control`, anchorKeyHex: anchorKeyHex! }
}

function device(pagePath: string, storePath: string, phase: string, trust: 'admins' | 'none'): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const args = ['bench/page-load-device.ts', pagePath, storePath, phase, '--trust', trust, ...(PROFILE ? ['--profile', PROFILE] : []), ...(arg('limit-ms') ? ['--limit-ms', arg('limit-ms')!] : []), ...(arg('pool') !== undefined ? ['--pool', arg('pool')!] : []), ...(process.argv.includes('--fine-timers') ? ['--fine-timers'] : [])]
    const child = spawn(TSX, args, { stdio: ['ignore', 'pipe', 'inherit'] })
    let out = ''
    child.stdout!.on('data', (d: Buffer) => { out += d.toString() })
    child.on('exit', code => {
      const line = out.split('\n').find(l => l.startsWith('RESULT '))
      if (line) resolve(JSON.parse(line.slice(7)))
      else reject(new Error(`device ${phase} exited ${code}: ${out.slice(-500)}`))
    })
  })
}

async function main() {
  const host = await startHost()
  const control = async (what: string) => (await fetch(`${host.control}/${what}`, { method: what === 'counters' ? 'GET' : 'POST' })).text()
  const wire = () => connectLogService(host.base, { signals: false })
  const dir = ownedTempDir('page-load-')
  try {
    const owner = createLogIdentity()
    const writers = [1, 2, 3].map(() => createLogIdentity())
    // Who each key signs in as: the writers' joins name it, and each write records it
    const accountOf = new Map<string, string>([[owner.publicKeyHex, 'owner'], ...writers.map((w, i) => [w.publicKeyHex, `w${i + 1}`] as const)])
    const member = writers[2]!
    const genesis = await createLog(wire(), {
      creator: owner, creatorAccountId: 'owner',
      finality: notaryPolicy(host.anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      domains: [
        { domain: 'notes', isDefaultDomain: true, topics: ['notes'] },
        { domain: 'chat', isDefaultDomain: false, topics: ['chat'] },
        { domain: 'team', privacy: { content: { group: 'default' } }, isDefaultDomain: false, topics: ['team'] },
      ],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host: wire(), domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const imports = await seedStandardModules(cas)
    const ring = `cas:sha256-${await cas.put(utf8(RING), [], 'public')}`
    for (const [domain, topic, module, extra] of [['notes', 'notes', imports['chronolog/sql']!, { imports }], ['chat', 'chat', ring, {}], ['team', 'team', ring, {}]] as const) {
      const bound = await setup.bindTopic({ domain, topic, module, ...extra })
      if (!bound.ok) throw new Error(`bind ${topic}: ${JSON.stringify(bound)}`)
    }
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host: wire(), store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const ownerApp = await open(owner)
    await ownerApp.sync()
    for (const w of writers) await ownerApp.admitMember({ principalHex: w.publicKeyHex, role: 'writer', accountId: accountOf.get(w.publicKeyHex)!, wrapKeyHex: bytesToHex(w.wrapPublicKey) })
    await ownerApp.write('notes', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'CREATE TABLE notes (id TEXT PRIMARY KEY, author TEXT NOT NULL, body TEXT NOT NULL)', params: [] }] } })
    // The writers' keys go out on the provisional admissions in this sync: no wait for finality
    await ownerApp.sync()
    const apps = [ownerApp, ...await Promise.all(writers.map(open))]
    for (const a of apps) await a.sync()

    const counts = { notes: 0, chat: 0, team: 0 }
    const rejected: Record<string, number> = {}
    const write = async (app: LogApplicationSession, i: number) => {
      const k = i % 20
      const text = `entry ${i} ${'lorem ipsum dolor sit amet '.repeat(1 + (i % 5))}`
      const [topic, op] = k < 8
        ? ['notes' as const, await app.write('notes', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO notes (id, author, body) VALUES (?, ?, ?)', params: [`n${i}`, accountOf.get(app.publicKeyHex) ?? '', text] }] } })]
        : k < 15 ? ['chat' as const, await app.write('chat', 'post', { text })] : ['team' as const, await app.write('team', 'post', { text })]
      const m = await op.materialized()
      if (m.outcome === 'accepted') counts[topic]++
      else { const key = `${accountOf.get(app.publicKeyHex)}:${topic}:${m.rejectionCode}`; rejected[key] = (rejected[key] ?? 0) + 1 }
    }
    const seed = async (n: number, from: number, writersOf: readonly LogApplicationSession[]) => {
      for (let i = 0; i < n; i++) {
        const app = writersOf[i % writersOf.length]!
        await write(app, from + i)
        if (i % 64 === 63) await app.sync()
      }
      // Every write delivered: the service may hold a member back (ingress rate windows) for a while
      const t = Date.now()
      for (const a of writersOf) {
        while (a.session.pendingCount > 0 && Date.now() - t < 300_000) { await a.sync(); if (a.session.pendingCount > 0) await new Promise(r => setTimeout(r, 500)) }
        if (a.session.pendingCount > 0) throw new Error(`${accountOf.get(a.publicKeyHex)}: ${a.session.pendingCount} writes not delivered`)
      }
      if (Date.now() - t > 2_000) log(`delivering the last writes took ${Date.now() - t} ms`)
      for (const a of writersOf) await a.sync()
    }
    const settle = async () => {
      await new Promise(r => setTimeout(r, SLACK_MS + 500))
      await control('anchor')
      for (const a of apps) await a.sync()
      await ownerApp.publishCheckpoint()
      for (const a of apps) await a.sync()
    }
    log(`seeding ${FACTS} writes`)
    const t0 = Date.now()
    await seed(FACTS, 0, apps)
    await settle()
    if (Object.keys(rejected).length > 0) log('rejected writes', JSON.stringify(rejected))
    log(`seeded in ${Date.now() - t0} ms; final: ${['notes', 'chat', 'team'].map(d => `${d} ${ownerApp.session.unfinalFacts(d)} unfinal`).join(', ')}`)
    // What the page holds, final: the owner's fold after settling (a write refused as late is not in it)
    const expected = async () => {
      const notes = await ownerApp.query<{ rows: { n: number }[] }>('notes', { query: 'sql', arguments: { sql: 'SELECT count(*) AS n FROM notes', format: 'objects' } })
      const view = { notes: Number(notes.rows[0]!.n), chat: (await ownerApp.query<{ n: number }>('chat', null)).n, team: (await ownerApp.query<{ n: number }>('team', null)).n }
      if (view.notes !== counts.notes || view.chat !== counts.chat || view.team !== counts.team) log(`refused as late: the page holds ${JSON.stringify(view)} of ${JSON.stringify(counts)} written`)
      return view
    }
    const pagePath = join(dir, 'page.bin')
    const writePage = async () => writeFileSync(pagePath, serialize({ base: host.base, genesis, identity: member, expected: await expected() }))
    await writePage()

    const results: Record<string, unknown>[] = []
    const run = async (phase: string, store: string, trust: 'admins' | 'none') => {
      await control('reset')
      const r = await device(pagePath, join(dir, store), phase, trust)
      r['service'] = JSON.parse(await control('counters'))
      results.push(r)
      log(`${phase} (${trust}): ready ${r['readyMs']} ms, ok ${r['ok']}, verifies ${(r['counters'] as Record<string, number>)['mldsa65.verify'] ?? 0}`)
    }
    await run('cold', 'a.sqlite', 'admins')
    await run('warm', 'a.sqlite', 'admins')
    await run('warm', 'a.sqlite', 'admins')
    await run('cold-replay', 'b.sqlite', 'none')
    log(`gap: ${GAP} writes by the other members`)
    await seed(GAP, FACTS, apps.slice(0, 3))
    await settle()
    await writePage()
    await run('catchup', 'a.sqlite', 'admins')
    await run('warm', 'a.sqlite', 'admins')
    const report = { at: new Date().toISOString(), node: process.version, pool: arg('pool') ?? null, facts: FACTS, gap: GAP, delayMs: DELAY_MS, slackMs: SLACK_MS, written: counts, held: await expected(), results }
    for (const a of apps) await a.close()
    if (JSON_PATH) writeFileSync(JSON_PATH, JSON.stringify(report, null, 2))
    console.log(JSON.stringify(results.map(r => {
      const c = r['counters'] as Record<string, number>
      return { phase: r['phase'], trust: r['trust'], readyMs: r['readyMs'], ok: r['ok'], verifies: c['mldsa65.verify'] ?? 0, poolVerifies: c['pool.worker:mldsa65.verify'] ?? 0, receipts: c['pool.signatures.receipts'] ?? 0, jetHits: c['jet.hit'] ?? 0, jetAudits: c['jet.audit'] ?? 0, rssMB: r['rssMB'] }
    })))
  } finally {
    host.child.kill()
    rmSync(dir, { recursive: true, force: true })
  }
}

await main()
process.exit(0)
