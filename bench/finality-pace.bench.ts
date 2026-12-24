/**
 * How soon a write is final, over a real service: `LogService` in a process of its own behind HTTP and sockets on loopback, each answer
 * held `--delay-ms` (default 40), and devices that reach each other through it alone. For one voter, several, some of them away or
 * at odds, on a quiet page and beside somebody who types without a pause; and how long the state at that cut then takes to have its root signed.
 *
 *   pnpm bench:finality [--delay-ms 40] [--writes 10] [--only <part of a name>]
 *
 * It prints one line of JSON per case: ms from the write to its author's `finalized()`, tries, votes per write, requests per write.
 */
import { spawn } from 'node:child_process'
import { join } from 'node:path'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { LogApplicationSession, LogSession, admitPrincipal, committeePolicy, createLog, createLogIdentity, notaryPolicy, sharedPolicy, type LogPrincipalIdentity, type SettlementPolicy } from '@chronolog/peer-session'
import { connectLogService } from '@chronolog/peer-session/log-service'
import { loadCommitteeEngine } from '@chronolog/peer-session/native'

const arg = (name: string, or: string): string => { const i = process.argv.indexOf(`--${name}`); return i < 0 ? or : process.argv[i + 1]! }
const DELAY_MS = Number(arg('delay-ms', '40')), WRITES = Number(arg('writes', '10')), ONLY = arg('only', '')
const wait = (ms: number): Promise<void> => new Promise(done => setTimeout(done, ms))
const middle = (of: readonly number[]): number => [...of].sort((a, b) => a - b)[of.length >> 1]!

const child = spawn(join('node_modules', '.bin', 'tsx'), ['bench/page-load-host.ts', '--delay-ms', String(DELAY_MS)], { stdio: ['ignore', 'pipe', 'inherit'] })
const [, port, voter] = await new Promise<RegExpMatchArray>(done => {
  let text = ''
  child.stdout.on('data', (d: Buffer) => { text += String(d); const m = /READY (\d+) (\S+)\n/u.exec(text); if (m) done(m) })
})
let requests = 0
const host = connectLogService(`http://127.0.0.1:${port!}/log`, { fetch: (input, init) => { requests++; return fetch(input, init) } })
const keys = (ids: readonly LogPrincipalIdentity[]): string[] => ids.map(id => id.id)
const engine = loadCommitteeEngine

interface Case {
  readonly name: string
  readonly finality: (devices: readonly LogPrincipalIdentity[]) => SettlementPolicy
  /** Of the four devices, how many are there. */
  readonly there?: number
  /** Another device writes every 200 ms meanwhile. */
  readonly typing?: true
}
const several = (q: number) => (d: readonly LogPrincipalIdentity[]): SettlementPolicy => ({ signers: { keys: keys(d) }, quorum: q })
const CASES: readonly Case[] = [
  { name: 'one voter: the service', finality: () => notaryPolicy(voter!) },
  { name: 'one voter: the author', finality: d => notaryPolicy(d[0]!.id) },
  { name: 'the owner and the service (sharedPolicy)', finality: () => sharedPolicy(voter!) },
  { name: 'four voters, three needed', finality: several(3) },
  { name: 'four voters, three needed, one away', finality: several(3), there: 3 },
  { name: 'four voters, one may lie', finality: d => committeePolicy(keys(d), 3) },
  { name: 'four voters, one may lie and is away', finality: d => committeePolicy(keys(d), 3), there: 3 },
  { name: 'one voter: the service; somebody types', finality: () => notaryPolicy(voter!), typing: true },
  { name: 'four voters, three needed; somebody types', finality: several(3), typing: true },
  { name: 'four voters, one may lie; somebody types', finality: d => committeePolicy(keys(d), 3), typing: true },
]

async function measure({ name, finality, there = 4, typing }: Case): Promise<void> {
  const devices = Array.from({ length: 4 }, () => createLogIdentity()), owner = devices[0]!
  const genesis = await createLog(host, { creator: owner, finality: finality(devices), signers: { roots: { keys: [owner.id], quorum: 'any' } }, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }] })
  for (const device of devices.slice(1)) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: device.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const root = await cas.put(utf8('export default { reduce(s) { return { ok: true, state: (s || 0) + 1 } }, query(s) { return s } }'), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: 0 })
  await setup.close()
  const apps = await Promise.all(devices.slice(0, there).map(identity => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), engine, checkpoints: { publishEvery: 0 } })))
  const [author, neighbour] = [apps[0]!, apps[1]!]
  await Promise.all(apps.map(app => app.caughtUp()))
  await (await author.write('t', 'add', null)).finalized({ signal: AbortSignal.timeout(60_000) })
  let on = typing === true
  const typed = (async () => { while (on) { await neighbour.write('t', 'add', null); await wait(200) } })()
  if (on) await wait(3_000)
  const took: number[] = [], tries: number[] = [], roots: number[] = [], votes = author.session.votesTaken, asked = requests
  for (let i = 0; i < WRITES; i++) {
    const from = performance.now(), op = await author.write('t', 'add', null)
    const { outcome } = await op.finalized({ signal: AbortSignal.timeout(60_000) })
    if (outcome !== 'accepted') throw new Error(`${name}: ${outcome}`)
    took.push(performance.now() - from)
    let n = 1
    for (let id: string | undefined = op.id; (id = author.session.revisedWrite(id)) !== undefined;) n++
    tries.push(n)
    await wait(1_500)
  }
  const cost = { votes: (author.session.votesTaken - votes) / WRITES, requests: (requests - asked) / WRITES }
  on = false
  await typed
  for (let i = 0; i < 3; i++) {
    await (await author.write('t', 'add', null)).finalized({ signal: AbortSignal.timeout(60_000) })
    const from = performance.now()
    if ((await author.publishCheckpoint('app')).length > 0) roots.push(performance.now() - from)
    await wait(1_000)
  }
  console.log(JSON.stringify({ name, final: { middle: Math.round(middle(took)), slowest: Math.round(Math.max(...took)) }, tries: Math.max(...tries), ...cost, root: roots.length === 0 ? null : Math.round(middle(roots)) }))
  await Promise.all(apps.map(app => app.close()))
}

for (const one of CASES) if (one.name.includes(ONLY)) await measure(one).catch(err => { console.log(JSON.stringify({ name: one.name, failed: String(err) })) })
child.kill()
process.exit(0)
