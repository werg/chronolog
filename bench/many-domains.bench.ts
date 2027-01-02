/**
 * What it costs to begin one domain in a log that has 10, 1,000 or 10,000 of them (docs/ONE_TREE.md, "Domains that begin later"): the fold of
 * the rules alone, and what a device and the service do on it. `node --import tsx bench/many-domains.bench.ts [sizes…]`. Without sizes it ends
 * within a minute, and a device has at most 1,000 of them.
 */
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { AuthorityRegisters } from '../packages/peer-session/src/authority-registers.js'
import { applyAuthorityEntry, createAuthorityEntry } from '../packages/peer-session/src/authority-fold.js'
import type { AuthorityAssertion } from '../packages/peer-session/src/authority-statements.js'
import * as Decides from '../packages/peer-session/src/authority-decides.js'
import { LogApplicationSession } from '../packages/peer-session/src/log-application.js'
import { authorityGenesisOf } from '../packages/peer-session/src/log-session-genesis.js'
import { notaryPolicy } from '../packages/peer-session/src/log-anchors.js'
import { createLog, createLogIdentity } from '../packages/peer-session/src/log-session.js'
import { LogService } from '../packages/peer-session/src/log-service-runtime.js'
import { shownCheck } from '../packages/peer-session/src/shown-check.js'

const LIST = `export default { reduce(state, tx) { return { ok: true, state: [...(state || []), tx.payload] } }, query(state) { return state } }`
const EACH = 10
/** A log starts with so many at most; the others begin in entries of so many each. */
const IN_GENESIS = 900, AT_ONCE = 100
const took: number[] = []
const check = { ...shownCheck(() => null), decides: Decides }
const ms = async (times: number, run: (i: number) => unknown): Promise<string> => {
  const took: number[] = []
  for (let i = 0; i < times; i++) { const from = performance.now(); await run(i); took.push(performance.now() - from) }
  return took.sort((a, b) => a - b)[Math.floor(times / 2)]!.toFixed(2)
}

const asked = process.argv.slice(2).map(Number)
for (const size of asked.length > 0 ? asked : [10, 1_000, 10_000]) {
  const clock = { t: 1_800_000_000_000 }, now = () => (clock.t += 1), owner = createLogIdentity()
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const first = Math.min(size, IN_GENESIS), names = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => `game/${from + i}`)
  const settings = Object.fromEntries(['/', ...names(0, first)].map(name => [name, { readers: 'public' as const }]))
  // Each as it comes: whoever stops it early has the ones before
  console.log(`\n${size} domains, ms`)
  const out = new Proxy({} as Record<string, string>, { set: (_, name, took) => { console.log(`${String(took).padStart(10)}  ${String(name)}`); return true } })
  const at = performance.now()
  const genesis = await createLog(service, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(service.info().voterId, { quietMs: 100, intervalMs: 0 }), settings })
  out.create = (performance.now() - at).toFixed(0)

  // The rules alone
  const own = authorityGenesisOf(genesis), rules = { ...own, settings: { ...own.settings, ...Object.fromEntries(names(first, size).map(name => [name, { readers: 'public' as const }])) } }
  let regs = AuthorityRegisters.initial(rules), t = clock.t + 1_000
  const fold = async (name: string, says: (i: number) => AuthorityAssertion) => {
    const entries = Array.from({ length: EACH + 2 }, (_, i) => createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: ++t, assertions: [says(i)] }).said)
    const apply = (i: number) => {
      const done = applyAuthorityEntry(rules, regs, entries[i]!, entries[i]!.head.at!, check)
      if (!done.ok) throw new Error(`${done.code}: ${done.reason}`)
      regs = done.registers
    }
    // The first two make what is made once
    apply(0)
    apply(1)
    out[name] = await ms(EACH, i => apply(i + 2))
  }
  await fold('fold: another entry', i => ({ relation: 'display_name', displayName: `n${i}` }))
  await fold('fold: begin', i => ({ relation: 'settings', topic: `later/${i}`, readers: 'public' }))
  await fold('fold: change one', i => ({ relation: 'settings', topic: `later/${i}`, limits: { fuel: 900_000 + i } }))

  if (asked.length === 0 && size > 1_000) continue

  // A device, and the service
  let from = performance.now(), requests = 0
  const host = new Proxy(service, { get: (of, name) => { const is: unknown = Reflect.get(of, name, of); return typeof is === 'function' ? (...given: unknown[]) => { requests++; return (is as (...a: unknown[]) => unknown).apply(of, given) } : is } })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
  out['device: open'] = (performance.now() - from).toFixed(0)
  from = performance.now()
  await app.sync()
  out['device: first sync'] = (performance.now() - from).toFixed(0)
  from = performance.now()
  for (let i = first; i < size; i += AT_ONCE) {
    const said = await app.session.submitAuthority(names(i, Math.min(size, i + AT_ONCE)).map(topic => ({ relation: 'settings', topic, readers: 'public' })))
    if (!said.ok) throw new Error(said.reason)
  }
  if (size > first) out['device: the others begin'] = (performance.now() - from).toFixed(0)
  const module = `cas:sha256-${await app.cas.put(utf8(LIST), [], 'public')}`
  app.setOnline(false)
  const make = async (topic: string) => { const op = await app.setReducer({ topic, module, state: [], settings: { readers: 'public' }, then: [{ topic, command: 'add', input: 'a' }] }); const { outcome } = await op.materialized(); if (outcome !== 'accepted') throw new Error(outcome) }
  await make('new/a'); await make('new/b')
  out['device: begin with its first topic'] = await ms(EACH, i => make(`new/${i}`))
  out['device: a write there'] = await ms(EACH, async i => { await (await app.write('new/a', 'add', String(i))).materialized() })
  app.setOnline(true)
  await app.sync()
  await app.sync()
  await service.vote()
  await app.sync()
  requests = 0
  out['device: sync with nothing new'] = await ms(3, () => app.sync())
  out['requests of it'] = String(requests / 3)
  out['sync after one write'] = await ms(3, async i => { await app.write('new/a', 'add', String(i)); await app.sync() })
  out['service: vote after one write'] = await ms(3, async i => { await app.write('new/a', 'add', `v${i}`); await app.sync(); clock.t += 1_000; const f = performance.now(); await service.vote(); took.push(performance.now() - f) })
  out['service: the vote itself'] = took.splice(0).sort((a, b) => a - b)[1]!.toFixed(2)
  let votes = 0
  await ms(3, async i => {
    if (!(await app.session.submitAuthority([{ relation: 'settings', topic: `yet/${i}`, readers: 'public' }])).ok) throw new Error('refused')
    await app.sync(); clock.t += 1_000; const f = performance.now(); votes = (await service.vote()).length; took.push(performance.now() - f); await app.sync()
  })
  out['service: vote after one begins'] = `${took.splice(0).sort((a, b) => a - b)[1]!.toFixed(2)} (${votes} votes)`
  await app.sync()
  from = performance.now()
  await app.publishCheckpoint('new/a')
  out['checkpoint of one'] = (performance.now() - from).toFixed(0)
  await app.close()
}
