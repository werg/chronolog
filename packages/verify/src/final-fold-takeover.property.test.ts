import { give } from '../../peer-session/src/entries.fixture.js'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import {
  admitAs, buildLogGenesis, createLogIdentity, deviceSubjectOf, LogSession, PAGE, reconcilePeerSessions, sequencerPolicy, stateRootOf,
  type DomainLogGenesis, type LogPrincipalIdentity,
} from '@chronolog/peer-session'

// docs/PARALLEL_FOLDS.md "Final facts": the final fold takes over what the live fold's facts came
// to. Whatever reached a device, in whatever order, and whatever changed since (an older fact, a
// program, who may write, a withdrawal), its final and its live state are those of a device that
// folds what it holds now from the start, and never showed anything.

const DOMAIN = 'app', TOPIC = 'list', AUTHORITY = 'authority', SLACK = 200
// The order and the program of every fact are in the state
const program = (factor: number) => utf8(`export default {
  reduce(state, tx) {
    if (tx.payload.n % 7 === 6) return { ok: false, reason: 'seven' }
    const s = state ?? { n: 0, h: 0 }
    return { ok: true, state: { n: s.n + 1, h: (s.h * ${factor} + tx.payload.n + 1) % 1000003 } }
  },
  query(state) { return state },
}`)

function mulberry(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
const people = Array.from({ length: 4 }, () => createLogIdentity()) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]

const seen = async (s: LogSession) => {
  const engine = s.getEngine(DOMAIN), final = s.finalCommands(DOMAIN, { limit: 1_000 }).map(c => [c.factId, c.parts])
  // Before the first final fact there is no final state to compare
  const checkpoint = final.length === 0 ? null : await s.exportCheckpoint(DOMAIN)
  return {
    live: stateRootOf(engine), state: engine.getTopicState(TOPIC),
    final,
    checkpoint: checkpoint === null ? null : [checkpoint.header.throughMs, checkpoint.stateRoot],
  }
}

describe('the final fold takes over from the live one', () => {
  it.each(['authored-order', 'settled-sequence'] as const)('as a fold from the start would, whatever came late or changed: %s', async lane => {
    // The key that orders is none of a device's
    const [owner, writer, sequencer, reader] = people, orderingKey = createLogIdentity()
    const modules = await Promise.all([31, 37].map(async f => `cas:sha256-${await cas.put(program(f), [], 'public')}`))
    const did = { late: 0, rebind: 0, role: 0, withdraw: 0, final: 0 }
    resetPerfCounters()
    for (let seed = 1; seed <= 10; seed++) {
      const random = mulberry(seed), clock = { t: 1_000_000 }, from = 1_000_010
      const pick = <T>(of: readonly T[]): T => of[Math.floor(random() * of.length)]!
      const { genesis, entries: facts } = buildLogGenesis({
        creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: { signers: { roles: ['owner'] }, slackMs: SLACK, intervalMs: 0 },
        domains: [{ domain: DOMAIN, isDefaultDomain: true, topics: [TOPIC], ...(lane === 'settled-sequence' ? { finality: sequencerPolicy(orderingKey.publicKeyHex, { windowMs: 2 * SLACK, intervalMs: 0 }) } : {}) }],
        initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(sequencer.publicKeyHex, 'reader')],
      })
      const open = (identity: LogPrincipalIdentity, log: DomainLogGenesis = genesis) =>
        new LogSession({ logId: log.logId, genesis: log, identity, ...(identity === sequencer ? { orderingKey } : {}), domains: log.domains, modules: { cas, sandbox }, now: () => clock.t })
      const a = open(owner), w = open(writer), q = open(sequencer), r = open(reader), all = [a, w, q, r]
      const gossip = async (...sessions: LogSession[]) => {
        for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
      }
      await give(a, AUTHORITY, facts)
      // Refused, it would leave the test without a writer
      expect(a.authority!.can(writer.publicKeyHex, 'write', `domain:${DOMAIN}`, clock.t)).toBe(true)
      clock.t += 1
      expect((await a.bindTopic({ domain: DOMAIN, topic: TOPIC, module: modules[0]!, initialState: { n: 0, h: 0 } })).ok).toBe(true)
      await gossip(...all)
      let n = 0, module = 0, writes = true
      for (let step = 0; step < 36; step++) {
        clock.t += 5 + Math.floor(random() * 40)
        const back = Math.floor(random() * SLACK * 0.8), kind = random()
        if (kind < 0.6) {
          const by = writes && random() < 0.5 ? w : a, late = random() < 0.35
          // Dated inside what others already show: it goes before facts they folded
          const res = await by.authorCommand({ domain: DOMAIN, topic: TOPIC, command: 'add', input: { n: n++ }, ...(late ? { authorTimeMs: Math.max(clock.t - back, from) } : {}) }).then(() => true, () => false)
          if (res && late) did.late++
        } else if (kind < 0.68) {
          // Dated back: facts others already show ran the other program
          const { exportName, imports, builtins, interpreter, programHash, revision } = a.authority!.latest().registers.bindings.get(TOPIC)!
          const res = await a.submitAuthority([{ relation: 'rebind', topics: [TOPIC], module: modules[1 - module]!, exportName, imports, builtins, ...(interpreter !== undefined ? { interpreter } : {}), from: { programHash, revision } }], { authorTimeMs: Math.max(clock.t - back, from) })
          if (res.ok) { module = 1 - module; did.rebind++ }
        } else if (kind < 0.76) {
          // It judges facts others already show, too
          const subject = deviceSubjectOf(writer.publicKeyHex)
          const role = (relation: 'grant' | 'revoke_grant') => ({ relation, subject, role: 'writer', target: PAGE }) as const
          const res = await a.submitAuthority([role(writes ? 'revoke_grant' : 'grant')], { authorTimeMs: Math.max(clock.t - back, from) })
          if (res.ok) { writes = !writes; did.role++ }
        } else if (kind < 0.8 && lane === 'authored-order') {
          const held = a.heldEntries(DOMAIN)!
          if (held.length > 0 && (await a.submitAuthority([{ relation: 'withdraw', domain: DOMAIN, factIds: [pick([...a.finalCommands(DOMAIN, { limit: 1_000 }), ...a.provisionalCommands(DOMAIN)]).factId] }])).ok) did.withdraw++
        }
        // Not everyone hears everything at once, and time passes under it all
        const near = all.filter(() => random() < 0.7)
        await gossip(...near)
        if (random() < 0.5) {
          await a.publishAnchors()
          await gossip(...near)
          await q.publishBatches()
          await gossip(...near)
        }
        if (step % 6 !== 5) continue
        for (const s of all) {
          const cold = open(createLogIdentity())
          await give(cold, AUTHORITY, s.heldEntries(AUTHORITY)!)
          await cold.ingestAnchors(s.anchorStatements(AUTHORITY))
          await give(cold, DOMAIN, s.heldEntries(DOMAIN)!)
          await cold.ingestAnchors(s.anchorStatements(DOMAIN))
          if (lane === 'settled-sequence') await cold.ingestCertificates(s.sequenceCertificates(DOMAIN))
          const now = await seen(s)
          expect(now, `seed ${seed}, step ${step}, device ${all.indexOf(s)}`).toEqual(await seen(cold))
          did.final += now.final.length
          await cold.close()
        }
      }
      for (const s of all) await s.close()
    }
    // Not vacuous
    expect(perfCounters()['session.live-fold.taken'] ?? 0).toBeGreaterThan(100)
    expect(did.late).toBeGreaterThan(20)
    expect(did.rebind).toBeGreaterThan(10)
    expect(did.role).toBeGreaterThan(10)
    if (lane === 'authored-order') expect(did.withdraw).toBeGreaterThan(5)
    expect(did.final).toBeGreaterThan(500)
  }, 600_000)
})
