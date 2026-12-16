import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, hexToBytes, principalIdHexSync, sha256Sync, utf8 } from '@chronolog/canonical'
import { authorHeadKey } from '@chronolog/kernel'
import { createSqliteCasDriver } from 'chronolog-db'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  computeFactId,
  createLog,
  createLogIdentity,
  admitPrincipal,
  DomainFoldEngine,
  ProgramRejectedError,
  LogApplicationSession,
  LogService,
  LogSession,
  notaryPolicy,
  signFact,
  type AuthorityOracle,
  type DomainFoldContext,
  type DomainProgram,
  type SignedFact,
} from '@chronolog/peer-session'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/**
 * Layer 3: a page-log domain fold's own history, as programs read it (`ctx.topicLastOpId`,
 * `ctx.authorLastOpId`, `ctx.authorLastOpTime`, SQL `chronolog_topic_last_op`,
 * `chronolog_author_last_op`). Each topic's head is its last accepted write and each author's
 * head its last accepted write and that write's time, against a reference model, whatever the
 * authors, topics and refusals; a write reads the heads as they stood before it. A reader that
 * starts from a checkpoint taken anywhere (`exportState` into a fresh engine, and end to end a
 * published checkpoint installed by `LogApplicationSession`) holds the same heads, decides every
 * later write alike and answers every read alike as a reader replaying from the genesis.
 */
const TOPICS = ['a', 'b'] as const
type Topic = (typeof TOPICS)[number]
const AUTHORS = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
const AUTHOR_HEX = AUTHORS.map(a => a.publicKeyHex)

interface Step {
  readonly author: number
  readonly topics: readonly Topic[]
  /** The program refuses the write's first part (the whole write rolls back). */
  readonly refused: boolean
}

const stepArb: fc.Arbitrary<Step> = fc.record({
  author: fc.nat(AUTHORS.length - 1),
  topics: fc.uniqueArray(fc.constantFrom(...TOPICS), { minLength: 1, maxLength: 2 }),
  refused: fc.boolean(),
})

type Seen = { readonly topics: Record<string, string | null>; readonly authors: Record<string, readonly [string, number] | null> }

/** Records the heads it read inside each write, so a fold that read other heads has another state root. */
const program: DomainProgram = {
  hash: 'e'.repeat(64),
  reduce(state, _command, input, ctx: DomainFoldContext) {
    if ((input as { refuse?: boolean }).refuse === true) throw new ProgramRejectedError('refused')
    const heads = ctx.foldHeads()
    const seen: Seen = {
      topics: Object.fromEntries(TOPICS.map(t => [t, heads.topics.get(t) ?? null])),
      authors: Object.fromEntries(AUTHOR_HEX.map(a => {
        const h = heads.authors.get(authorHeadKey(a)!)
        return [a.slice(0, 8), h === undefined ? null : [h.opId, h.authorTimestampMs] as const]
      })),
    }
    return { state: [...((state as Seen[] | null) ?? []).slice(-2), seen] }
  },
}
const authority: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'unmetered' }) }
const logId = bytesToHex(sha256Sync(utf8('verify:page-log-fold-heads')))

function engine(): DomainFoldEngine {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics: [...TOPICS], logId })
  e.registerProgram(program)
  for (const t of TOPICS) e.bindInitial(t, program.hash, [])
  return e
}

const apply = (e: DomainFoldEngine, fact: SignedFact) =>
  e.applyBatch({ facts: [fact], authorityPosition: 0, authority, statementTimeMs: 0, isSettled: true })

const headsOf = (e: DomainFoldEngine) => {
  const h = e.foldHeads()
  return { topics: Object.fromEntries(h.topics), authors: Object.fromEntries(h.authors), known: h.known }
}

describe('page-log fold heads: what the fold keeps of its history, from a checkpoint as from the genesis', () => {
  it('match the reference model before and after each write, and a checkpoint at any cut carries them', async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(stepArb, { minLength: 1, maxLength: 14 }), fc.nat(), async (steps, cutSeed) => {
        const full = engine()
        const cut = cutSeed % (steps.length + 1)
        let resumed: DomainFoldEngine | null = cut === 0 ? engine() : null
        const topicHeads = new Map<string, string>()
        const authorHeads = new Map<string, { opId: string; authorTimestampMs: number }>()
        for (const [i, step] of steps.entries()) {
          const by = AUTHORS[step.author]!
          const timeMs = 1_000 + i
          const fact = signFact({
            v: 1, author: by.publicKey, authorTime: timeMs, target: { kind: 'log', logId }, label: 'public',
            parts: step.topics.map((topic, p) => ({ kind: 'command' as const, topic, command: 'add', input: { refuse: step.refused && p === 0 } })),
            nonce: utf8(`n${i}`),
          }, by.signingSeed)
          const factId = computeFactId(fact)
          const before: Seen = {
            topics: Object.fromEntries(TOPICS.map(t => [t, topicHeads.get(t) ?? null])),
            authors: Object.fromEntries(AUTHOR_HEX.map(a => {
              const h = authorHeads.get(principalIdHexSync(hexToBytes(a)))
              return [a.slice(0, 8), h === undefined ? null : [h.opId, h.authorTimestampMs] as const]
            })),
          }
          const { outcomes } = await apply(full, fact)
          expect(outcomes.every(o => o.status === 'accepted')).toBe(!step.refused)
          if (!step.refused) {
            for (const t of step.topics) {
              topicHeads.set(t, factId)
              // Inside the write, every part read the heads as they stood before the whole fact
              expect((full.getTopicState(t) as Seen[]).at(-1)).toEqual(before)
            }
            // The fold keeps an author's head by principal id
            authorHeads.set(principalIdHexSync(by.publicKey), { opId: factId, authorTimestampMs: timeMs })
          }
          expect(headsOf(full)).toEqual({ topics: Object.fromEntries(topicHeads), authors: Object.fromEntries(authorHeads), known: true })
          if (resumed !== null) await apply(resumed, fact)
          if (i + 1 === cut) {
            resumed = engine()
            resumed.importState(full.exportState())
            expect(headsOf(resumed)).toEqual(headsOf(full))
          }
        }
        expect(headsOf(resumed!)).toEqual(headsOf(full))
        expect(resumed!.computeStateRoot()).toBe(full.computeStateRoot())
        for (const t of TOPICS) expect(resumed!.getTopicState(t)).toEqual(full.getTopicState(t))
      }),
      { numRuns: 60 },
    )
  }, 300_000)

  it('commits author heads in the state root', async () => {
    const one = engine()
    const two = engine()
    const write = (by: number, n: number, topic: Topic) => signFact({
      v: 1, author: AUTHORS[by]!.publicKey, authorTime: n, target: { kind: 'log', logId }, label: 'public',
      parts: [{ kind: 'command', topic, command: 'add', input: {} }], nonce: utf8(`w${n}`),
    }, AUTHORS[by]!.signingSeed)
    // Topic b ends on the same write in both; what differs is who wrote last before it on a
    const shared = write(2, 9, 'b')
    await apply(one, write(0, 1, 'a'))
    await apply(two, write(1, 1, 'a'))
    await apply(one, shared)
    await apply(two, shared)
    expect(one.getTopicLastOp('b')).toBe(two.getTopicLastOp('b'))
    expect(one.computeStateRoot()).not.toBe(two.computeStateRoot())
  })

  it('a promoted live prefix matches cold replay and excludes subsequent provisional writes from checkpoints', async () => {
    let time = Date.now()
    const now = () => time
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), autoAnchor: false, now })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    const source = 'export default { reduce(state, tx) { return tx.payload < 0 ? { ok: false, reason: "negative" } : { ok: true, state: state + tx.payload } } }'
    const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: 0 })).ok).toBe(true)
    const open = () => LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0, checkpoints: { publishEvery: 0, trust: 'none' } })
    const app = await open()
    await app.sync()
    for (const n of [3, -1]) {
      time += 10
      await app.write('counter', 'add', n)
    }
    await app.sync()
    expect(app.session.unfinalFacts('app')).toBe(2)
    const before = app.session.costs().foldedFacts
    await host.anchor()
    time += SLACK_MS + 1
    await host.anchor()
    await app.sync()
    expect(app.session.unfinalFacts('app')).toBe(0)
    expect(app.session.costs().foldedFacts).toBe(before)
    const cold = await open()
    await cold.sync()
    const replay = cold.session.getEngine('app')
    expect([...replay.listOutcomes()].map(o => o.status).sort()).toEqual(['accepted', 'rejected'])
    expect(app.session.getEngine('app').listOutcomes()).toEqual(replay.listOutcomes())
    expect(app.session.getEngine('app').computeStateRoot()).toBe(replay.computeStateRoot())
    time += 10
    await app.write('counter', 'add', 5)
    expect(app.session.getEngine('app').computeStateRoot()).not.toBe(replay.computeStateRoot())
    const { settledHeight: _height, ...state } = replay.exportState()
    expect((await app.session.exportCheckpoint('app'))?.header.state).toEqual(state)
    await cold.close()
    await app.close()
  })

  it('end to end: SQL and ctx last writes answer alike from a published checkpoint and from the genesis', async () => {
    const PROBE = `import { openDb } from 'chronolog:sqlite';
    const heads = (ctx, who) => {
      const r = openDb(null).query("SELECT chronolog_topic_last_op('counter'), chronolog_topic_last_op('probe'), chronolog_author_last_op(?)", [who]).rows[0];
      return { counter: r[0], probe: r[1], author: r[2], vmAuthor: ctx.authorLastOpId(who), time: ctx.authorLastOpTime(who) };
    };
    export default {
      reduce(state, tx, ctx) { return { ok: true, state: [...(state ?? []).slice(-2), tx.payload.who.map(w => heads(ctx, w))] }; },
      query(state, input, ctx) { return input.who.map(w => heads(ctx, w)); },
    };`
    const COUNTER = 'export default { reduce(state) { return { ok: true, state: { n: ((state && state.n) || 0) + 1 } }; } };'
    const sqliteDriver = await createSqliteCasDriver()

    await fc.assert(
      fc.asyncProperty(
        fc.array(fc.record({ by: fc.nat(1), topic: fc.constantFrom('counter', 'probe') }), { minLength: 1, maxLength: 8 }),
        fc.array(fc.record({ by: fc.nat(1), topic: fc.constantFrom('counter', 'probe') }), { maxLength: 5 }),
        async (head, tail) => {
          const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
          const owner = createLogIdentity()
          const writer = createLogIdentity()
          const stranger = createLogIdentity()
          const genesis = await createLog(host, {
            creator: owner,
            // The service signs the anchors: writes are final SLACK_MS after their author time
            finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
            domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter', 'probe'] }],
          })
          await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
          const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
          const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox({ sqliteDriver }) } })
          await setup.bootFromHost()
          for (const [topic, source] of [['counter', COUNTER], ['probe', PROBE]] as const) {
            const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
            expect((await setup.bindTopic({ domain: 'app', topic, module, initialState: null })).ok).toBe(true)
          }
          const who = [owner.publicKeyHex, writer.publicKeyHex, stranger.publicKeyHex]
          const open = (identity: typeof owner, checkpoints?: { trust?: 'none'; publishEvery?: number }) =>
            LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: checkpoints ?? { publishEvery: 0 } })
          const devices = [await open(owner), await open(writer)]
          const run = async (steps: readonly { by: number; topic: 'counter' | 'probe' }[]) => {
            for (const s of steps) {
              const op = await devices[s.by]!.write(s.topic, 'go', s.topic === 'probe' ? { who } : null)
              await devices[s.by]!.sync()
              expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
            }
            for (const d of devices) await d.sync()
          }
          await run(head)
          expect((await devices[0]!.publishCheckpoint('app')).length).toBe(1)
          await run(tail)

          const fromCheckpoint = await open(createLogIdentity())
          await fromCheckpoint.caughtUp()
          expect(fromCheckpoint.session.checkpointBaseOf('app')).toBeDefined()
          const replayed = await open(createLogIdentity(), { trust: 'none' })
          await replayed.caughtUp()
          expect(replayed.session.checkpointBaseOf('app')).toBeUndefined()
          const engines = [devices[0]!, fromCheckpoint, replayed].map(r => r.session.getEngine('app'))
          for (const e of engines.slice(1)) {
            expect(headsOf(e)).toEqual(headsOf(engines[0]!))
            expect(e.computeStateRoot()).toBe(engines[0]!.computeStateRoot())
          }
          const answer = await replayed.query<{ author: string | null; vmAuthor: string | null }[]>('probe', { who })
          expect(await fromCheckpoint.query('probe', { who })).toEqual(answer)
          // Each author's last write as the fold keeps it; one that never wrote has none
          expect(answer.map(a => a.author)).toEqual(who.map(w => engines[0]!.foldHeads().authors.get(authorHeadKey(w) ?? '')?.opId ?? null))
          expect(answer.map(a => a.vmAuthor)).toEqual(answer.map(a => a.author))
          for (const r of [...devices, fromCheckpoint, replayed]) await r.close()
        },
      ),
      { numRuns: 5 },
    )
  }, 600_000)
})
