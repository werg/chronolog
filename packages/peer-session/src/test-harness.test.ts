import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { createLogSessionTest, createReducerTest, createTestLog, testReplayDeterminism } from './testing.js'

const COUNTER_SOURCE = `
export default {
  reduce(state, tx, ctx) {
    const n = typeof state === 'number' ? state : 0;
    if (typeof tx.payload !== 'number' || !Number.isFinite(tx.payload)) {
      ctx.reject('invalid_delta');
    }
    if (n + tx.payload < 0) {
      return { ok: false, code: 'negative_balance', detail: 'cannot go below zero' };
    }
    return { ok: true, state: n + tx.payload };
  },
  query(state) {
    return typeof state === 'number' ? state : 0;
  },
};
`

const NAMED_LEDGER_SOURCE = `
import { defineReducer } from 'chronolog/reducer';

export default defineReducer({
  initialState: { balance: 0 },
  commands: {
    deposit: {
      input: { type: 'object', properties: { amount: { type: 'number', minimum: 1 } }, required: ['amount'] },
      run(state, args) {
        return { balance: state.balance + args.amount };
      },
    },
    withdraw: {
      input: { type: 'object', properties: { amount: { type: 'number', minimum: 1 } }, required: ['amount'] },
      run(state, args, _tx, ctx) {
        if (state.balance < args.amount) ctx.reject('insufficient_funds');
        return { balance: state.balance - args.amount };
      },
    },
  },
  queries: {
    balance: {
      run(state) { return state.balance; },
    },
  },
});
`

describe('@chronolog/peer-session/testing consumer harness', () => {
  it('supports single-peer reducer unit tests with expectAccepted/expectRejected/simulate', async () => {
    const t = await createReducerTest<number>({ source: COUNTER_SOURCE, initialState: 10 })
    try {
      const sim = await t.simulate(5)
      expect(sim.ok).toBe(true)
      expect(await t.state()).toBe(10)

      const inc = await t.expectAccepted(5, { timestampMs: 100 })
      expect(inc.state).toBe(15)
      expect(await t.query()).toBe(15)

      const rej = await t.expectRejected(-50, 'negative_balance', { timestampMs: 200 })
      expect(rej.ok).toBe(false)
      expect(rej.rejectionCode).toBe('negative_balance')
      expect(await t.state()).toBe(15)

      await t.expectRejected('bad', 'invalid_delta', { timestampMs: 300 })
    } finally {
      await t.close()
    }
  })

  it('supports named ABI command() / namedQuery() with chronolog/reducer', async () => {
    const t = await createReducerTest<{ balance: number }>({ source: NAMED_LEDGER_SOURCE })
    try {
      const dep = await t.command('deposit', { amount: 25 }, { timestampMs: 10 })
      expect(dep.ok).toBe(true)
      expect(await t.namedQuery<number>('balance')).toBe(25)

      const over = await t.command('withdraw', { amount: 100 }, { timestampMs: 20 })
      expect(over.ok).toBe(false)
      expect(over.rejectionCode).toBe('insufficient_funds')
      expect(await t.namedQuery<number>('balance')).toBe(25)
    } finally {
      await t.close()
    }
  })

  it('converges across offline peers with out-of-order timestamps and private logs', async () => {
    const t = await createReducerTest<{ balance: number }>({
      source: NAMED_LEDGER_SOURCE,
      peers: ['alice', 'bob'],
      privateLog: true,
    })
    try {
      // Alice deposits 20 at t=10, Bob withdraws 15 at t=20 (fails locally before sync), Alice withdraws 15 at t=30
      await t.command('deposit', { amount: 20 }, { as: 'alice', timestampMs: 10 })
      const bobLocal = await t.command('withdraw', { amount: 15 }, { as: 'bob', timestampMs: 20 })
      expect(bobLocal.ok).toBe(false) // Bob hasn't seen Alice's deposit yet
      await t.command('withdraw', { amount: 15 }, { as: 'alice', timestampMs: 30 })

      await t.syncAll()
      const converged = await t.assertConverged({ query: 'balance', arguments: {} })
      // Canonical order: deposit(20)@10 -> bob withdraw(15)@20 (succeeds -> 5) -> alice withdraw(15)@30 (rejected)
      expect(converged.value).toBe(5)
      expect(await t.namedQuery<number>('balance', {}, 'alice')).toBe(5)
      expect(await t.namedQuery<number>('balance', {}, 'bob')).toBe(5)
    } finally {
      await t.close()
    }
  })

  it('verifies replay determinism across arrival orders via testReplayDeterminism', async () => {
    const res = await testReplayDeterminism<number>({
      source: COUNTER_SOURCE,
      initialState: 0,
      steps: [
        { peer: 'alice', input: 10, timestampMs: 100 },
        { peer: 'bob', input: -4, timestampMs: 200 },
        { peer: 'alice', input: 7, timestampMs: 150 },
        { peer: 'bob', input: -20, timestampMs: 250 },
      ],
    })
    // Order: +10@100 (10) -> +7@150 (17) -> -4@200 (13) -> -20@250 (rejected -> 13)
    expect(res.state).toBe(13)
    expect(res.stateRoot).toMatch(/^[0-9a-f]{64}$/u)
  })

  it('exposes createTestLog for multi-topic logs', async () => {
    const log = await createTestLog({
      peers: ['alice', 'bob'],
      imports: { 'app/counter': COUNTER_SOURCE },
      topics: {
        a: { module: 'app/counter', initialState: 1 },
        b: { module: 'app/counter', initialState: 2 },
      },
    })
    try {
      await log.submit([{ topic: 'a', input: 4 }, { topic: 'b', input: 8 }], { as: 'alice', timestampMs: 10 })
      await log.sync('alice', 'bob')
      await log.assertConverged({ topic: 'a' })
      await log.assertConverged({ topic: 'b' })
      expect(log.peer('bob').session.topic('a')).toBe(5)
      expect(log.peer('bob').session.topic('b')).toBe(10)
    } finally {
      await log.close()
    }
  })

  it('supports unified LogService/LogSession public + private domains via createLogSessionTest', async () => {
    const programHash = bytesToHex(sha256Sync(utf8('test/notes/v1')))
    const notesProgram = {
      hash: programHash,
      reduce(state: unknown, command: string, input: unknown) {
        const list = Array.isArray(state) ? (state as string[]) : []
        if (command === 'add') {
          const rawText = (input as { text?: unknown }).text
          const text = typeof rawText === 'string' ? rawText : ''
          return { state: [...list, text] }
        }
        throw new Error(`UNKNOWN:${command}`)
      },
    }
    const t = await createLogSessionTest({
      peers: ['alice', 'bob'],
      programs: [notesProgram],
      bindings: [
        { domain: 'public', topic: 'feed', programHash, initialState: [] },
        { domain: 'private', topic: 'notes', programHash, initialState: [] },
      ],
    })
    await t.command({ domain: 'public', topic: 'feed', command: 'add', input: { text: 'hello' }, as: 'alice', authorTimeMs: 1_700_000_005_000 })
    await t.command({ domain: 'private', topic: 'notes', command: 'add', input: { text: 'secret' }, as: 'bob', authorTimeMs: 1_700_000_006_000 })
    await t.syncAll()
    expect(t.assertConverged<string[]>('public', 'feed')).toEqual(['hello'])
    expect(t.assertConverged<string[]>('private', 'notes')).toEqual(['secret'])
    expect(t.host.canReadLabel('public')).toBe(true)
    expect(t.host.canReadLabel(t.privateGroupId!)).toBe(false)
  })
})
