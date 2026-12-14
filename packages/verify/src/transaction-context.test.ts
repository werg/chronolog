import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogService, LogSession, createLog, createLogIdentity } from '@chronolog/peer-session'

const source = `
export const gate = {
  reduce(state, tx) { return { ok: true, state: { id: tx.payload.id, opId: tx.opId } }; }
};
export const apply = {
  reduce(state, tx, ctx) {
    if (!Object.isFrozen(tx.updates) || !Object.isFrozen(tx.updates[0])) ctx.reject('mutable_context');
    const [approval, action] = tx.updates;
    if (tx.updates.length !== 2 || approval.topic !== 'gate' || action.topic !== 'result') ctx.reject('approval_required');
    const current = ctx.topic('gate');
    if (current.opId !== tx.opId || current.id !== tx.payload.id || approval.input.id !== tx.payload.id) ctx.reject('approval_mismatch');
    if (tx.payload.fail) ctx.reject('business_rejection');
    return { ok: true, state: tx.payload.id, events: [{ topic: 'applied', payload: tx.payload.id }] };
  }
};
`

interface Update { readonly topic: string; readonly input: unknown }

/** A fresh page log whose `gate` and `result` topics run the two exports of `source`. */
async function openLog(): Promise<{ readonly session: LogSession; readonly sandbox: QuickJsSandbox }> {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['gate', 'result'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const sandbox = new QuickJsSandbox()
  const session = await LogSession.open({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
  await session.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
  for (const [topic, exportName] of [['gate', 'gate'], ['result', 'apply']] as const) {
    expect((await session.bindTopic({ domain: 'app', topic, module, exportName, initialState: null })).ok).toBe(true)
  }
  return { session, sandbox }
}

describe('one immutable transaction context for every part of a write', () => {
  it('coordinates components against signed update order and working state, with atomic rollback', async () => {
    const approval: Update = { topic: 'gate', input: { id: 'reviewed' } }
    const action: Update = { topic: 'result', input: { id: 'reviewed' } }
    const cases: readonly { readonly updates: readonly Update[]; readonly code: string | null }[] = [
      { updates: [approval, action], code: null },
      { updates: [action, approval], code: 'approval_required' },
      { updates: [action], code: 'approval_required' },
      { updates: [approval, { topic: 'result', input: { id: 'substituted' } }], code: 'approval_mismatch' },
      { updates: [approval, { topic: 'result', input: { id: 'reviewed', fail: true } }], code: 'business_rejection' },
    ]
    for (const scenario of cases) {
      const { session, sandbox } = await openLog()
      try {
        const [first, ...more] = scenario.updates
        const res = await session.authorCommand({
          domain: 'app', topic: first!.topic, command: 'run', input: first!.input, authorTimeMs: Date.now() + 1,
          more: more.map(u => ({ topic: u.topic, command: 'run', input: u.input })),
        })
        const engine = session.getEngine('app')
        const outcomes = scenario.updates.map((_, i) => engine.getOutcome(res.factId, i))
        if (scenario.code === null) expect(outcomes.map(o => o?.status)).toEqual(['accepted', 'accepted'])
        else {
          // The refusing part names its code; every part of the write is rejected with it
          expect(outcomes.every(o => o?.status === 'rejected')).toBe(true)
          expect(outcomes.map(o => o?.reason ?? '').join(' ')).toContain(scenario.code)
          expect(engine.getTopicState('gate')).toBeNull()
          expect(engine.listEffects()).toEqual([])
        }
        expect(engine.getTopicState('result')).toBe(scenario.code === null ? 'reviewed' : null)
      } finally { sandbox.dispose() }
    }
  }, 120_000)
})
