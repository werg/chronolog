import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession, LogService, createLog, createLogIdentity } from '@chronolog/peer-session'
import { bindLogEffects } from '@chronolog/peer-session/effects'
import { describe, expect, it } from 'vitest'
import { effectPayloadDigest, type EffectProgramConfig } from '../../protocol/src/effect-values.js'

/** Each `pay` names its effect by `ctx.effectId`; `revise` changes the intention after a release. */
const PAYMENTS = `export default {
  reduce(state, tx, ctx) {
    const s = state && state.intentions ? state : { intentions: {} };
    if (tx.payload.revise) {
      const prior = s.intentions[tx.payload.revise];
      if (!prior) return { ok: false, code: 'unknown_intention' };
      return { ok: true, state: { intentions: { ...s.intentions, [prior.id]: { ...prior, payload: { ...prior.payload, amount: tx.payload.amount } } } } };
    }
    const id = ctx.effectId('pay:' + tx.updateIndex);
    if (s.intentions[id]) return { ok: true, state: s };
    return { ok: true, state: { intentions: { ...s.intentions, [id]: { id, topic: 'payments', payload: { amount: tx.payload.amount, to: tx.payload.to } } } } };
  },
  query(state, input) {
    if (input && input.query === 'intention') return (state && state.intentions && state.intentions[input.arguments.effectId]) || null;
    return state;
  },
};`

const CONFIG: EffectProgramConfig = {
  format: 'chronolog-effect-program/v1', source: { topic: 'payments', query: 'intention' }, capability: 'administrator', destinations: ['audit', 'ledger'],
}

describe('ordinary pinned effect decisions', () => {
  it('uses the pinned source query, reviewed digest and immutable release row', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['payments'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await app.sync()
      const module = `cas:sha256-${await app.cas.put(utf8(PAYMENTS), [], 'public')}`
      expect((await app.session.bindTopic({ domain: 'app', topic: 'payments', module, initialState: { intentions: {} } })).ok).toBe(true)
      await bindLogEffects(app, CONFIG)
      await app.sync()
      const pay = await app.write('payments', 'pay', { amount: 5, to: 'bob' })
      expect(await pay.materialized()).toMatchObject({ outcome: 'accepted' })
      const intentions = (await app.query<{ intentions: Record<string, { id: string; payload: unknown }> }>('payments', null)).intentions
      const intent = Object.values(intentions)[0]!
      const input = { effectId: intent.id, destination: 'ledger', payloadDigest: effectPayloadDigest(intent.payload as never) }
      const effects = app.effects()
      const release = (value: typeof input) => effects.request(value)
      const read = () => app.query('effects', { query: 'release', arguments: { effectId: intent.id } })

      // A digest that is not the reviewed source intention's is refused and records nothing
      expect(await (await release({ ...input, payloadDigest: 'a'.repeat(64) })).materialized())
        .toMatchObject({ outcome: 'rejected', rejectionCode: 'effect_payload_mismatch' })
      expect(await read()).toBeNull()

      const accepted = await release(input)
      expect(await accepted.materialized()).toMatchObject({ outcome: 'accepted' })
      const retained = await read()
      expect(retained).toMatchObject({ effectId: intent.id, payload: intent.payload, releaseOpId: expect.stringMatching(/^[0-9a-f]{64}$/u), destination: 'ledger' })

      // The same decision again is idempotent; another destination for the same effect conflicts
      expect(await (await release(input)).materialized()).toMatchObject({ outcome: 'accepted' })
      expect(await (await release({ ...input, destination: 'audit' })).materialized())
        .toMatchObject({ outcome: 'rejected', rejectionCode: 'effect_release_conflict' })
      // A destination outside the reviewed config is refused before any lookup
      expect(await (await release({ ...input, destination: 'other' })).materialized())
        .toMatchObject({ outcome: 'rejected', rejectionCode: 'effect_destination_denied' })

      // Revising the source intention later never rewrites the recorded release
      expect(await (await app.write('payments', 'revise', { revise: intent.id, amount: 99 })).materialized()).toMatchObject({ outcome: 'accepted' })
      expect(await read()).toEqual(retained)

      // The effects topic's binding is sealed: it cannot be rebound to another program
      const rebound = await app.session.bindTopic({ domain: 'app', topic: 'effects', module, initialState: {} })
      expect(rebound.ok).toBe(false)
      expect(await read()).toEqual(retained)
    } finally { await app.close() }
  }, 120_000)
})
