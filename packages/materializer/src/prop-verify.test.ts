import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { verifyReducerPackage } from './prop-verify.js'

async function verify(source: string) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const target = await putPackageDag(cas, {
    name: 'property-target', files: { 'index.js': utf8(source) }, exports: { '.': 'index.js' },
    builtins: ['chronolog:crypto'],
  })
  return (await verifyReducerPackage({ cas, targetRef: target.ref, seeds: [1, 2], runsPerSeed: 4, maxSteps: 4 })).result
}

describe('bounded property verification of the named ABI', () => {
  it('exercises described commands and malformed inputs, reporting both outcomes', async () => {
    const result = await verify(`
      import { defineReducer } from 'chronolog/reducer';
      export default defineReducer({ initialState: 0, commands: {
        add: { input: { type: 'object', properties: { amount: { type: 'integer', minimum: 1, maximum: 8 } }, required: ['amount'] },
          run(state, args) { return state + args.amount; } },
      } });
    `)
    expect(result.verdict).toBe('passed-bounded')
    expect(result.scope).toMatchObject({ coverage: { accepted: 16, rejected: 16, namedInvocations: 16 } })
  })

  it('preserves immediate deliberate rejection instead of executing following statements', async () => {
    const result = await verify(`
      export default {
        reduce(state, tx, ctx) { ctx.reject('blocked', 'policy'); throw new Error('continued_after_rejection'); },
      };
    `)
    expect(result.verdict).toBe('passed-bounded')
    expect(result.scope).toMatchObject({ coverage: { accepted: 0, rejected: 32 } })
  })

  it('uses the production effect identity in its bounded command context', async () => {
    const result = await verify(`
      import { defineReducer } from 'chronolog/reducer';
      import { applicationEffectId } from 'chronolog:crypto';
      export default defineReducer({ initialState: null, commands: {
        publish: { input: { type: 'object', properties: {} },
          run(state, args, tx, ctx) {
            const slot = 'update/' + tx.updateIndex + '/event/0';
            const id = ctx.effectId(slot);
            const expected = applicationEffectId({ logId: ctx.logId, topic: 'application', partition: 'public', author: tx.author, commandId: tx.operationId }, slot);
            if (id !== expected || !/^[0-9a-f]{64}$/.test(id)) throw new Error('effect_identity_mismatch');
            return id;
          } },
      } });
    `)
    expect(result.verdict).toBe('passed-bounded')
    expect(result.scope).toMatchObject({ coverage: { accepted: 16, rejected: 16, namedInvocations: 16 } })
  })

  it('finds a crash in a named command that malformed-only fuzzing cannot reach', async () => {
    const result = await verify(`
      import { defineReducer } from 'chronolog/reducer';
      export default defineReducer({ initialState: 0, commands: {
        explode: { input: { type: 'object', properties: {} }, run() { throw new Error('reachable_command_crash'); } },
      } });
    `)
    expect(result.verdict).toBe('refuted')
    expect(result.reason).toBe('reducer_threw:reachable_command_crash')
    expect(result.obligations).toContainEqual({ name: 'no_crash_on_fuzz', status: 'failed' })
  })
})
