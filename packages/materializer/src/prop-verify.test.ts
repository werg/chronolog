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

  it('names effects by the write, the place of the command and the slot', async () => {
    const result = await verify(`
      import { defineReducer } from 'chronolog/reducer';
      export default defineReducer({ initialState: null, commands: {
        publish: { input: { type: 'object', properties: {} },
          run(state, args, tx, ctx) {
            const id = ctx.effectId('receipt');
            if (id !== ctx.effectId('receipt') || id === ctx.effectId('other') || !/^[0-9a-f]{64}$/.test(id)) throw new Error('effect_identity_mismatch');
            return id;
          } },
      } });
    `)
    expect(result.verdict).toBe('passed-bounded')
    expect(result.scope).toMatchObject({ coverage: { accepted: 16, rejected: 16, namedInvocations: 16 } })
  })

  it('gives whoever calls every word, and refuses what is no word and a need that is none', async () => {
    const program = (word: string, needs: string) => `
      import { defineReducer } from 'chronolog/reducer';
      const made = defineReducer({ initialState: 0, commands: { retire: { input: { type: 'object', properties: {} },
        run(state, args, tx, ctx) { ctx.need('bind'); return ctx.can(${JSON.stringify(word)}, { at: '/' }) ? state + 1 : state; } } } });
      export default { reduce: made.reduce, describe: () => ({ commands: [{ name: 'retire', needs: ${JSON.stringify(needs)} }] }) };
    `
    expect(await verify(program('crm.sales', 'bind'))).toMatchObject({ verdict: 'passed-bounded', scope: { coverage: { accepted: 16 } } })
    expect(await verify(program('administrator', 'bind'))).toMatchObject({ verdict: 'passed-bounded', scope: { coverage: { accepted: 0 } } })
    for (const needs of ['administrator', 'do:retire']) {
      const result = await verify(program('bind', needs))
      expect(result).toMatchObject({ verdict: 'refuted', reason: 'describe_needs:retire' })
      expect(result.obligations).toContainEqual({ name: 'command_needs', status: 'failed' })
    }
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
