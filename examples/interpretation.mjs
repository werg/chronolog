import assert from 'node:assert/strict'
import console from 'node:console'
import { createApplicationSession, createLogGenesis, MemoryBytesStore, openApplicationDevice } from '@chronolog/peer-session'

// Composition changes pinned interpretation code, while retaining one application executor.
const interpretationSource = `
import { chronological } from 'chronolog/interpretation';
export const withFactCount = {
  derive(input) {
    const plan = chronological.derive(input);
    return { commands: plan.commands, context: { ...plan.context, factCount: input.facts.length } };
  }
};
`
const applicationSource = `
import { defineReducer } from 'chronolog/reducer';
export default defineReducer({
  initialState: 0,
  commands: {
    add: {
      input: { type: 'object', properties: { delta: { type: 'integer' } }, required: ['delta'] },
      requiredCapability: 'writer',
      run(state, args) { return state + args.delta; }
    }
  },
  queries: {
    total: {
      input: { type: 'object', properties: {} },
      run(state, args, ctx) { return { total: state, interpretedFacts: ctx.views.factCount }; }
    }
  }
});
`
const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
const created = await createLogGenesis({
  creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
  privateLog: false,
  imports: { 'app/interpretation': interpretationSource, 'app/counter': applicationSource },
  interpretation: { module: 'app/interpretation', export: 'withFactCount' },
  topics: { counter: { module: 'app/counter', initialState: 0 } },
})
const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
try {
  for (const delta of [2, 1]) {
    const receipt = await (await session.command('counter.add', { delta })).materialized()
    assert.equal(receipt.outcome, 'accepted', receipt.rejectionCode ?? undefined)
  }
  const result = await session.query('counter.total', {})
  assert.deepEqual(result.value, { total: 3, interpretedFacts: 2 })
  console.log(JSON.stringify({ value: result.value, revision: result.revision.digest }, null, 2))
} finally { await session.close(); await device.close() }
