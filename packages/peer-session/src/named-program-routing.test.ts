import { expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import { defineApplication, defineCommand } from './definition.js'
import { createApplicationOwner } from './session-owner.js'
import { connectApplicationOwner } from './worker-application.js'
import type { ApplicationSubmission } from './operation.js'

const program = (increment: boolean): string => `
import { defineReducer } from 'chronolog/reducer';
export default defineReducer({ initialState: 0,
  commands: { set: { input: { type: 'integer' }, run(_state, value) { return { state: value }; } },
    ${increment ? "increment: { input: { type: 'integer' }, run(state, value) { return { state: state + value }; } }," : ''}
  }, queries: { total: { input: { type: 'null' }, run(state) { return state; } } },
});`

it('resolves unique names once, rejects ambiguity, and compiles described inputs before signing', async () => {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const genesis = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, reader: true, writer: true, administrator: true }, privateLog: false,
    imports: { 'app/left': program(true), 'app/right': program(false), 'app/raw': 'export default { reduce(state) { return { ok: true, state }; }, query(state) { return state; } };' }, topics: { 'team.left': { module: 'app/left' }, right: { module: 'app/right' }, raw: { module: 'app/raw' } },
  })
  const definition = defineApplication({ id: 'named-routing', version: '1', commands: { setLeft: defineCommand({ description: 'Set left', input: { type: 'integer' }, topic: 'team.left', command: 'set' }) }, queries: {} })
  const session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes, definition })
  try {
    await (await session.command('setLeft', 1)).materialized()
    await (await session.command('increment', 2)).materialized()
    await (await session.command('right:set', 7)).materialized()
    expect((await session.query('team.left.total')).value).toBe(3)
    expect((await session.query('right.total')).value).toBe(7)
    const revision = session.revision().digest
    await expect(session.command('set', 4)).rejects.toThrow('APPLICATION_COMMAND_UNKNOWN')
    await expect(session.query('total')).rejects.toThrow('APPLICATION_QUERY_UNKNOWN')
    await expect(session.command('increment', 'bad')).rejects.toThrow('APPLICATION_INPUT_INVALID')
    expect(session.revision().digest).toBe(revision)
  } finally { await session.close() }
})

it('keeps accepted conflict alternatives explicit across simulation, native inspection and attached owners', async () => {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const genesis = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, reader: true, writer: true, administrator: true }, privateLog: false,
    imports: { 'app/notes': `export default {
      reduce(state, tx) { return { ok: true, state: { value: tx.payload.arguments, conflicts: state?.conflicts ?? 0 } }; },
      onConflict(state) { return { ok: true, state: { ...state, conflicts: (state?.conflicts ?? 0) + 1 } }; },
      query(state) { return state; },
      describe() { return { commands: [{ name: 'set', input: { type: 'integer' } }], queries: [{ name: 'value', input: { type: 'null' } }] }; },
    };` }, topics: { notes: { module: 'app/notes' } },
  })
  const session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
  const owner = createApplicationOwner(session), channel = new MessageChannel()
  owner.attach(channel.port1)
  const client = await connectApplicationOwner(channel.port2, { applicationId: session.applicationId })
  try {
    await (await session.command('set', 1)).materialized()
    const candidate: ApplicationSubmission = { operationId: 'stale-edit', updates: [{ topic: 'notes', input: { command: 'set', arguments: 2 } }],
      assumptions: { checks: [{ kind: 'topic_revision', topic: 'notes', lastOpId: null }], onFailed: 'record_conflict' },
    }
    for (const simulation of [await session.simulate(candidate), await client.simulate(candidate)]) expect(simulation).toMatchObject({ outcome: 'accepted', conflictRecorded: true })
    expect((await session.query('value')).value).toEqual({ value: 1, conflicts: 0 })
    const operation = await session.submit(candidate)
    expect(await operation.materialized()).toMatchObject({ outcome: 'accepted', conflictRecorded: true })
    const attached = await client.operations.get(operation.id)
    expect(attached).not.toBeNull()
    expect((await attached!.inspect()).materialized).toMatchObject({ outcome: 'accepted', conflictRecorded: true })
    expect((await session.query('value')).value).toEqual({ value: 1, conflicts: 1 })
  } finally { await client.close(); await owner.close() }
})
