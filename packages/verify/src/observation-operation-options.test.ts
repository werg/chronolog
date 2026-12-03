import { MessageChannel } from 'node:worker_threads'
import { expect, it } from 'vitest'
import fc from 'fast-check'
import { MemoryBytesStore } from '@chronolog/records'
import { createApplicationOwner, createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import { connectApplicationOwner } from '../../peer-session/src/worker-application.js'
import type { ApplicationWorkerEndpoint } from '../../peer-session/src/worker-transport.js'

it('generated observation handles retain caller identity through MessagePort retry and a cold owner reopen', async () => {
  await fc.assert(fc.asyncProperty(
    fc.array(fc.record({ export: fc.boolean(), nonce: fc.nat(999_999), timestamp: fc.integer({ min: 10, max: 10_000 }) }), { minLength: 1, maxLength: 4 }),
    async actions => {
      const store = new MemoryBytesStore(), device = await openApplicationDevice({ store, create: true })
      const genesis = await createLogGenesis({ privateLog: false,
        creator: { publicKey: device.identity.publicKey, administrator: true },
      })
      const session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
      const owner = createApplicationOwner(session), channel = new MessageChannel()
      owner.attach(channel.port1 as unknown as ApplicationWorkerEndpoint)
      const client = await connectApplicationOwner(channel.port2 as unknown as ApplicationWorkerEndpoint, { applicationId: session.logId })
      const recorded: { operationId: string; id: string; timestamp: string }[] = []
      try {
        await (await session.updateReducers({ topics: {
          $observations: { module: 'chronolog/observations' }, $exports: { module: 'chronolog/exports' },
        }, authorTimestampMs: 1n })).materialized()
        for (const [index, action] of actions.entries()) {
          const name = 'observation-' + index, projection = { kind: 'json-path' as const, topic: '$devices', path: [] }
          // Distinct caller namespaces may submit identical control changes; only exact
          // retries of the same namespace/ID can reuse the retained signed operation.
          const prior: string[] = []
          for (const binding of ['left', 'right']) {
            const options = { operationId: `${binding}-${index}-${action.nonce}`, authorTimestampMs: BigInt(action.timestamp) }
            const invoke = () => action.export
              ? client.observations.defineExport({ name, projection, recipients: ['a'.repeat(64)], disclosure: 'full-replay' }, options)
              : client.observations.connect({ name, source: 'a'.repeat(64), projection }, options)
            const operation = await invoke()
            expect((await operation.materialized()).outcome).toBe('accepted')
            const info = await operation.inspect()
            expect(info.operationId).toBe(options.operationId)
            expect(info.authorTimestampMs).toBe(String(options.authorTimestampMs))
            expect(prior).not.toContain(info.opId)
            prior.push(info.opId)
            const digest = session.revision().digest
            expect((await (await invoke()).inspect()).opId).toBe(info.opId)
            expect((await (await client.operations.get(options.operationId))!.inspect()).opId).toBe(info.opId)
            expect((await (await client.operations.retry(options.operationId)).inspect()).opId).toBe(info.opId)
            expect(session.revision().digest).toBe(digest)
            recorded.push({ operationId: options.operationId, id: info.opId, timestamp: String(options.authorTimestampMs) })
          }
        }
      } finally { await client.detach(); await owner.close(); await device.close() }
      const reopenedDevice = await openApplicationDevice({ store })
      const reopened = await createApplicationSession({ device: reopenedDevice, logId: session.logId })
      try {
        for (const item of recorded) {
          const operation = await reopened.operations.get(item.operationId)
          expect(await operation!.inspect()).toMatchObject({ opId: item.id, operationId: item.operationId, authorTimestampMs: item.timestamp })
          expect((await reopened.operations.retry(item.operationId)).id).toBe(item.id)
        }
      } finally { await reopened.close(); await reopenedDevice.close() }
    },
  ), { numRuns: 6, examples: [[[{ export: false, nonce: 0, timestamp: 10 }, { export: true, nonce: 1, timestamp: 20 }]]] })
})
