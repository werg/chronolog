import { expect, it, vi } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { casRef, encodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import { ApplicationMessageWire, createFramedPeerConnectionPair } from '../../peer-session/src/network-wire.js'
import { deferred } from '../../peer-session/src/content-test-fixture.js'

const turn = (): Promise<void> => new Promise(resolve => { setImmediate(resolve) })

it('peer completion joins background replay and CAS ingestion under either completion order', async () => {
  await fc.assert(fc.asyncProperty(fc.record({
    privateLog: fc.boolean(),
    sourceInitiates: fc.boolean(),
    casFinishesFirst: fc.boolean(),
    surplus: fc.integer({ min: 1, max: 3 }),
    exportTurns: fc.integer({ min: 0, max: 3 }),
  }), async ({ privateLog, sourceInitiates, casFinishesFirst, surplus, exportTurns }) => {
    const sessions: ApplicationSession[] = []
    const links: Awaited<ReturnType<ApplicationSession['connectPeer']>>[] = []
    const releaseFacts = deferred<void>(), releaseCas = deferred<void>()
    const factsStarted = deferred<void>(), casStarted = deferred<void>()
    try {
      const devices = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
      devices.sort((a, b) => a.identity.publicKey.localeCompare(b.identity.publicKey))
      if (!sourceInitiates) devices.reverse()
      const [sourceDevice, receiverDevice] = devices as [typeof devices[number], typeof devices[number]]
      const created = await createLogGenesis({
        privateLog,
        creator: { publicKey: sourceDevice.identity.publicKey, wrapKey: sourceDevice.wrapKey.publicKey },
        members: [{ publicKey: receiverDevice.identity.publicKey, wrapKey: receiverDevice.wrapKey.publicKey, reader: true, writer: true }],
        imports: { reader: `import { get } from 'chronolog:cas'; export default {
          reduce(state, tx) { return { ok: true, state: tx.payload.ref ? JSON.parse(get(tx.payload.ref)).bytesHex : state }; }
        };` },
        topics: { value: { module: 'reader', initialState: null } },
      })
      for (const device of [sourceDevice, receiverDevice]) sessions.push(await createApplicationSession({
        device, genesis: created.genesisBytes, casNodes: created.casNodes,
        ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }),
      }))
      const [source, receiver] = sessions as [ApplicationSession, ApplicationSession]
      const visibility = privateLog ? 'encrypted' : 'public'
      await source.submit({ visibility, awaitMaterialized: true, authorTimestampMs: 10n,
        updates: [{ topic: 'value', input: {} }] })
      await receiver.mergeFacts(await source.exportFacts())
      // Vary the reconciliation path: a sole surplus is pushed directly, larger differences
      // require an explicit want. Neither path may publish completion before replay settles.
      for (let i = 1; i < surplus; i++) await source.submit({ visibility, awaitMaterialized: true,
        authorTimestampMs: BigInt(10 + i), updates: [{ topic: 'value', input: {} }] })
      const payload = utf8('verified replay depends on these bytes')
      const raw = encodeCasNode(payload), hash = hashCasNode(raw)
      await source.cas.putRaw(hash, raw, privateLog ? 'private' : 'public')
      const operation = await source.submit({ visibility, awaitMaterialized: true, authorTimestampMs: 20n,
        updates: [{ topic: 'value', input: { ref: casRef(hash) } }] })

      const ingest = receiver.ingestFacts.bind(receiver)
      vi.spyOn(receiver, 'ingestFacts').mockImplementation(async (facts, options) => {
        const result = await ingest(facts, options)
        if (facts.casNodes.some(node => node.hash === hash)) {
          // Real ingestion and replay run; only their completion notice is delayed. While it
          // is pending the receive processor must still service other protocol messages.
          return { materialized: result.materialized.then(() => { casStarted.resolve(); return releaseCas.promise }) }
        }
        if (facts.publicOps.length > 0 || facts.encryptedEnvelopes.length > 0) {
          factsStarted.resolve()
          return { materialized: result.materialized.then(() => releaseFacts.promise) }
        }
        return result
      })
      const exportFacts = source.exportFactsById.bind(source)
      vi.spyOn(source, 'exportFactsById').mockImplementation(async (...args) => {
        for (let i = 0; i < exportTurns; i++) await turn()
        return exportFacts(...args)
      })
      const exportCas = vi.spyOn(source, 'exportCasNodes')
      const sends = vi.spyOn(ApplicationMessageWire.prototype, 'send')
      const [a, b] = createFramedPeerConnectionPair()
      links.push(...await Promise.all([source.connectPeer({ connection: a }), receiver.connectPeer({ connection: b })]))
      let completed = false
      const syncing = links[1]!.synchronize().then(() => { completed = true })
      void syncing.catch(() => undefined)
      await Promise.all([factsStarted.promise, casStarted.promise])
      await turn()
      expect(completed).toBe(false)
      expect(sends.mock.calls.some(([message]) => (message as { kind: string }).kind === 'ready')).toBe(false)

      // Completing one pending phase must not hide the other, regardless of scheduling.
      const first = casFinishesFirst ? releaseCas : releaseFacts
      const second = casFinishesFirst ? releaseFacts : releaseCas
      first.resolve()
      await turn()
      await turn()
      expect(completed).toBe(false)
      expect(sends.mock.calls.some(([message]) => (message as { kind: string }).kind === 'ready')).toBe(false)
      second.resolve()
      await vi.waitFor(() => expect(completed).toBe(true), { timeout: 3000 })
      await syncing
      expect(receiver.topic('value')).toBe(bytesToHex(payload))
      expect(await receiver.opOutcome(operation.id)).toBe('accepted')
      expect(receiver.missingCasDependencies()).toEqual([])
      expect(receiver.revision().stateRoot).toBe(source.revision().stateRoot)
      // Status callbacks, round completion and explicit synchronize share the same in-flight
      // request, including while its reply's background materialization is still pending.
      expect(exportCas.mock.calls.filter(([hashes]) => hashes.includes(hash))).toHaveLength(1)
    } finally {
      releaseFacts.resolve(); releaseCas.resolve()
      await Promise.allSettled(links.map(link => link.close()))
      await Promise.allSettled(sessions.map(session => session.close()))
      vi.restoreAllMocks()
    }
  }), {
    numRuns: 8,
    examples: [
      [{ privateLog: false, sourceInitiates: false, casFinishesFirst: true, surplus: 1, exportTurns: 2 }],
      [{ privateLog: true, sourceInitiates: true, casFinishesFirst: false, surplus: 3, exportTurns: 1 }],
    ],
  })
})
