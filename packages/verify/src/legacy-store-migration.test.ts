import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import { runTlaCheck } from './tla.js'

interface LegacyFixture {
  readonly logs: readonly { readonly logId: string; readonly moduleHash: string; readonly modernModuleHash: string; readonly sharedModuleHash: string }[]
  readonly unknownHash: string
  readonly publicPointer: string
  readonly entries: readonly { readonly key: string; readonly value: string }[]
}
const fixture = JSON.parse(gunzipSync(readFileSync(new URL('../../../test/fixtures/legacy-store/pq650-shared-store.json.gz', import.meta.url))).toString()) as LegacyFixture

describe('frozen private grants during a legacy store upgrade', () => {
  it('refutes model mutations that enroll a new scope or collect before every old body is retained', async () => {
    const root = new URL('../../../specs/tla/LegacyStoreMigration.', import.meta.url)
    const source = readFileSync(new URL(`${root.href}tla`), 'utf8')
    const config = readFileSync(new URL(`${root.href}cfg`), 'utf8')
    const widened = source.replace('IF s \\in LegacyScopes THEN FrozenRoots(s) ELSE {}', 'IF s \\in LegacyScopes THEN FrozenRoots(s) ELSE newRefs')
    const earlyGc = source.replace('Collect ==\n  /\\ alive\n  /\\ retained = Nodes\n  /\\ phase \\in {"installing", "ready"}', 'Collect ==\n  /\\ alive')
    for (const [mutant, violation] of [[widened, 'SelectionFrozen'], [earlyGc, 'NoPrematureCollection']] as const) {
      expect(mutant).not.toBe(source)
      const result = await runTlaCheck({ source: mutant, config, maxStates: 10000, maxDepth: 32 })
      expect(result.verdict).toBe('refuted')
      expect(result.violationName).toBe(violation)
    }
  })

  it('never widens old or newly created scopes under generated references, aliases, links, reopen and collection', async () => {
    await fc.assert(fc.asyncProperty(
      fc.boolean(),
      fc.array(fc.record({ guesses: fc.array(fc.nat(8), { minLength: 1, maxLength: 6 }), alias: fc.boolean(), bare: fc.boolean() }), { minLength: 1, maxLength: 3 }),
      async (legacyFirst, requests) => {
        const store = new MemoryBytesStore(), opened = new Set<ApplicationSession>()
        await store.putMany(fixture.entries.map(({ key, value }) => ({ key, value: Uint8Array.from(Buffer.from(value, 'base64')) })))
        const targets = [...fixture.logs.flatMap(log => [log.moduleHash, log.modernModuleHash]), fixture.unknownHash]
        const close = async (session: ApplicationSession): Promise<void> => { await session.close(); opened.delete(session) }
        const open = async (logId: string, applicationId?: string): Promise<ApplicationSession> => {
          const session = await createApplicationSession({ device: await openApplicationDevice({ store }), logId,
            ...(applicationId === undefined ? {} : { applicationId }), autoGc: false })
          opened.add(session)
          return session
        }
        try {
          if (legacyFirst) await close(await open(fixture.logs[0]!.logId))
          for (const request of requests) {
            const device = await openApplicationDevice({ store })
            const hashes = [...new Set(request.guesses.map(index => targets[index % targets.length]!))]
            const origin = await createLogGenesis({ privateLog: true,
              creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
              topics: { claims: { module: 'chronolog/crdt', export: 'lwwMap', initialState: {
                refs: hashes.map(hash => request.bare ? hash : `cas:sha256-${hash}`), pointer: `cas:sha256-${fixture.publicPointer}`,
              } } },
            })
            const applicationId = request.alias ? fixture.logs[0]!.logId : undefined
            const session = await createApplicationSession({ device, genesis: origin.genesisBytes, casNodes: origin.casNodes,
              epochKeys: new Map([[0, origin.epoch0Key!]]), ...(applicationId === undefined ? {} : { applicationId }), autoGc: false })
            opened.add(session)
            const pointer = await session.cas.put(utf8('new reference cannot claim an old body'), hashes, 'private')
            const publication = await session.cas.beginPublication(hashes)
            await publication.finish({ owners: [{ owner: `new-claims/${session.logId}`, roots: [pointer, ...hashes] }] })
            for (const hash of targets) expect(await session.cas.get(hash, 'private')).toBeNull()
            expect(await session.exportCasNodes(targets, true, { subgraph: true })).toEqual([])
            const id = session.logId
            await close(session)
            // A new origin is now a saved origin. It still cannot enter the already frozen
            // legacy cohort on a later open or use its persisted hash claims as grants.
            const reopened = await open(id, applicationId)
            for (const hash of targets) expect(await reopened.cas.get(hash, 'private')).toBeNull()
            await reopened.collectGarbage()
            await close(reopened)
          }
          for (const log of fixture.logs) {
            const session = await open(log.logId)
            for (const hash of [log.moduleHash, log.modernModuleHash, log.sharedModuleHash]) expect(await session.cas.get(hash, 'private')).not.toBeNull()
            for (const other of fixture.logs.filter(other => other.logId !== log.logId)) {
              expect(await session.cas.get(other.moduleHash, 'private')).toBeNull()
              expect(await session.cas.get(other.modernModuleHash, 'private')).toBeNull()
            }
            expect(await session.cas.get(fixture.unknownHash, 'private')).toBeNull()
            await close(session)
          }
          expect(await new ContentAddressedStore({ store }).get(fixture.unknownHash, 'private')).not.toBeNull()
        } finally { for (const session of opened) await session.close() }
      },
    ), { numRuns: 12 })
  })
})
