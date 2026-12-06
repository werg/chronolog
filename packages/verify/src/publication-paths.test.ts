import { expect, it } from 'vitest'
import fc from 'fast-check'
import { createApplicationSession, createLogGenesis, MemoryBytesStore, openApplicationDevice, controlFamilyTopic, DEFAULT_KEY_GROUP } from '@chronolog/peer-session'

it('applies signed host path reservations to public and private releases at the first component', async () => {
  for (const reservedPathRoots of [[], ['api', '~*']]) {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const log = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, publisher: true, writer: true, reader: true },
      privateLog: true, topics: { $publications: { module: 'chronolog/publications', export: 'signedReleases', config: { reservedPathRoots } } },
    })
    const session = await createApplicationSession({ device, genesis: log.genesisBytes, casNodes: log.casNodes, epochKeys: new Map([[0, log.epoch0Key!]]) })
    try {
      const content = await session.content.put(new Uint8Array([5]), { visibility: 'private', deduplicate: true, releaseKey: '12'.repeat(32), mediaType: 'text/plain' })
      await fc.assert(fc.asyncProperty(fc.constantFrom('api', 'api-old', 'assets', '~preview', '_tendril'), fc.boolean(), async (root, nested) => {
        const path = nested ? 'assets/' + root + '/page' : root + '/page'
        const reserved = !nested && reservedPathRoots.length > 0 && (root === 'api' || root.startsWith('~'))
        for (const privateRelease of [true, false]) {
          const result = await session.simulate({ visibility: privateRelease ? 'encrypted' : 'public', updates: [{
            topic: privateRelease ? controlFamilyTopic('publications', DEFAULT_KEY_GROUP) : '$publications',
            input: { action: 'publish', entry: path, treeRoot: 'cas:sha256-' + 'b'.repeat(64),
              files: [{ path, hash: 'a'.repeat(64), size: 1, type: 'text/plain', ...(privateRelease ? { content: { ...content } } : {}) }] },
          }] })
          expect(result.outcome, result.rejectionCode ?? undefined).toBe(reserved ? 'rejected' : 'accepted')
          if (reserved) expect(result.rejectionCode).toBe('invalid_publication_file')
        }
      }), { numRuns: 12, examples: [[ 'api', false ], [ '~preview', false ], [ 'api-old', false ], [ 'api', true ]] })
    } finally { await session.close() }
  }
})
