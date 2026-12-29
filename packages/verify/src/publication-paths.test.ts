import { expect, it } from 'vitest'
import * as fc from 'fast-check'
import { seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogService, LogSession, createLog, createLogIdentity } from '@chronolog/peer-session'
import { createInProcessSandbox } from '@chronolog/materializer'

it('applies signed host path reservations to page-log releases at the first component', async () => {
  for (const reservedPathRoots of [[], ['api', '~*']]) {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = createInProcessSandbox()
    const session = await LogSession.open({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox } })
    try {
      await session.bootFromHost()
      const imports = await seedStandardModules(cas)
      expect((await session.bindTopic({
        topic: 'releases', module: imports['chronolog/publications']!, exportName: 'signedReleases', imports, config: { reservedPathRoots }, initialState: null,
      })).ok).toBe(true)
      let at = Date.now() + 1
      await fc.assert(fc.asyncProperty(fc.constantFrom('api', 'api-old', 'assets', '~preview', '_tendril'), fc.boolean(), async (root, nested) => {
        const path = nested ? 'assets/' + root + '/page' : root + '/page'
        const reserved = !nested && reservedPathRoots.length > 0 && (root === 'api' || root.startsWith('~'))
        const res = await session.authorCommand({ topic: 'releases', command: 'publish', authorTimeMs: at++, input: {
          action: 'publish', entry: path, treeRoot: 'cas:sha256-' + 'b'.repeat(64),
          files: [{ path, hash: 'a'.repeat(64), size: 1, type: 'text/plain' }],
        } })
        const outcome = res.provisionalOutcome
        expect(outcome?.status, outcome?.reason).toBe(reserved ? 'rejected' : 'accepted')
        if (reserved) expect(outcome?.reason).toContain('invalid_publication_file')
      }), { numRuns: 12, examples: [['api', false], ['~preview', false], ['api-old', false], ['api', true]] })
    } finally { sandbox.dispose() }
  }
}, 120_000)
