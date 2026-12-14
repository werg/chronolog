import { expect, it } from 'vitest'
import fc from 'fast-check'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogService, LogSession, createLog, createLogIdentity } from '@chronolog/peer-session'

it('applies signed host path reservations to page-log releases at the first component', async () => {
  for (const reservedPathRoots of [[], ['api', '~*']]) {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['releases'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    const session = await LogSession.open({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
    try {
      await session.bootFromHost()
      const imports = await seedStandardModules(cas)
      expect((await session.bindTopic({
        domain: 'app', topic: 'releases', module: imports['chronolog/publications']!, exportName: 'signedReleases', imports, config: { reservedPathRoots }, initialState: null,
      })).ok).toBe(true)
      let at = Date.now() + 1
      await fc.assert(fc.asyncProperty(fc.constantFrom('api', 'api-old', 'assets', '~preview', '_tendril'), fc.boolean(), async (root, nested) => {
        const path = nested ? 'assets/' + root + '/page' : root + '/page'
        const reserved = !nested && reservedPathRoots.length > 0 && (root === 'api' || root.startsWith('~'))
        const res = await session.authorCommand({ domain: 'app', topic: 'releases', command: 'publish', authorTimeMs: at++, input: {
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
