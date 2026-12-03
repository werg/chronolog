import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'

// Peers address, retain and recover a release's files through its treeRoot; a release
// without one is unrecoverable once a host drops it, so none is ever accepted.
describe('every release names its treeRoot', () => {
  it('the publications reducer refuses a release without one, and publishRelease never sends one', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const gen = await createLogGenesis({
      privateLog: false,
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey, administrator: true, writer: true, reader: true, publisher: true },
    })
    const s = await createApplicationSession({ device: admin, genesis: gen.genesisBytes, casNodes: gen.casNodes })
    try {
      const file = { path: 'index.html', hash: 'a'.repeat(64), size: 3, type: 'text/html' }
      const publish = async (input: Record<string, unknown>) => (await (await s.submit({
        visibility: 'public', awaitMaterialized: true, updates: [{ topic: '$publications', input: { action: 'publish', entry: 'index.html', files: [file], ...input } }],
      })).materialized())
      expect((await publish({})).rejectionCode).toBe('publication_tree_root_required')
      expect((await publish({ treeRoot: 'not-a-ref' })).rejectionCode).toBe('invalid_publication_tree_root')
      expect((await publish({ treeRoot: `cas:sha256-${'b'.repeat(64)}` })).outcome).toBe('accepted')

      // publishRelease: hash-only files need the signed treeRoot; bytes compute (and check) it.
      await expect(s.publishRelease({ entry: 'index.html', files: [file] })).rejects.toThrow(/PUBLICATION_TREE_ROOT_REQUIRED/u)
      const bytes = new TextEncoder().encode('<p>')
      const op = await s.publishRelease({ entry: 'index.html', files: [{ path: 'index.html', bytes, type: 'text/html' }] })
      expect((await op.materialized()).outcome).toBe('accepted')
      const current = (s.topic('$publications') as { branches: { main: { current: { treeRoot?: string } } } }).branches.main.current
      expect(current.treeRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
      await expect(s.publishRelease({ entry: 'index.html', files: [{ path: 'index.html', bytes, type: 'text/html' }], treeRoot: `cas:sha256-${'b'.repeat(64)}` }))
        .rejects.toThrow(/PUBLICATION_TREE_ROOT_MISMATCH/u)
    } finally {
      await s.close()
    }
  })
})
