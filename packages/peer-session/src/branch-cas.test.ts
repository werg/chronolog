import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { MerklePageFile } from 'chronolog-db'
import { branchDataNodes, branchDataRoots } from './branch-cas.js'

describe('selected branch CAS dependencies', () => {
  it('copies selected SQLite pages and typed attachment graphs without exporting source audit or unrelated private data', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const database = new MerklePageFile({ dbRoot: null, cas, partition: 'private', onMissingCas: hash => { throw new Error(`missing:${hash}`) } })
    const data = new Uint8Array(9000).fill(71)
    database.writeFrom(0, data)
    const dbRoot = database.commit()
    const chunk = await cas.put(utf8('ciphertext chunk'), [], 'private')
    const attachment = await cas.put(utf8('encrypted attachment manifest'), [chunk], 'private')
    const blob = await cas.put(utf8('public asset'), [], 'public')
    const mounted = await cas.put(utf8('selected mount'), [], 'private')
    const unselected = await cas.put(utf8('omitted private topic'), [], 'private')
    const sourceHistory = await cas.put(utf8('source history containing deleted rows'), [unselected], 'private')
    const oldBootstrap = await cas.put(utf8('old encrypted origin'), [], 'public')
    const nodes = await branchDataNodes(cas, {
      db: { dbRoot, unrelatedIdentity: unselected },
      assets: [
        { profile: 'authored-content-v1', id: attachment },
        { profile: 'chronolog-blob-v2', visibility: 'public', hash: blob },
      ],
      $mounts: { retained: { casRoots: [mounted] } },
      $branches: {
        origin: { sourceCheckpoint: { historyRef: `cas:sha256-${sourceHistory}` } },
        bootstrap: { default: { ref: `cas:sha256-${oldBootstrap}` } },
      },
    })
    const hashes = new Set(nodes.map(node => node.hash))
    for (const hash of await cas.reachable([dbRoot, attachment, blob, mounted])) expect(hashes.has(hash)).toBe(true)
    for (const hash of [unselected, sourceHistory, oldBootstrap]) expect(hashes.has(hash)).toBe(false)
    expect(nodes.find(node => node.hash === dbRoot)?.partition).toBe('private')
    expect(nodes.find(node => node.hash === blob)?.partition).toBe('public')

    const destination = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await destination.putManyVerified(nodes)
    const reopened = new MerklePageFile({ dbRoot, cas: destination, partition: 'private', onMissingCas: hash => { throw new Error(`missing:${hash}`) } })
    const actual = new Uint8Array(data.length)
    expect(reopened.readInto(0, actual)).toBe(true)
    expect(actual).toEqual(data)
  })

  it('includes direct static module roots even when an ESM leaf has no explicit CAS links', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const dependency = await cas.put(utf8('export const value = 1;'), [], 'public')
    const module = await cas.put(utf8(`export { value } from 'cas:sha256-${dependency}';`), [], 'public')
    const extra = await cas.put(utf8('export const secret = 2;'), [], 'private')
    const topics = { $reducers: {
      imports: { app: `cas:sha256-${module}` },
      unmetered: [`cas:sha256-${module}`, `cas:sha256-${dependency}`, `cas:sha256-${extra}`],
    } }
    const before = structuredClone(topics)
    const nodes = await branchDataNodes(cas, topics, [dependency])
    expect(new Set(nodes.map(node => node.hash))).toEqual(new Set([module, dependency]))
    expect(nodes.some(node => node.hash === extra)).toBe(false)
    expect(topics).toEqual(before)
  })

  it('keeps unavailable resources as declared holes and rejects malformed extra roots', async () => {
    const missing = '99'.repeat(32)
    const topics = { data: { ref: `cas:sha256-${missing}` } }
    expect([...branchDataRoots(topics)]).toEqual([missing])
    expect(await branchDataNodes(new ContentAddressedStore({ store: new MemoryBytesStore() }), topics)).toEqual([])
    expect(() => branchDataRoots({}, ['not-a-hash'])).toThrow('BRANCH_CAS_ROOT_INVALID')
  })
})
