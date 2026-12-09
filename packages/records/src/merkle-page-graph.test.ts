import { describe, expect, it } from 'vitest'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, MerklePageFile, readMerklePageGraph } from './index.js'

async function fixture() {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const file = new MerklePageFile({
    dbRoot: null, cas, partition: 'public',
    onMissingCas(hash): never { throw new Error(`missing:${hash}`) },
  })
  file.writeFrom(4090, new Uint8Array(24).fill(7))
  const root = file.commit()
  await cas.looseSettled
  return { store, cas, root }
}

describe('complete typed page graphs', () => {
  it('hydrates a complete bounded graph independently of the caller cache size', async () => {
    const { store, root } = await fixture()
    const cold = new ContentAddressedStore({ store, maxCacheBytes: 1 })
    const graph = await readMerklePageGraph(cold, root, 'public', { maxBytes: 32_768 })
    expect(graph.nodes).toHaveLength(4)
    expect(graph.nodes.some(node => node.hash === root)).toBe(true)
    expect(graph.bytes).toBe(graph.nodes.reduce((sum, node) => sum + node.bytes.length + 32 * node.links.length + 64, 0))
    await expect(readMerklePageGraph(cold, root, 'public', { maxBytes: graph.bytes - 1 }))
      .rejects.toThrow('MERKLE_PAGE_GRAPH_LIMIT_EXCEEDED')
  })

  it('rejects a manifest that borrows an unlinked child from a resident legitimate graph', async () => {
    const { cas, root } = await fixture()
    const node = (await cas.get(root, 'public'))!
    const unlinked = await cas.put(node.bytes, [], 'public')
    await expect(readMerklePageGraph(cas, unlinked, 'public', { maxBytes: 32_768 }))
      .rejects.toThrow('MERKLE_PAGE_GRAPH_INVALID')
  })

  it('rejects an interior that borrows its embedded children from another staged input', async () => {
    const { cas, root } = await fixture()
    const manifest = JSON.parse(decodeUtf8((await cas.get(root, 'public'))!.bytes)) as { treeRoot: string }
    const interior = (await cas.get(manifest.treeRoot, 'public'))!
    const unlinked = await cas.put(interior.bytes, [], 'public')
    const modified = await cas.put(utf8(JSON.stringify({ ...manifest, treeRoot: unlinked })), [unlinked], 'public')
    await expect(readMerklePageGraph(cas, modified, 'public', { maxBytes: 32_768 }))
      .rejects.toThrow('MERKLE_PAGE_GRAPH_INVALID')
  })

  it('rejects extra links on a page leaf instead of retaining hidden dependencies', async () => {
    const { cas } = await fixture()
    const unrelated = await cas.put(utf8('not page data'), [], 'public')
    const leaf = await cas.put(new Uint8Array(4096), [unrelated], 'public')
    const root = await cas.put(utf8(JSON.stringify({ v: 1, pageSize: 4096, byteLength: 4096, depth: 0, treeRoot: leaf })), [leaf], 'public')
    await expect(readMerklePageGraph(cas, root, 'public', { maxBytes: 32_768 }))
      .rejects.toThrow('MERKLE_PAGE_GRAPH_INVALID')
  })

  it('validates a large sparse logical file by its actual graph bytes', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const file = new MerklePageFile({
      dbRoot: null, cas, partition: 'public',
      onMissingCas(hash): never { throw new Error(`missing:${hash}`) },
    })
    file.truncate(2 ** 30)
    const root = file.commit()
    const graph = await readMerklePageGraph(cas, root, 'public', { maxBytes: 1024 })
    expect(graph.nodes).toHaveLength(1)
    expect(graph.bytes).toBeLessThan(1024)
  })
})
