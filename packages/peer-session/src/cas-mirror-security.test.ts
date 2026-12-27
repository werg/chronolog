import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  putTreeDag,
} from '@chronolog/records'
import {
  createBytesStoreCasMirrorStore,
  createCasAdapterMirrorStore,
  createCasMirrorHandler,
  type CasMirrorStore,
} from './mirror.js'

async function seedTree(store: CasMirrorStore, files: Readonly<Record<string, string>>): Promise<string> {
  const local = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const tree = await putTreeDag(local, files, 'public')
  for (const node of await local.collectSubgraph([tree.hash], { allowedPartition: 'public' })) {
    await store.putNode!(node.hash, node.bytes)
  }
  return tree.hash
}

describe('CAS mirror tree serving is inert unless allowlisted', () => {
  it('serves non-allowlisted trees as sandboxed attachments (including 304)', async () => {
    const store = createBytesStoreCasMirrorStore(new MemoryBytesStore())
    const treeHash = await seedTree(store, { 'index.html': '<script>alert(document.cookie)</script>' })
    const handler = createCasMirrorHandler({ store, allowWrites: true })

    const res = await handler(new Request(`https://mirror.test/trees/sha256-${treeHash}/index.html`))
    expect(res.status).toBe(200)
    expect(res.headers.get('Content-Type')).toBe('application/octet-stream')
    expect(res.headers.get('Content-Disposition')).toBe('attachment; filename="index.html"')
    expect(res.headers.get('Content-Security-Policy')).toContain('sandbox')
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff')
    expect(res.headers.get('Cache-Control')).toBe('no-store')

    const notModified = await handler(new Request(`https://mirror.test/trees/sha256-${treeHash}/index.html`, {
      headers: { 'If-None-Match': res.headers.get('ETag')! },
    }))
    expect(notModified.status).toBe(304)
    expect(notModified.headers.get('Content-Security-Policy')).toContain('sandbox')
    expect(notModified.headers.get('Content-Type')).toBe('application/octet-stream')
  })

  it('renders only trees accepted by isServableTree', async () => {
    const store = createBytesStoreCasMirrorStore(new MemoryBytesStore())
    const trusted = await seedTree(store, { 'index.html': '<h1>trusted</h1>' })
    const untrusted = await seedTree(store, { 'index.html': '<h1>guest</h1>' })
    const handler = createCasMirrorHandler({
      store,
      isServableTree: async hash => hash === trusted,
    })

    const ok = await handler(new Request(`https://mirror.test/trees/sha256-${trusted}/index.html`))
    expect(ok.headers.get('Content-Type')).toContain('text/html')
    expect(ok.headers.get('Content-Security-Policy')).toBeNull()
    expect(ok.headers.get('X-Content-Type-Options')).toBe('nosniff')
    expect(ok.headers.get('Cache-Control')).toContain('immutable')

    const guest = await handler(new Request(`https://mirror.test/trees/sha256-${untrusted}/index.html`))
    expect(guest.headers.get('Content-Type')).toBe('application/octet-stream')
    expect(guest.headers.get('Content-Security-Policy')).toContain('sandbox')
  })
})

describe('createCasAdapterMirrorStore', () => {
  it('exposes only the public CAS partition', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const privateHash = await cas.put(utf8('secret'), [], 'private')
    const publicHash = await cas.put(utf8('hello'), [], 'public')
    const mirror = createCasAdapterMirrorStore(cas)
    expect(await mirror.getNode(privateHash)).toBeNull()
    expect(await mirror.hasNode!(privateHash)).toBe(false)
    expect(await mirror.getNode(publicHash)).not.toBeNull()

    const handler = createCasMirrorHandler({ store: mirror })
    const res = await handler(new Request(`https://mirror.test/cas/sha256-${privateHash}`))
    expect(res.status).toBe(404)
  })
})
