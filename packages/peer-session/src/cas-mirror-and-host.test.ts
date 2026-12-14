import { createServer } from 'node:http'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  casRef,
  ContentAddressedStore,
  MemoryBytesStore,
  putDerivationNode,
  putPackageDag,
  putTreeDag,
} from '@chronolog/records'
import { signClaim } from '@chronolog/protocol'
import { openApplicationDevice } from './device.js'
import {
  createBytesStoreCasMirrorStore,
  createCasMirrorClient,
  createCasMirrorHandler,
} from './mirror.js'
import { QuickJsSandbox, evaluateDerivation } from '@chronolog/materializer'
import { collectControlReferencedCasHashes } from './control-cas-refs.js'

async function makeDevice() {
  const store = new MemoryBytesStore()
  const device = await openApplicationDevice({ store, create: true })
  return { store, device, wrapKey: device.wrapKey }
}

async function startMirrorServer(handler: (req: Request) => Promise<Response>) {
  const server = createServer((req, res) => {
    void (async () => {
      const chunks: Uint8Array[] = []
      for await (const chunk of req) chunks.push(chunk as Uint8Array)
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined
      const host = req.headers.host ?? '127.0.0.1'
      const url = `http://${host}${req.url ?? '/'}`
      const headers = new Headers()
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v)
      }
      const webReq = new Request(url, {
        method: req.method ?? 'GET',
        headers,
        ...(body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body } : {}),
      })
      const webRes = await handler(webReq)
      res.statusCode = webRes.status
      webRes.headers.forEach((value, key) => res.setHeader(key, value))
      const outBuf = new Uint8Array(await webRes.arrayBuffer())
      res.end(outBuf)
    })()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address() as { port: number }
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise<void>(resolve => server.close(() => resolve())),
  }
}

describe('Reusable WinterCG CAS Mirror, Authenticated Provenance & control roots', () => {
  it('serves single nodes (304 + Range), CBOR subgraphs, chronolog-tree/v1 files, and verified attestations', async () => {
    const mirrorStore = createBytesStoreCasMirrorStore(new MemoryBytesStore())
    const handler = createCasMirrorHandler({
      store: mirrorStore,
      basePath: '/_mirror',
      allowWrites: true,
      isServableTree: () => true,
    })
    const srv = await startMirrorServer(handler)
    try {
      const client = createCasMirrorClient(`${srv.baseUrl}/_mirror`)

      // 1. Build a multi-file chronolog-pkg/v1 DAG + chronolog-tree/v1 DAG locally
      const localCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const pkg = await putPackageDag(localCas, {
        name: 'demo/pkg',
        version: '1.0.0',
        files: {
          'index.js': 'import { greet } from "./util.js"; export const msg = greet("chronolog");',
          'util.js': 'export function greet(x) { return "hello " + x; }',
        },
        exports: { '.': 'index.js' },
      }, 'public')
      const pkgNodes = await localCas.collectSubgraph([pkg.hash], { allowedPartition: 'public' })
      expect(pkgNodes.length).toBe(3) // manifest + 2 files

      // Push entire subgraph in 1 POST /cas/batch
      const pushed = await client.pushSubgraph(pkg.hash, pkgNodes.map(n => ({ hash: n.hash, bytes: n.bytes })))
      expect(pushed).toBe(true)

      // Fetch entire subgraph in 1 GET ?subgraph=1
      const pulled = await client.fetchSubgraph(pkg.hash)
      expect(pulled.length).toBe(3)
      expect(pulled.map(n => n.hash).sort()).toEqual(pkgNodes.map(n => n.hash).sort())

      // Single node ETag / 304 + Range 206
      const headRes = await fetch(`${srv.baseUrl}/_mirror/cas/sha256-${pkg.hash}`, { method: 'HEAD' })
      expect(headRes.status).toBe(200)
      const etag = headRes.headers.get('ETag')
      expect(etag).toBe(`"${pkg.hash}"`)

      const notMod = await fetch(`${srv.baseUrl}/_mirror/cas/sha256-${pkg.hash}`, {
        headers: { 'If-None-Match': etag! },
      })
      expect(notMod.status).toBe(304)

      const rangeRes = await fetch(`${srv.baseUrl}/_mirror/cas/sha256-${pkg.hash}`, {
        headers: { Range: 'bytes=0-15' },
      })
      expect(rangeRes.status).toBe(206)
      expect((await rangeRes.arrayBuffer()).byteLength).toBe(16)

      // 2. Push a chronolog-tree/v1 site and serve files via /trees/:hash/*path with 304
      const tree = await putTreeDag(localCas, {
        'index.html': '<!doctype html><h1>Hello CAS Tree</h1>',
        'app.js': 'console.log("hi");',
      }, 'public')
      const treeNodes = await localCas.collectSubgraph([tree.hash], { allowedPartition: 'public' })
      expect(await client.pushSubgraph(tree.hash, treeNodes.map(n => ({ hash: n.hash, bytes: n.bytes })))).toBe(true)

      const htmlRes = await fetch(`${srv.baseUrl}/_mirror/trees/sha256-${tree.hash}/index.html`)
      expect(htmlRes.status).toBe(200)
      expect(htmlRes.headers.get('Content-Type')).toContain('text/html')
      expect(await htmlRes.text()).toBe('<!doctype html><h1>Hello CAS Tree</h1>')

      const html304 = await fetch(`${srv.baseUrl}/_mirror/trees/sha256-${tree.hash}/index.html`, {
        headers: { 'If-None-Match': htmlRes.headers.get('ETag')! },
      })
      expect(html304.status).toBe(304)

      // 3. Verified audit attestation PUT/GET (forged signature rejected)
      const auditor = await makeDevice()
      const audit = await signClaim(
        { kind: 'audit', outputRef: pkg.ref, verdict: 'approved', notes: 'clean' },
        auditor.device.identity.publicKey,
        auditor.device.identity.privateKey,
      )
      expect(await client.publishAuditAttestation(audit)).toBe(true)
      const audits = await client.fetchAuditAttestations(pkg.ref)
      expect(audits).toHaveLength(1)
      expect(audits[0]!.payload.verdict).toBe('approved')

      // Forged signature must be rejected by mirror
      const forged = { ...audit, signature: '00'.repeat(3309) }
      expect(await client.publishAuditAttestation(forged)).toBe(false)
    } finally {
      await srv.close()
    }
  })

  it('treats M-of-N mirror attestations as provenance and requires actual local derivation execution', async () => {
    const mirrorStore = createBytesStoreCasMirrorStore(new MemoryBytesStore())
    const handler = createCasMirrorHandler({ store: mirrorStore, allowWrites: true })
    const srv = await startMirrorServer(handler)
    try {
      const client = createCasMirrorClient(srv.baseUrl)
      const builderA = await makeDevice()
      const builderB = await makeDevice()

      // Create a deterministic output artifact + derivation node
      const buildCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const fakeBuilderHash = await buildCas.put(utf8('export default { derive() { throw new Error("PINNED_BUILDER_EXECUTED"); } }'), [], 'public')
      const srcHash = await buildCas.put(utf8('export const x = 42;'), [], 'public')
      const drv = await putDerivationNode(buildCas, {
        format: 'chronolog-drv/v2',
        profile: 'quickjs-inline',
        fn: casRef(fakeBuilderHash),
        inputs: [{ name: 'src', ref: casRef(srcHash) }],
        params: { mode: 'prod' },
        limits: { maxMemoryBytes: 8 * 1024 * 1024, maxFuel: 100_000 }, verifiable: true,
      }, 'public')
      const outPkg = await putPackageDag(buildCas, {
        name: 'built/widget',
        files: { 'index.js': 'export default { query() { return 42; } };' },
        exports: { '.': 'index.js' },
      }, 'public')

      // Push output subgraph + 2-of-2 builder attestations to the mirror
      const outNodes = await buildCas.collectSubgraph([outPkg.hash], { allowedPartition: 'public' })
      await client.pushSubgraph(outPkg.hash, outNodes.map(n => ({ hash: n.hash, bytes: n.bytes })))
      const attA = await signClaim(
        { kind: 'build', drvRef: drv.ref, outputRef: outPkg.ref, runtime: 'chronolog-quickjs/v2' },
        builderA.device.identity.publicKey,
        builderA.device.identity.privateKey,
      )
      const attB = await signClaim(
        { kind: 'build', drvRef: drv.ref, outputRef: outPkg.ref, runtime: 'chronolog-quickjs/v2' },
        builderB.device.identity.publicKey,
        builderB.device.identity.privateKey,
      )
      expect(await client.publishDerivationAttestation(attA)).toBe(true)
      expect(await client.publishDerivationAttestation(attB)).toBe(true)

      const claims = await client.fetchDerivationAttestations(drv.ref)
      expect(claims.attestations).toHaveLength(2)
      expect(Object.keys(claims)).toEqual(['attestations'])
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const sandbox = new QuickJsSandbox()
      const evaluate = () => evaluateDerivation({ cas, sandbox, drvRefOrHash: drv.ref })
      try {
        await expect(evaluate()).rejects.toThrow()
        await cas.putManyVerified(await buildCas.collectSubgraph([drv.hash], { allowedPartition: 'public' }))
        await expect(evaluate()).rejects.toThrow('PINNED_BUILDER_EXECUTED')
        expect(cas.hasSync(outPkg.hash, 'public')).toBe(false)
      } finally { sandbox.dispose() }
    } finally { await srv.close() }
  })

  it('walks only public execution and control references, including transitive links, and no bare casRoots hash', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leaf = await cas.put(utf8('leaf'), [], 'public')
    const root = await cas.put(utf8('root'), [leaf], 'public')
    const mounted = await cas.put(utf8('mount'), [], 'public')
    const other = await cas.put(utf8('private'), [], 'private')
    const kept = await collectControlReferencedCasHashes({
      cas, executionState: { public: casRef(root), default: casRef(other) },
      // A bare hash in a casRoots array (the removed `$mounts` form) is no reference
      topics: { $publications: { casRoots: [mounted] }, other: casRef(other) },
    })
    expect(kept).toEqual(new Set<string>([leaf, root]))
  })
})
