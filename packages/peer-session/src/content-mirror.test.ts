import { createServer } from 'node:http'
import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import { createBytesStoreCasMirrorStore, createCasMirrorClient, createCasMirrorHandler } from './mirror.js'

async function startMirrorServer(handler: (req: Request) => Promise<Response>) {
  const server = createServer((req, res) => {
    void (async () => {
      const chunks: Uint8Array[] = []
      for await (const chunk of req) chunks.push(chunk as Uint8Array)
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined
      const headers = new Headers()
      for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v)
      const webRes = await handler(new Request(`http://${req.headers.host ?? '127.0.0.1'}${req.url ?? '/'}`, {
        method: req.method ?? 'GET', headers, ...(body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body } : {}),
      }))
      res.statusCode = webRes.status
      webRes.headers.forEach((value, key) => res.setHeader(key, value))
      res.end(new Uint8Array(await webRes.arrayBuffer()))
    })()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as { port: number }
  return { baseUrl: `http://127.0.0.1:${port}`, close: () => new Promise<void>(resolve => server.close(() => resolve())) }
}

describe('private content from a CAS mirror', () => {
  it('a group member reads group content the mirror holds as opaque nodes; a non-member cannot', async () => {
    const handler = createCasMirrorHandler({ store: createBytesStoreCasMirrorStore(new MemoryBytesStore()), allowWrites: true })
    let authenticatedReads = 0
    const srv = await startMirrorServer(async req => {
      if (req.method === 'GET') {
        if (req.headers.get('authorization') !== 'Bearer test-reader') return new Response(null, { status: 401 })
        authenticatedReads++
      }
      return handler(req)
    })
    const readerMirror = createCasMirrorClient(srv.baseUrl, { headers: { authorization: 'Bearer test-reader' } })
    const [admin, exec, member] = await Promise.all([0, 1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, administrator: true, writer: true, reader: true },
      members: [
        { publicKey: exec!.identity.publicKey, wrapKey: exec!.wrapKey.publicKey, writer: true, reader: true },
        { publicKey: member!.identity.publicKey, wrapKey: member!.wrapKey.publicKey, writer: true, reader: true },
      ],
    })
    const sAdmin = await createApplicationSession({ device: admin!, genesis: gen.genesisBytes, casNodes: gen.casNodes, epochKeys: new Map([[0, gen.epoch0Key!]]) })
    const open = (device: typeof admin) => createApplicationSession({ device: device!, genesis: gen.genesisBytes, casNodes: gen.casNodes.filter(n => n.partition === 'public'), casMirrors: [readerMirror] })
    const sExec = await open(exec)
    const sMember = await open(member)
    try {
      await sAdmin.rotateEpoch()
      const { groupId } = await sAdmin.groups.create({ members: [admin!.identity.publicKey, exec!.identity.publicKey] })
      const plain = new Uint8Array(200_000).map((_, i) => (i * 7) % 251)
      const ref = await sAdmin.content.put(plain, { visibility: 'private', group: groupId, deduplicate: true })
      // The publisher uploads the ciphertext closure; the mirror never holds a key.
      const nodes = await sAdmin.exportCasNodes([ref.id], false, { subgraph: true })
      expect(await createCasMirrorClient(srv.baseUrl).pushSubgraph(ref.id, nodes.map(n => ({ hash: n.hash, bytes: n.bytes })))).toBe(true)

      const facts = await sAdmin.exportFacts({ includePrivateCas: false })
      await sExec.mergeFacts({ ...facts, casNodes: [] })
      await sMember.mergeFacts(facts)
      expect(await sExec.content.get(ref)).toEqual(plain)
      expect(authenticatedReads).toBeGreaterThan(0)
      await expect(sMember.content.get(ref)).rejects.toThrow(/CONTENT_KEY_MISSING/u)
    } finally {
      await sAdmin.close(); await sExec.close(); await sMember.close(); await srv.close()
    }
  }, 60_000)
})
