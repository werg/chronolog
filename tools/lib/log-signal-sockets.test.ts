import { once } from 'node:events'
import { createServer } from 'node:http'

import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import { expect, it, vi } from 'vitest'

import {
  admitPrincipal, connectLogService, createLog, createLogIdentity, createLogServiceHandler, LOG_SIGNAL_PROTOCOL,
  LogApplicationSession, MemoryBytesStore, openLogServiceHost,
} from '../../packages/peer-session/src/log-service.js'
import { serveLogSignalSockets } from './log-signal-sockets.js'

// The WebRTC qualification's host: its sessions send every signal frame (a WebRTC introduction too)
// on the signal stream, so a host that serves facts only leaves two peers unable to meet
it('relays signals between two sessions over real WebSockets, and refuses after close()', async () => {
  const service = openLogServiceHost({ origins: at => new URL(at).hostname === '127.0.0.1', identity: createLogIdentity(), store: new MemoryBytesStore() })
  const handle = createLogServiceHandler(service)
  const server = createServer((request, response) => {
    void (async () => {
      const chunks: Buffer[] = []
      for await (const chunk of request) chunks.push(chunk as Buffer)
      const body = Buffer.concat(chunks)
      const result = (await handle(new Request('http://localhost' + (request.url ?? '/'), {
        method: request.method ?? 'GET', headers: request.headers as Record<string, string>, ...(body.length ? { body } : {}),
      })))!
      result.headers.forEach((value, name) => response.setHeader(name, value))
      response.writeHead(result.status)
      response.end(new Uint8Array(await result.arrayBuffer()))
    })()
  })
  const sockets = serveLogSignalSockets(server, '/log/signals', service)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (address === null || typeof address === 'string') throw new Error('no port')
  const base = `http://127.0.0.1:${address.port}/log`
  const owner = createLogIdentity(), member = createLogIdentity()
  const genesis = await createLog(service, { creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'reader' })
  const open = (identity: typeof owner) => LogApplicationSession.open({
    genesis, identity, store: new MemoryBytesStore(), syncIntervalMs: 0,
    host: connectLogService(base, { signals: WebSocket }),
  })
  const a = await open(owner), b = await open(member)
  try {
    await a.sync()
    await b.sync()
    a.presence.start()
    b.presence.start()
    await a.presence.set({ name: 'ada' })
    await vi.waitFor(() => expect(b.presence.get(owner.publicKeyHex)?.state).toEqual({ name: 'ada' }), { timeout: 10_000, interval: 20 })
    expect(sockets.stats.sockets).toBeGreaterThanOrEqual(2)
    expect(sockets.stats.relayed).toBeGreaterThan(0)
    // Another protocol number, or none: taken, and closed with the reason a page can read
    for (const query of ['?protocol=3', '']) {
      const [other] = await once(new WebSocket(base.replace(/^http/u, 'ws') + '/signals' + query, LOG_SIGNAL_PROTOCOL), 'close') as [CloseEvent]
      expect(other).toMatchObject({ code: 4009, reason: 'PROTOCOL_MISMATCH' })
    }
    // Once closed, the host takes no new stream
    sockets.close()
    const refused = new WebSocket(base.replace(/^http/u, 'ws') + `/signals?protocol=${CHRONOLOG_PROTOCOL}`, LOG_SIGNAL_PROTOCOL)
    const [event] = await once(refused, 'close') as [CloseEvent]
    expect(event.wasClean).toBe(false)
  } finally {
    await a.close()
    await b.close()
    server.closeAllConnections()
    server.close()
  }
})
