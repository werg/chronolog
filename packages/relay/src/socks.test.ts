import { createServer as createHttp, type Server as HttpServer } from 'node:http'
import { connect, createServer, type AddressInfo, type Server } from 'node:net'
import { once } from 'node:events'
import { afterEach, describe, expect, it } from 'vitest'
import { socks5Transport } from './socks.js'

const open: (Server | HttpServer)[] = []
afterEach(() => { for (const server of open.splice(0)) server.close() })
async function listen(server: Server | HttpServer): Promise<number> {
  open.push(server)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return (server.address() as AddressInfo).port
}

/** Leads every name to one local port, and keeps what it was told. `reply` other than 0 refuses. */
async function proxy(to: number, { method = 2, reply = 0 } = {}) {
  const told: { user: string; host: string; port: number }[] = []
  const port = await listen(createServer(socket => {
    let step = 0, user = '', held = Buffer.alloc(0)
    socket.on('error', () => {})
    const hear = (bytes: Buffer) => {
      held = Buffer.concat([held, bytes])
      const message = held
      held = Buffer.alloc(0)
      if (step === 0) { step = method === 2 ? 1 : 2; socket.write(Buffer.of(5, method)) }
      else if (step === 1) { step = 2; user = message.subarray(2, 2 + message[1]!).toString(); socket.write(Buffer.of(1, 0)) }
      else {
        const length = message[4]!
        told.push({ user, host: message.subarray(5, 5 + length).toString(), port: message.readUInt16BE(5 + length) })
        socket.off('data', hear)
        const answer = Buffer.of(5, reply, 0, 1, 0, 0, 0, 0, 0, 0)
        if (reply !== 0) { socket.end(answer); return }
        const on = connect(to, '127.0.0.1', () => { socket.write(answer); socket.pipe(on); on.pipe(socket) })
        on.on('error', () => socket.destroy())
      }
    }
    socket.on('data', hear)
  }))
  return { told, address: `socks5://127.0.0.1:${port}` }
}

const echo = () => createHttp((request, response) => {
  const parts: Buffer[] = []
  request.on('data', (part: Buffer) => parts.push(part))
  request.on('end', () => { response.writeHead(201, { 'x-host': request.headers.host ?? '', 'x-path': request.url ?? '' }); response.end(Buffer.concat(parts)) })
})

describe('the way through a SOCKS5 proxy', () => {
  it('hands the name to the proxy, which alone looks it up', async () => {
    const { told, address } = await proxy(await listen(echo())), fetch = socks5Transport(address)
    const response = await fetch('http://nowhere.onion/a?b=1', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: new Uint8Array(50_000).fill(65) })
    expect([response.status, response.headers.get('x-host'), response.headers.get('x-path'), (await response.text()).length]).toEqual([201, 'nowhere.onion', '/a?b=1', 50_000])
    await (await fetch('http://nowhere.onion:8080/', {})).text()
    await (await socks5Transport(address)('http://nowhere.onion/', {})).text()
    expect(told.map(({ host, port }) => `${host}:${port}`)).toEqual(['nowhere.onion:80', 'nowhere.onion:8080', 'nowhere.onion:80'])
    // One circuit for one transport, another for the next
    expect([told[0]!.user === told[1]!.user, told[0]!.user === told[2]!.user]).toEqual([true, false])
  })

  it('takes a proxy that asks for no name', async () => {
    const { address } = await proxy(await listen(echo()), { method: 0 })
    expect((await socks5Transport(address)('http://a.example/', {})).status).toBe(201)
  })

  it('fails where the proxy refuses, is not there, or takes too long', async () => {
    const port = await listen(echo()), refusing = await proxy(port, { reply: 5 })
    await expect(socks5Transport(refusing.address)('http://a.example/', {})).rejects.toThrow('SOCKS5_FAILED')
    const gone = createServer(), at = await listen(gone)
    gone.close()
    await expect(socks5Transport(`socks5://127.0.0.1:${at}`)('http://a.example/', {})).rejects.toThrow()
    const silent = await listen(createServer(socket => { socket.on('error', () => {}) }))
    await expect(socks5Transport(`socks5://127.0.0.1:${silent}`)('http://a.example/', { signal: AbortSignal.timeout(50) })).rejects.toThrow()
    expect(() => socks5Transport('http://127.0.0.1:1')).toThrow('SOCKS5_FAILED')
  })
})
