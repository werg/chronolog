import { Buffer } from 'node:buffer'
import { request as httpRequest, type IncomingMessage } from 'node:http'
import { connect as connectTcp, isIP, type Socket } from 'node:net'
import { Readable, type Duplex } from 'node:stream'
import { connect as connectTls } from 'node:tls'
import { hex } from './bytes.js'
import type { Transport } from './wire.js'

const USER_PASSWORD = 2
const fault = (what: string): Error => new Error(`SOCKS5_FAILED: ${what}`)

async function read(socket: Socket, length: number): Promise<Buffer> {
  for (;;) {
    const bytes = socket.read(length) as Buffer | null
    if (bytes?.length === length) return bytes
    if (bytes !== null || socket.destroyed || socket.readableEnded) throw fault('the proxy hung up')
    await new Promise<void>((resolve, reject) => {
      const done = (error?: Error) => {
        for (const event of ['readable', 'end', 'close'] as const) socket.off(event, settle)
        socket.off('error', done)
        if (error) reject(error); else resolve()
      }
      const settle = () => done()
      for (const event of ['readable', 'end', 'close'] as const) socket.on(event, settle)
      socket.on('error', done)
    })
  }
}

const counted = (text: string): Buffer => {
  const bytes = Buffer.from(text, 'utf8')
  if (bytes.length === 0 || bytes.length > 255) throw fault('a name is empty or too long')
  return Buffer.concat([Buffer.of(bytes.length), bytes])
}

/** RFC 1928 and RFC 1929. The name goes to the proxy as it is: looking it up here would tell the local network, and onion names have no address. */
async function openTunnel(socket: Socket, host: string, port: number, user: string, password: string): Promise<void> {
  socket.write(Buffer.of(5, 2, 0, USER_PASSWORD))
  const [version, method] = await read(socket, 2)
  if (version !== 5 || method !== 0 && method !== USER_PASSWORD) throw fault('the proxy takes no way of signing in that we have')
  if (method === USER_PASSWORD) {
    socket.write(Buffer.concat([Buffer.of(1), counted(user), counted(password)]))
    if ((await read(socket, 2))[1] !== 0) throw fault('the proxy refused name and password')
  }
  const bare = host.replace(/^\[|\]$/gu, '')
  const target = isIP(bare) === 4 ? Buffer.of(1, ...bare.split('.').map(Number)) : isIP(bare) === 6 ? null : Buffer.concat([Buffer.of(3), counted(bare)])
  if (!target) throw fault('IPv6 addresses are not taken; use a name')
  socket.write(Buffer.concat([Buffer.of(5, 1, 0), target, Buffer.of(port >> 8, port & 0xff)]))
  const [, reply, , kind] = await read(socket, 4)
  if (reply !== 0) throw fault(`the proxy could not reach the address (${reply})`)
  const length = kind === 1 ? 4 : kind === 4 ? 16 : kind === 3 ? (await read(socket, 1))[0]! : -1
  if (length < 0) throw fault('the proxy gave no proper answer')
  await read(socket, length + 2)
  // The stream is read in another way from here on, which takes effect a turn later
  await new Promise<void>(resolve => { setImmediate(resolve) })
}

/**
 * A transport through a SOCKS5 proxy, Tor's for one. Node only. Without a name and password in the proxy's address it gives random ones, the same for
 * as long as the transport lives: Tor keeps streams with different ones on circuits of their own (`IsolateSOCKSAuth`, on by default).
 * If the proxy fails, the request fails.
 */
export function socks5Transport(proxy: string): Transport {
  const { protocol, hostname, port, username, password } = new URL(proxy)
  if (protocol !== 'socks5:') throw fault(`${protocol} is no SOCKS5 proxy`)
  const random = () => hex(crypto.getRandomValues(new Uint8Array(16)))
  const user = username === '' ? random() : decodeURIComponent(username), secret = password === '' ? random() : decodeURIComponent(password)

  return async (address, init) => {
    const url = new URL(address), secure = url.protocol === 'https:', signal = init.signal ?? undefined
    if (!secure && url.protocol !== 'http:') throw fault(`${url.protocol} can't be fetched`)
    signal?.throwIfAborted()
    const socket = connectTcp({ host: hostname.replace(/^\[|\]$/gu, ''), port: Number(port || 1080) })
    const stop = () => { socket.destroy(signal!.reason instanceof Error ? signal!.reason : fault('stopped')) }
    signal?.addEventListener('abort', stop, { once: true })
    // An error that comes while nobody waits for one would end the process; whoever waits next finds the socket closed
    socket.on('error', () => {})
    socket.once('close', () => signal?.removeEventListener('abort', stop))
    try {
      await new Promise<void>((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject) })
      await openTunnel(socket, url.hostname, Number(url.port || (secure ? 443 : 80)), user, secret)
      let stream: Duplex = socket
      if (secure) {
        const tls = connectTls({ socket, servername: url.hostname, ALPNProtocols: ['http/1.1'] })
        tls.on('error', () => {})
        await new Promise<void>((resolve, reject) => { tls.once('secureConnect', resolve); tls.once('error', reject); socket.once('error', reject) })
        stream = tls
      }
      const body = init.body === undefined || init.body === null ? null : new Uint8Array(await new Response(init.body).arrayBuffer())
      const response = await new Promise<IncomingMessage>((resolve, reject) => {
        const sent = httpRequest({
          method: init.method ?? 'GET', host: url.hostname, path: url.pathname + url.search, createConnection: () => stream,
          headers: { ...Object.fromEntries(new Headers(init.headers)), host: url.host, connection: 'close', ...(body ? { 'content-length': String(body.length) } : {}) },
        }, resolve)
        sent.once('error', reject)
        sent.end(body ?? undefined)
      })
      const headers = new Headers()
      for (const [name, values] of Object.entries(response.headersDistinct)) for (const value of values ?? []) headers.append(name, value)
      const status = response.statusCode ?? 0
      if ([204, 205, 304].includes(status)) { response.resume(); return new Response(null, { status, headers }) }
      return new Response(Readable.toWeb(response) as unknown as BodyInit, { status, headers })
    } catch (error) { socket.destroy(); throw error }
  }
}
