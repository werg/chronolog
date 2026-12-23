import { createHash } from 'node:crypto'
import type { IncomingMessage, Server } from 'node:http'
import type { Duplex } from 'node:stream'

import { decodeLogWire, encodeLogWire, LOG_SIGNAL_PROTOCOL, type LogServiceHost } from '../../packages/peer-session/src/log-service.js'
import { PROTOCOL_MISMATCH_CLOSE, protocolMismatch } from '../../packages/protocol/src/index.js'

/** What a served signal socket did, for a test's accounting. */
export interface SignalSocketStats {
  /** Sockets upgraded. */
  sockets: number
  /** Frames a session sent up a socket for the host to relay. */
  relayed: number
  /** Message bytes received and sent over every socket. */
  receivedBytes: number
  sentBytes: number
}

/** Refuse a message larger than this (a signal frame or a watch request is far smaller). */
const MAX_MESSAGE_BYTES = 4 * 1024 * 1024
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

/**
 * Serve a log host's signal streams on `server` at `path` (say `/log/signals`), as a deployed host
 * does: the socket's first message is the signed watch request, answered with signal batches; each
 * later `{ relay, args }` message is a frame to relay, answered `{ relayed, result | error }`. A
 * minimal RFC 6455 server (text messages, fragments, ping, close), since a session sends its frames
 * on this stream only. A socket whose URL names another `protocol` is taken and closed at once with
 * `PROTOCOL_MISMATCH_CLOSE`, since a browser shows a page no status of a refused upgrade. `close()` drops every socket from the host's side.
 */
export function serveLogSignalSockets(server: Server, path: string, host: LogServiceHost): { readonly stats: SignalSocketStats; close(): void } {
  const stats: SignalSocketStats = { sockets: 0, relayed: 0, receivedBytes: 0, sentBytes: 0 }
  const open = new Set<Duplex>()
  let closed = false
  server.on('upgrade', (request: IncomingMessage, socket: Duplex) => {
    const key = request.headers['sec-websocket-key']
    const url = new URL(request.url ?? '/', 'http://localhost')
    const protocols = String(request.headers['sec-websocket-protocol'] ?? '').split(',').map(p => p.trim())
    if (closed || url.pathname !== path || typeof key !== 'string' || !protocols.includes(LOG_SIGNAL_PROTOCOL)) {
      socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
      return
    }
    stats.sockets++
    open.add(socket)
    const accept = createHash('sha1').update(key + GUID).digest('base64')
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: ${LOG_SIGNAL_PROTOCOL}\r\n\r\n`)
    const watch = new AbortController()
    let watching = false, ended = false
    const end = () => {
      if (ended) return
      ended = true
      open.delete(socket)
      watch.abort()
      socket.destroy()
    }
    const send = (opcode: number, payload: Buffer) => {
      if (ended) return
      const length = payload.length
      const head = length < 126 ? Buffer.from([0x80 | opcode, length])
        : length < 65_536 ? Buffer.from([0x80 | opcode, 126, length >> 8, length & 0xff])
        : Buffer.concat([Buffer.from([0x80 | opcode, 127]), (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(length)); return b })()])
      socket.write(Buffer.concat([head, payload]))
    }
    const reply = (body: unknown) => {
      if (ended) return
      const bytes = Buffer.from(encodeLogWire(body))
      stats.sentBytes += bytes.length
      send(0x1, bytes)
    }
    const receive = (text: string) => {
      const message = decodeLogWire(text) as { relay?: number; args?: [string, Uint8Array, string | null] }
      if (message.relay === undefined) {
        if (watching) return
        watching = true
        host.watchSignals(message as Parameters<LogServiceHost['watchSignals']>[0], batch => reply(batch), watch.signal)
          .then(() => { send(0x8, Buffer.from([0x03, 0xe8])); end() }, (error: unknown) => {
            reply({ error: error instanceof Error ? error.message : String(error) })
            send(0x8, Buffer.from([0x03, 0xe8]))
            end()
          })
        return
      }
      stats.relayed++
      const [logId, frame, to] = message.args!
      void host.relaySignalFrame(logId, frame, to).then(
        result => reply({ relayed: message.relay, result }),
        (error: unknown) => reply({ relayed: message.relay, error: error instanceof Error ? error.message : String(error) }),
      )
    }
    const mismatch = protocolMismatch(url.searchParams.get('protocol'))
    if (mismatch !== null) {
      send(0x8, Buffer.concat([Buffer.from([PROTOCOL_MISMATCH_CLOSE >> 8, PROTOCOL_MISMATCH_CLOSE & 0xff]), Buffer.from(mismatch.code)]))
      open.delete(socket)
      ended = true
      socket.on('error', () => socket.destroy())
      socket.end()
      return
    }
    let buffered = Buffer.alloc(0)
    let fragments: Buffer[] = []
    socket.on('data', (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk])
      for (;;) {
        if (buffered.length < 2) return
        const fin = (buffered[0]! & 0x80) !== 0, opcode = buffered[0]! & 0x0f
        const masked = (buffered[1]! & 0x80) !== 0
        let length = buffered[1]! & 0x7f, at = 2
        if (length === 126) {
          if (buffered.length < 4) return
          length = buffered.readUInt16BE(2); at = 4
        } else if (length === 127) {
          if (buffered.length < 10) return
          const long = buffered.readBigUInt64BE(2)
          if (long > BigInt(MAX_MESSAGE_BYTES)) { end(); return }
          length = Number(long); at = 10
        }
        // A client's frames are always masked (RFC 6455 §5.1)
        if (!masked || length > MAX_MESSAGE_BYTES) { end(); return }
        if (buffered.length < at + 4 + length) return
        const mask = buffered.subarray(at, at + 4)
        const payload = Buffer.from(buffered.subarray(at + 4, at + 4 + length))
        for (let i = 0; i < payload.length; i++) payload[i]! ^= mask[i & 3]!
        buffered = buffered.subarray(at + 4 + length)
        if (opcode === 0x8) { send(0x8, payload.subarray(0, 2)); end(); return }
        if (opcode === 0x9) { send(0xa, payload); continue }
        if (opcode === 0xa) continue
        if (opcode !== 0x0 && opcode !== 0x1) { end(); return }
        fragments.push(payload)
        if (!fin) continue
        const message = Buffer.concat(fragments)
        fragments = []
        stats.receivedBytes += message.length
        try {
          receive(message.toString('utf8'))
        } catch {
          // A malformed message ends the stream, as a deployed host refuses it
          end()
          return
        }
      }
    })
    socket.on('close', end)
    socket.on('error', end)
  })
  return {
    stats,
    close() {
      closed = true
      for (const socket of [...open]) socket.destroy()
      open.clear()
    },
  }
}
