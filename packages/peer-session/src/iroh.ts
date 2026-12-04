import type { BiStream, Connection, Endpoint, EndpointAddr } from '@number0/iroh'
import { frameLivePeerStream, framePeerStream, type FramedPeerConnection } from '@chronolog/records'

/** Negotiate this ALPN on an Iroh connection dedicated to one Chronolog peer link. */
export const IROH_ALPN = 'chronolog/sync-v3/1'

function byteStreams(stream: BiStream) {
  const receive = stream.recv, send = stream.send
  return {
    readable: new ReadableStream<Uint8Array>({
      async pull(controller) {
        const bytes = await receive.read(64 * 1024)
        if (bytes.length === 0) controller.close()
        else controller.enqueue(Uint8Array.from(bytes))
      },
      cancel: () => receive.stop(0n),
    }),
    writable: new WritableStream<Uint8Array>({
      write: bytes => send.writeAll(Array.from(bytes)),
      abort: () => send.reset(0n),
      close: () => send.finish(),
    }),
  }
}

/** Takes ownership of the QUIC connection. The endpoint remains caller-owned. */
export async function frameIrohConnection(connection: Connection, options: {
  readonly signal?: AbortSignal
} = {}): Promise<FramedPeerConnection> {
  const signal = AbortSignal.any([AbortSignal.timeout(30_000), ...(options.signal ? [options.signal] : [])])
  const close = () => connection.close(0n, [])
  signal.addEventListener('abort', close, { once: true })
  try {
    signal.throwIfAborted()
    if (new TextDecoder().decode(Uint8Array.from(connection.alpn())) !== IROH_ALPN) throw new Error('IROH_ALPN_MISMATCH')
    // The binding declares Side as an ambient const enum but returns its string value.
    const side: string = connection.side()
    const openLane = async (id: number) => {
      if (side === 'Client') {
        const stream = await connection.openBi()
        // QUIC announces a stream to the receiver on the first write.
        await stream.send.writeAll([id])
        return byteStreams(stream)
      }
      const stream = await connection.acceptBi()
      if ((await stream.recv.readExact(1))[0] !== id) throw new Error('IROH_LANE_MISMATCH')
      return byteStreams(stream)
    }
    const reliable = framePeerStream(await openLane(0))
    const live = frameLivePeerStream(await openLane(1))
    signal.throwIfAborted()
    const lifetime = AbortSignal.any([reliable.signal, live.signal])
    lifetime.addEventListener('abort', close, { once: true })
    const dispose = async () => {
      close()
      await Promise.allSettled([reliable.close(), live.close()])
    }
    void connection.closed().then(dispose, dispose)
    return {
      ...reliable, live, signal: lifetime, close: dispose,
      get routeKind(): 'direct' | 'relay' | 'unknown' {
        const path = connection.paths().find(path => path.isSelected)
        if (path?.isRelay) return 'relay'
        return path?.isIp ? 'direct' : 'unknown'
      },
    }
  } catch (error) {
    close()
    throw error
  } finally {
    signal.removeEventListener('abort', close)
  }
}

/** Dial an address obtained out of band (for example from an Iroh endpoint ticket). */
export async function dialIrohPeer(endpoint: Endpoint, address: EndpointAddr): Promise<FramedPeerConnection> {
  const connection = await endpoint.connect(address, Array.from(new TextEncoder().encode(IROH_ALPN)))
  return frameIrohConnection(connection)
}

/** Accept one link on a dedicated endpoint. Closing the endpoint interrupts a waiting listener. */
export async function acceptIrohPeer(endpoint: Endpoint): Promise<FramedPeerConnection> {
  const incoming = await endpoint.acceptNext()
  if (!incoming) throw new Error('IROH_ENDPOINT_CLOSED')
  const handshake = await incoming.accept()
  return frameIrohConnection(await handshake.connect())
}
