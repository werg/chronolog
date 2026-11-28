# `@chronolog/transport-websocket`

Implements Chronolog's `FramedPeerConnection` over two independent WebSockets: one for the reliable ordered history/control lane and one for the disposable live-signal lane. Each lane owns its socket and its `bufferedAmount`, so a congested reliable lane never delays live frames. Framing, message bounds and backpressure come from `@chronolog/records` and are the same as on WebRTC.

```ts
import { openWebSocketConnection } from '@chronolog/transport-websocket'

const connection = await openWebSocketConnection(
  { reliable: new WebSocket(reliableUrl), live: new WebSocket(liveUrl) },
  { openTimeoutMs: 10_000, signal },
)
const peer = await session.connectPeer({ connection, signal })
```

## Exports

- `openWebSocketConnection(sockets, options?)`: acquires both lanes, waits for bounded admission (`ready`, `openTimeoutMs`), and returns the framed connection.
- `frameWebSocketPeerConnection(sockets, options?)`: the same framing without waiting for `ready`.
- Types `PeerWebSocket` (the standard browser, Worker and native WebSocket surface), `WebSocketPeerChannels`, `WebSocketPeerOptions`.

Peers authenticate and encrypt over the connection with `ApplicationSecureChannel` inside `session.connectPeer()`. A WebSocket relay therefore sees only ciphertext and assigns no operation order. The same functions are re-exported from `@chronolog/peer-session/websocket`.
