# Replication over Iroh

The Node adapter carries Chronolog sync-v3 over a dedicated Iroh QUIC connection. Two bidirectional streams isolate reliable history and content from disposable live signals. The dialer writes lane identifiers 0 and 1, in order, then each lane uses Chronolog’s bounded length framing. QUIC handles flow control and direct or relayed routing. Chronolog authenticates the application device and applies the log’s permissions inside the connection.

## Connect two devices

Install the session package and `@number0/iroh@1.2.0`. Use a device on each side that already has the log’s genesis and bootstrap resources. For private logs the device also needs its admission and group keys. An endpoint ticket tells a dialer where to connect. Tickets can be exchanged out of band.

```js
import { Endpoint, EndpointTicket } from '@number0/iroh'
import { acceptIrohPeer, dialIrohPeer, IROH_ALPN } from '@chronolog/peer-session/iroh'

const endpoint = await Endpoint.bind({ alpns: [Array.from(new TextEncoder().encode(IROH_ALPN))] })
await endpoint.online()
const ticket = EndpointTicket.fromAddr(endpoint.addr()).toString()
```

On the listening device, hand the ticket to the other device and await `acceptIrohPeer(endpoint)`. On the dialing device, pass `EndpointTicket.fromString(ticket).endpointAddr()` to `dialIrohPeer(endpoint, address)`. On each side attach the returned connection:

```js
const link = await session.connectPeer({ connection })
try {
  await link.synchronize()
  // Keep the link open for live replication, content requests and signals.
} finally {
  await link.close()
}
```

Close the endpoint when its owner shuts down. After a disconnect, retain the device and session, dial or accept a fresh connection, and synchronize again. The session reconciles retained facts and fetches missing CAS nodes. A service sharing an endpoint with other protocols can dispatch by ALPN and pass a dedicated established connection to `frameIrohConnection`. [Adapter](../packages/peer-session/src/iroh.ts)

## Direct and relay bootstrap

The runnable example selects the minimal Iroh preset and binds two endpoints to loopback. It requires no account, discovery service or relay. The production N0 preset uses Iroh discovery and relays. To exercise relay bootstrap locally, run an upstream `iroh-relay --dev` on your machine, then run:

```sh
CHRONOLOG_IROH_RELAY=http://127.0.0.1:3340 pnpm tsx examples/reservations.mjs
```

The demo advertises only the relay URL to the dialer in this mode. Iroh may subsequently upgrade to a direct path. In deployed applications configure the relay and address publication appropriate for your network. Browser peers can use Chronolog’s WebRTC, WebSocket or HTTP adapters. [Endpoint setup](../examples/iroh-pair.mjs) · [Upstream Iroh Node API](https://n0-computer.github.io/iroh-ffi/js/)
