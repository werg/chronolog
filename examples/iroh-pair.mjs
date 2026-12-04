import { TextEncoder } from 'node:util'
import { Endpoint, EndpointAddr, EndpointTicket, RelayMode } from '@number0/iroh'
import { acceptIrohPeer, dialIrohPeer, IROH_ALPN } from '@chronolog/peer-session/iroh'

export async function localEndpoint(relayUrl) {
  const builder = Endpoint.builder()
  builder.applyMinimal()
  builder.bindAddr('127.0.0.1:0')
  if (relayUrl) builder.relayMode(RelayMode.customFromUrls([relayUrl]))
  builder.alpns([Array.from(new TextEncoder().encode(IROH_ALPN))])
  const endpoint = await builder.bind()
  if (relayUrl) await endpoint.online()
  return endpoint
}

export function endpointTicket(endpoint, relayUrl) {
  const address = new EndpointAddr(endpoint.id(), relayUrl, relayUrl ? [] : endpoint.boundSockets())
  return EndpointTicket.fromAddr(address).toString()
}

export async function connect(endpoint, session, ticket) {
  const connection = ticket
    ? await dialIrohPeer(endpoint, EndpointTicket.fromString(ticket).endpointAddr())
    : await acceptIrohPeer(endpoint)
  return session.connectPeer({ connection })
}
