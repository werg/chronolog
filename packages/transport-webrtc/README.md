# `@chronolog/transport-webrtc`

Implements `FramedPeerConnection` over WebRTC for browser and native (`werift`) peers using two fixed SCTP channels (`chronolog.peer.v2`): stream 0 for reliable ordered history/control and stream 1 for unordered disposable live signals, plus in-band W3C Perfect Negotiation for mid-session RTP media tracks and dynamic `app:*` binary/text DataChannels.

## Integration boundary

`openWebRtcConnection` returns a framed transport. The caller handles
authentication, membership, message encryption and reconnect policy.
Opening a channel alone does not join or synchronize a log. For an
application that needs log sync, start with the [page session API](../peer-session/README.md).

## Native peer connection

```ts
import { openWebRtcConnection } from '@chronolog/transport-webrtc'
import { createNativePeerConnection, createNativeAudioTrack } from '@chronolog/transport-webrtc/native'

const connection = await openWebRtcConnection({
  role: 'answerer',
  signaling,
  configuration: { iceServers },
  createPeerConnection: config => createNativePeerConnection(config),
  signal: lifetime,
})
// Hand connection to your framed transport consumer.
```

`./native` wraps `werift` (including `createNativeAudioTrack()` for outbound Opus RTP) and is excluded from browser bundles. No default STUN/TURN server is chosen implicitly.

This package gives tracks DTLS-SRTP only. `@chronolog/peer-session` seals their frames under the link's post-quantum keys; in Node it uses `transformRtp(end, direction, transform)`, which puts a transform on every RTP payload of an audio sender or receiver and throws for video.

## Direct HTTP introductions

A reachable native peer can accept SDP offers over HTTPS via `createWebRtcOfferHandler({ allowedOrigins, authorize, configuration, createPeerConnection, accept, onError })`; callers use `createHttpWebRtcSignaling({ url, headers, signal })`. Established RTC connections continue after signaling closes.

## Negotiation and framing bounds

- **Trickle ICE initial handshake**: Exchanges bounded SDP descriptions (max 64 KiB) and trickled ICE candidates (`sendCandidate` / `onCandidate`), signaling `markConnected()` once ICE connects; falls back cleanly to gathered-offer behavior when a signaling adapter does not support trickle candidates.
- **In-band Perfect Negotiation & ICE restart**: Deterministic polite/impolite role assignment (tie-broken by peer identity), glare rollback, and debounced ICE restart on transient `disconnected`/`failed` states.
- **Flow control**: Reliable stream enforces bounded message sizes, credit-based backpressure, and write deadlines via `@chronolog/records`.
- **Live lane**: `live.trySend()` returns `false` on congestion rather than queuing retries.
- **Route inspection**: `connection.getRoute()` reports `direct`, `relay`, or `unknown` without exposing IP addresses.

The application chooses reconnects and relay fallback independently of operation ordering.
