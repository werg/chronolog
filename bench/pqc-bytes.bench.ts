/**
 * Bytes of Chronolog's signed objects as they travel (docs/PQC_AT_SCALE.md): a signed fact (binary
 * and in a peer `facts` message), a presence frame, an rtc rendezvous frame with a typical SDP, and
 * what of each is ML-DSA-65 key and signature.
 *
 *   pnpm tsx bench/pqc-bytes.bench.ts
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { bytesToHex } from '@chronolog/canonical'
import { createLogIdentity } from '../packages/peer-session/src/log-session.js'
import { signLogSignalFrame } from '../packages/peer-session/src/log-signal-frame.js'
import { encodeLogWire } from '../packages/peer-session/src/log-wire.js'
import { encodeSignedFact, signFact } from '../packages/kernel/src/codec.js'

const id = createLogIdentity()
const peer = createLogIdentity()
const logId = 'ab'.repeat(32)
const now = 1_797_000_000_000
const fact = signFact({ v: 1, author: id.publicKey, authorTime: now, target: { kind: 'log', logId }, label: 'public', parts: [{ kind: 'command', topic: 'feed', command: 'add', input: 'hello world' }] } as never, id.signingSeed)
const factBin = encodeSignedFact(fact)
const factWire = encodeLogWire({ v: 2, t: 'facts', d: 'feed', facts: [fact] })
// A typical non-trickle browser offer: one data m-line, fingerprint, ICE credentials, host + srflx + relay candidates
const sdp = ['v=0', 'o=- 4611731400430051336 2 IN IP4 127.0.0.1', 's=-', 't=0 0', 'a=group:BUNDLE 0', 'a=extmap-allow-mixed', 'a=msid-semantic: WMS',
  'm=application 9 UDP/DTLS/SCTP webrtc-datachannel', 'c=IN IP4 0.0.0.0',
  'a=candidate:1467250027 1 udp 2122260223 192.168.1.20 46243 typ host generation 0 network-id 1',
  'a=candidate:842163049 1 udp 1686052607 203.0.113.7 46243 typ srflx raddr 192.168.1.20 rport 46243 generation 0 network-id 1',
  'a=candidate:3567399141 1 udp 41885439 198.51.100.4 3478 typ relay raddr 203.0.113.7 rport 46243 generation 0 network-id 1',
  'a=ice-ufrag:EsAw', 'a=ice-pwd:P2uYro0UCOQ4zxjKXaWCBui1', 'a=ice-options:trickle',
  'a=fingerprint:sha-256 D2:FA:0E:C3:22:59:5E:14:95:69:92:3D:13:B4:84:24:2C:C2:A2:C0:3E:FD:34:8E:5E:EA:6F:AF:52:CE:E6:0F',
  'a=setup:actpass', 'a=mid:0', 'a=sctp-port:5000', 'a=max-message-size:262144', ''].join('\r\n')
const rtcPayload = { v: 2, from: id.publicKeyHex, to: peer.publicKeyHex, nonce: 'ab'.repeat(16), peerNonce: 'cd'.repeat(16), seq: 2, body: { kind: 'rtc', message: { type: 'offer', sdp } } }
const frame = (topic: string, text: string, to: string | null) => signLogSignalFrame(id.signingSeed, {
  logId, author: id.publicKeyHex, session: 'ef'.repeat(16), seq: 1, issuedAtMs: now, expiresAtMs: now + 30_000, topic, to, body: { kind: 'clear', text },
})
const presence = frame('chronolog:presence', encodeLogWire({ online: true, state: null, topics: ['cursor'], links: Array.from({ length: 8 }, (_, i) => bytesToHex(new Uint8Array(8).fill(i))) }), null)
const rtc = frame('rtc', encodeLogWire(rtcPayload), 'aa'.repeat(32))
const cursor = frame('cursor', encodeLogWire({ x: 120, y: 340 }), null)
const relayRequest = (bytes: Uint8Array, to: string | null) => encodeLogWire([logId, bytes, to])
const rows = {
  signedFact: { binary: factBin.byteLength, peerWireJson: factWire.length, keyAndSignature: 1952 + 3309 },
  presenceFrame: { binary: presence.bytes.byteLength, keyAndSignature: 1952 + 3309 },
  cursorFrame: { binary: cursor.bytes.byteLength, keyAndSignature: 1952 + 3309 },
  rtcOfferFrame: { binary: rtc.bytes.byteLength, sdpBytes: sdp.length, fromToKeysHex: 2 * 3904, keyAndSignature: 1952 + 3309, relayRequestJson: relayRequest(rtc.bytes, peer.publicKeyHex).length },
}
console.log(`PQC_BYTES ${JSON.stringify(rows)}`)
