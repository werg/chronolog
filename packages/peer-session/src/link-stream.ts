/** A member's link to another over any byte stream (docs/PAGE_PEERS.md): for services that reach each other without WebRTC. */
export { LinkError } from './log-link.js'
export {
  LINK_STREAM_MAX_FRAME_BYTES, answerStreamLink, callStreamLink, linkKeyDigest, randomLinkSession, readTwinSession, signTwinSession,
  type LinkByteStream, type StreamLink, type StreamLinkOptions,
} from './log-link-stream.js'
