/* The code of WebRTC connections, a file of its own: a tab loads it only when the Worker opens its first peer connection. */
export { openWebRtcConnection } from '@chronolog/transport-webrtc'
export { serveWorkerWebRtcConnections } from './worker-transport.js'
