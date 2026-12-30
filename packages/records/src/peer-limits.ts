export const PEER_MESSAGE_LIMITS = Object.freeze({
  frameBytes: 1_048_576 + 65_536,
  packetBytes: 16 * 1024,
  queueBytes: 4 * 1024 * 1024,
  queueFrames: 16,
  bufferedBytes: 256 * 1024,
})

export const PEER_LIVE_MESSAGE_LIMITS = Object.freeze({
  frameBytes: 16_448,
  queueFrames: 64,
  bufferedBytes: 65_536,
})
