import { createNativePeerConnection, type NativeRtcOptions } from '@chronolog/transport-webrtc/native'

import { connectLogPeer, type ConnectLogPeerOptions, type LogPeerConnection } from './log-rtc.js'
import type { LogApplicationSession } from './log-application.js'
export { createNativePeerConnection, createNativeAudioTrack, type NativeRtcOptions, type NativeAudioTrack } from '@chronolog/transport-webrtc/native'

/** `connectLogPeer` over the Node RTC adapter: a direct connection to another member of a page log. */
export function connectNativeLogPeer(app: LogApplicationSession, options: Omit<ConnectLogPeerOptions, 'createPeerConnection'> & {
  readonly native?: NativeRtcOptions
}): Promise<LogPeerConnection> {
  return connectLogPeer(app, { ...options, createPeerConnection: configuration => createNativePeerConnection(configuration, options.native) })
}
